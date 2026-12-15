mod live_grid;
mod topology;
mod opening;
mod selection;
mod review;
use crate::{
    active::ActiveIndex,
    cache::{CacheOutcome, CachePolicy},
    extract::{extract_for_index, extract_for_row},
    history::{Filter, History, ListRow, Order, QueryExpr, Scope, Side, Writer},
    import,
    sqlite::Result,
    workbench::{
        BandwidthBin, EndpointSummaryRow, LocalHistory, PacketEdge, PagedDiagnostics,
        PortSummaryRow, Predicate, ProcessSummaryRow, Query,
    },
};
use protocol_analyzer_core::{
    pktap::{ProcessAttribution, ProcessIdentity},
    Capture, FileCaptureStream, FileStreamMetadata, Knowledge, Observation, ObservedFrame,
    PacketDirection, Quality,
};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Cursor, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

pub(crate) struct Temp(pub(crate) PathBuf);
impl Temp {
    pub(crate) fn new() -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        // Wine and Windows can reuse PIDs on the next run. Never adopt or
        // remove a directory left behind by a different process.
        for _ in 0..1024 {
            let path = std::env::temp_dir().join(format!(
                "pa-paged-history-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match crate::platform::create_private_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err("could not reserve a private test directory".into())
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
}

fn synthetic_ipv4_frame(index: usize) -> Vec<u8> {
    let kind = index % 4;
    let src_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 1 + (index % 3) as u8];
    let dst_mac = [0x02, 0x00, 0x00, 0x00, 0x01, 1 + ((index / 2) % 3) as u8];
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(&dst_mac);
    bytes.extend_from_slice(&src_mac);
    if kind == 3 {
        // ARP request
        bytes.extend_from_slice(&0x0806u16.to_be_bytes());
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&0x0800u16.to_be_bytes());
        bytes.push(6);
        bytes.push(4);
        bytes.extend_from_slice(&1u16.to_be_bytes());
        bytes.extend_from_slice(&src_mac);
        bytes.extend_from_slice(&[10, 1, 0, 1 + (index % 4) as u8]);
        bytes.extend_from_slice(&[0; 6]);
        bytes.extend_from_slice(&[10, 1, 0, 200]);
        return bytes;
    }
    bytes.extend_from_slice(&0x0800u16.to_be_bytes());
    let (proto, transport_len) = match kind {
        0 => (6u8, 20usize), // TCP
        1 => (17u8, 8usize), // UDP
        _ => (1u8, 8usize),  // ICMP
    };
    let total_len = 20 + transport_len;
    let src_ip = [10, (index % 2) as u8, 0, 1 + (index % 4) as u8];
    let dst_ip = [192, 168, (index % 3) as u8, 10 + (index % 5) as u8];
    bytes.extend_from_slice(&[
        0x45,
        0,
        (total_len >> 8) as u8,
        total_len as u8,
        (index >> 8) as u8,
        index as u8,
        0x40,
        0,
        64,
        proto,
        0,
        0,
    ]);
    bytes.extend_from_slice(&src_ip);
    bytes.extend_from_slice(&dst_ip);
    match kind {
        0 => {
            let sp = 30_000 + (index % 10) as u16;
            let dp = if index % 8 == 0 { 443u16 } else { 80u16 };
            bytes.extend_from_slice(&sp.to_be_bytes());
            bytes.extend_from_slice(&dp.to_be_bytes());
            bytes.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x10, 0x20, 0, 0, 0, 0, 0]);
        }
        1 => {
            let sp = 40_000 + (index % 10) as u16;
            let dp = 53u16;
            bytes.extend_from_slice(&sp.to_be_bytes());
            bytes.extend_from_slice(&dp.to_be_bytes());
            bytes.extend_from_slice(&[0, 8, 0, 0]);
        }
        _ => {
            // ICMP echo request
            bytes.extend_from_slice(&[8, 0, 0, 0, 0, 1, 0, (index & 0xff) as u8]);
        }
    }
    bytes
}

fn write_synthetic_pcap(path: &Path, frames: usize, spacing_us: u64) -> Result<()> {
    let mut file = File::create(path)?;
    file.write_all(&[0xd4, 0xc3, 0xb2, 0xa1])?;
    file.write_all(&2u16.to_le_bytes())?;
    file.write_all(&4u16.to_le_bytes())?;
    file.write_all(&0i32.to_le_bytes())?;
    file.write_all(&0u32.to_le_bytes())?;
    file.write_all(&65_535u32.to_le_bytes())?;
    file.write_all(&1u32.to_le_bytes())?;
    for i in 0..frames {
        let mut pkt = synthetic_ipv4_frame(i);
        let orig_len = pkt.len() as u32 + if i % 11 == 0 { 20 } else { 0 };
        if i % 11 == 0 && pkt.len() > 20 {
            // Keep truncated indicator realistic: orig_len > caplen
            pkt.truncate(pkt.len());
        }
        let total_us = 1_700_000_000_000_000u64 + (i as u64) * spacing_us;
        let sec = (total_us / 1_000_000) as u32;
        let usec = (total_us % 1_000_000) as u32;
        file.write_all(&sec.to_le_bytes())?;
        file.write_all(&usec.to_le_bytes())?;
        file.write_all(&(pkt.len() as u32).to_le_bytes())?;
        file.write_all(&orig_len.to_le_bytes())?;
        file.write_all(&pkt)?;
    }
    Ok(())
}

fn mixed_endian_pcapng_bytes() -> Vec<u8> {
    let make_section = |big: bool, sec_ts_base: u32, count: usize| -> Vec<u8> {
        let u16b = |v: u16| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let u32b = |v: u32| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let block = |t: u32, body: &[u8]| {
            let len = (body.len() + 12) as u32;
            let mut b = Vec::new();
            b.extend(u32b(t));
            b.extend(u32b(len));
            b.extend(body);
            b.extend(u32b(len));
            b
        };
        let option = |b: &mut Vec<u8>, typ: u16, val: &[u8]| {
            b.extend(u16b(typ));
            b.extend(u16b(val.len() as u16));
            b.extend(val);
            while b.len() % 4 != 0 {
                b.push(0);
            }
        };
        let mut sh = Vec::new();
        sh.extend(u32b(0x1a2b3c4d));
        sh.extend(u16b(1));
        sh.extend(u16b(0));
        sh.extend([255; 8]);
        let mut idb = Vec::new();
        idb.extend(u16b(1)); // Ethernet
        idb.extend(u16b(0));
        idb.extend(u32b(65535));
        option(&mut idb, 9, &[6]); // microseconds
        idb.extend([0; 4]);
        let mut out = block(0x0a0d0d0a, &sh);
        out.extend(block(1, &idb));
        for i in 0..count {
            let pkt = synthetic_ipv4_frame(i);
            let ticks: u64 = (u64::from(sec_ts_base) * 1_000_000) + (i as u64) * 50_000;
            let mut epb = Vec::new();
            epb.extend(u32b(0)); // iface 0
            epb.extend(u32b((ticks >> 32) as u32));
            epb.extend(u32b(ticks as u32));
            epb.extend(u32b(pkt.len() as u32));
            epb.extend(u32b(pkt.len() as u32));
            epb.extend(&pkt);
            while epb.len() % 4 != 0 {
                epb.push(0);
            }
            out.extend(block(6, &epb));
        }
        out
    };
    let mut bytes = make_section(false, 1_700_000_000, 12);
    bytes.extend(make_section(true, 1_700_000_100, 8));
    bytes
}

#[test]
fn extractor_matches_core_capture_on_all_fixtures() -> Result<()> {
    for name in [
        "demo_traffic.pcap",
        "timeline_edge_cases.pcapng",
        "coursework_attribution.pcapng",
        "protocol_decode_cases.pcapng",
    ] {
        let raw = fs::read(fixture_path(name))?;
        let cap = Capture::from_bytes(raw)?;
        for packet in &cap.packets {
            let idx = extract_for_index(packet.linktype, &packet.data);
            assert_eq!(
                idx.protocol, packet.protocol,
                "fixture {name} id {}",
                packet.arrival
            );
            let row = extract_for_row(packet.linktype, &packet.data);
            assert_eq!(row.summary.protocol, packet.protocol);
            assert_eq!(row.summary.summary, packet.summary);
            let from_pkt = ListRow::from_packet(packet);
            assert_eq!(row.source_ip, from_pkt.source_ip, "fixture {name}");
            assert_eq!(
                row.destination_ip, from_pkt.destination_ip,
                "fixture {name}"
            );
            assert_eq!(row.source_mac, from_pkt.source_mac, "fixture {name}");
            assert_eq!(
                row.destination_mac, from_pkt.destination_mac,
                "fixture {name}"
            );
        }
    }
    Ok(())
}

#[test]
fn list_row_ports_match_observations_packets_and_legacy_json() -> Result<()> {
    let temp = Temp::new()?;
    let input = temp.0.join("ports.pcap");
    let index = temp.0.join("index");
    write_synthetic_pcap(&input, 4, 1)?;
    let capture = Capture::open(&input)?;
    let mut stream = FileCaptureStream::new(Cursor::new(fs::read(&input)?))?;
    import::capture_offsets(&input, &index)?;
    let page = History::open(&index)?.snapshot(|s| {
        s.page(
            Scope::Timed {
                section: 0,
                from: 0,
                to: i128::from(i64::MAX),
            },
            Filter::default(),
            Order::Arrival,
            None,
        )
    })?;
    let ports = [
        (Some(30_000), Some(443)),
        (Some(40_001), Some(53)),
        (None, None),
        (None, None),
    ];
    assert_eq!(page.rows.len(), ports.len());
    for (id, row) in page.rows.iter().enumerate() {
        let frame = stream.next_frame()?.unwrap();
        assert_eq!((row.source_port, row.destination_port), ports[id]);
        assert_eq!(
            row,
            &ListRow::from_observation(id as i64, &frame.observation)?
        );
        assert_eq!(row, &ListRow::from_packet(&capture.packets[id]));
    }
    let mut legacy = serde_json::to_value(&page.rows[0])?;
    let obj = legacy.as_object_mut().unwrap();
    assert_eq!(obj.remove("source_port"), Some(serde_json::json!(30_000)));
    assert_eq!(obj.remove("destination_port"), Some(serde_json::json!(443)));
    let row: ListRow = serde_json::from_value(legacy)?;
    assert_eq!((row.source_port, row.destination_port), (None, None));
    Ok(())
}

#[test]
fn classic_pcap_roundtrip_and_copy_original() -> Result<()> {
    let temp = Temp::new()?;
    let input = fixture_path("demo_traffic.pcap");
    let expected = Capture::open(&input)?;
    let db_dir = temp.0.join("db");

    let (count, _) = import::capture_offsets(&input, &db_dir)?;
    assert_eq!(count, expected.packets.len());

    let local = LocalHistory::open(&db_dir)?;
    let catalog = local.catalog()?;
    assert!(!catalog.is_pcapng);
    assert_eq!(catalog.frames, expected.packets.len() as u64);
    assert_eq!(catalog.sections.len(), 1);
    assert!(!catalog.has_process_or_direction);

    let mut copied = Vec::new();
    local.copy_original(&mut copied)?;
    assert_eq!(copied, fs::read(&input)?);

    for (i, pkt) in expected.packets.iter().enumerate() {
        let detail = local.detail((i as u64) + 1)?;
        assert_eq!(detail.packet.data, pkt.data);
        assert_eq!(detail.packet.timestamp_ns, pkt.timestamp_ns);
        assert_eq!(detail.packet.protocol, pkt.protocol);
        assert!(detail.locator.is_some());
    }
    Ok(())
}

#[test]
fn multisection_mixed_endian_pcapng_roundtrip() -> Result<()> {
    let temp = Temp::new()?;
    let input = temp.0.join("mixed.pcapng");
    let raw = mixed_endian_pcapng_bytes();
    fs::write(&input, &raw)?;
    let expected = Capture::from_bytes(raw.clone())?;

    let db_dir = temp.0.join("db");
    let (count, _) = import::capture_offsets(&input, &db_dir)?;
    assert_eq!(count, 20);

    let local = LocalHistory::open(&db_dir)?;
    let catalog = local.catalog()?;
    assert!(catalog.is_pcapng);
    assert_eq!(catalog.sections.len(), 2);
    assert_eq!(catalog.sections[0].section, 0);
    assert_eq!(catalog.sections[0].frames, 12);
    assert_eq!(catalog.sections[1].section, 1);
    assert_eq!(catalog.sections[1].frames, 8);

    for (i, pkt) in expected.packets.iter().enumerate() {
        let detail = local.detail((i as u64) + 1)?;
        assert_eq!(detail.packet.section, pkt.section);
        assert_eq!(detail.packet.data, pkt.data);
        assert_eq!(detail.packet.timestamp_ns, pkt.timestamp_ns);
    }
    Ok(())
}

#[test]
fn attributed_pcapng_is_supported_in_catalog_and_queries() -> Result<()> {
    let temp = Temp::new()?;
    let input = fixture_path("coursework_attribution.pcapng");
    let expected = Capture::open(&input)?;
    let db_dir = temp.0.join("db");

    import::capture_offsets(&input, &db_dir)?;
    let local = LocalHistory::open(&db_dir)?;
    let catalog = local.catalog()?;
    assert!(catalog.is_pcapng);
    assert!(catalog.has_process_or_direction);
    assert_eq!(catalog.frames, expected.packets.len() as u64);

    let sec = catalog.sections[0];
    let from = i128::from(sec.first_ns);
    let to = i128::from(sec.last_ns) + 1;

    // Verify detail preserves exact attribution and direction for every packet.
    let mut expected_outbound = 0u64;
    let mut expected_inbound = 0u64;
    let mut sample_pid: Option<i32> = None;
    let mut sample_name: Option<String> = None;
    for (i, pkt) in expected.packets.iter().enumerate() {
        let detail = local.detail((i as u64) + 1)?;
        assert_eq!(detail.packet.data, pkt.data);
        assert_eq!(detail.attribution, expected.attribution(i));
        assert_eq!(detail.direction, expected.packet_direction(i));
        if detail.direction == Some(PacketDirection::Outbound) {
            expected_outbound += 1;
        }
        if detail.direction == Some(PacketDirection::Inbound) {
            expected_inbound += 1;
        }
        if sample_pid.is_none() {
            sample_pid = detail
                .attribution
                .as_ref()
                .and_then(|a| a.process.as_ref()?.pid);
        }
        if sample_name.is_none() {
            sample_name = detail
                .attribution
                .as_ref()
                .and_then(|a| a.process.as_ref()?.name.clone());
        }
    }

    let outbound_expr = QueryExpr::Direction(PacketDirection::Outbound);
    let inbound_expr = QueryExpr::Direction(PacketDirection::Inbound);
    assert_eq!(
        local.count_matching(Query {
            section: sec.section,
            from,
            to,
            filter: Predicate::Expression(&outbound_expr),
        })?,
        expected_outbound
    );
    assert_eq!(
        local.count_matching(Query {
            section: sec.section,
            from,
            to,
            filter: Predicate::Expression(&inbound_expr),
        })?,
        expected_inbound
    );

    if let Some(pid) = sample_pid {
        let expected_pid_count = (0..expected.packets.len())
            .filter(|&i| expected.attribution(i).and_then(|a| a.process?.pid) == Some(pid))
            .count() as u64;
        let expr = QueryExpr::ProcessId(pid);
        assert_eq!(
            local.count_matching(Query {
                section: sec.section,
                from,
                to,
                filter: Predicate::Expression(&expr),
            })?,
            expected_pid_count
        );
    }

    if let Some(name) = sample_name {
        let expected_name_count = (0..expected.packets.len())
            .filter(|&i| {
                expected
                    .attribution(i)
                    .and_then(|a| a.process?.name)
                    .as_deref()
                    == Some(name.as_str())
            })
            .count() as u64;
        let expr = QueryExpr::ProcessName(name);
        assert_eq!(
            local.count_matching(Query {
                section: sec.section,
                from,
                to,
                filter: Predicate::Expression(&expr),
            })?,
            expected_name_count
        );
    }
    Ok(())
}

#[test]
fn time_grid_and_query_expr_match_rust_oracle_exactly() -> Result<()> {
    let temp = Temp::new()?;
    let pcap = temp.0.join("synth.pcap");
    // 250 frames spaced by 37ms (~9.25 seconds) -> exercises both 100ms & 1s grid cells + unaligned edges!
    write_synthetic_pcap(&pcap, 250, 37_000)?;
    let cap = Capture::open(&pcap)?;

    let db_dir = temp.0.join("db");
    import::capture_offsets(&pcap, &db_dir)?;
    let local = LocalHistory::open(&db_dir)?;
    let cat = local.catalog()?;
    let sec = cat.sections[0];
    let full_from = i128::from(sec.first_ns);
    let full_to = i128::from(sec.last_ns) + 1;

    // 1. Verify time_grid-accelerated buckets vs exact Rust oracle across
    //    aligned, unaligned, wide (1s grid), medium (100ms grid), narrow (raw),
    //    unfiltered, and case-insensitive protocol filters!
    let windows = [
        (full_from, full_to, 1_000_000_000i128), // 1s unaligned
        (full_from, full_to, 250_000_000i128),   // 250ms unaligned
        (full_from, full_to, 50_000_000i128),    // 50ms narrow (single-SQL raw)
        (
            full_from + 123_456_789,
            full_to - 45_678_901,
            333_333_333i128,
        ), // totally unaligned
        (
            1_700_000_000_000_000_000i128,
            1_700_000_010_000_000_000i128,
            1_000_000_000i128,
        ), // aligned 1s
    ];

    for (from, to, width) in windows {
        for proto in [
            None,
            Some("TCP"),
            Some("tcp"),
            Some("icmpv4"),
            Some("UDP"),
            Some("ARP"),
        ] {
            let actual = local.protocol_buckets(
                Query {
                    section: 0,
                    from,
                    to,
                    filter: Predicate::Protocol(proto),
                },
                width,
                || false,
            )?;

            // Build exact Rust oracle.
            let mut oracle: BTreeMap<i128, BTreeMap<String, u64>> = BTreeMap::new();
            let mut wire:BTreeMap<i128,BTreeMap<String,u64>>=BTreeMap::new();
            let mut oracle_count = 0u64;
            let mut oracle_facets: BTreeMap<String, (u64, u64)> = BTreeMap::new();
            for pkt in &cap.packets {
                let ts = pkt.timestamp_ns.unwrap();
                if ts < from || ts >= to {
                    continue;
                }
                if let Some(p) = proto {
                    let target = if p.eq_ignore_ascii_case("icmpv4") {
                        "ICMP"
                    } else {
                        p
                    };
                    if !pkt.protocol.eq_ignore_ascii_case(target) {
                        continue;
                    }
                }
                oracle_count += 1;
                let bin_idx = (ts - from) / width;
                let bin_start = from + bin_idx * width;
                *oracle
                    .entry(bin_start)
                    .or_default()
                    .entry(pkt.protocol.clone())
                    .or_insert(0) += 1;
                *wire.entry(bin_start).or_default().entry(pkt.protocol.clone()).or_default() += u64::from(pkt.original_len);
                let fe = oracle_facets.entry(pkt.protocol.clone()).or_insert((0, 0));
                fe.0 += 1;
                fe.1 += pkt.data.len() as u64;
            }

            let actual_bytes=actual.iter().map(|bin|(bin.start_ns,bin.wire_bytes.clone())).collect::<BTreeMap<_,_>>();
            assert_eq!(actual_bytes,wire,"wire length mismatch for proto={proto:?} width={width}");
            let actual_map: BTreeMap<i128, BTreeMap<String, u64>> =
                actual.into_iter().map(|b| (b.start_ns, b.counts)).collect();
            assert_eq!(
                actual_map, oracle,
                "buckets mismatch for proto={proto:?} width={width}"
            );

            let actual_count = local.count_matching(Query {
                section: 0,
                from,
                to,
                filter: Predicate::Protocol(proto),
            })?;
            assert_eq!(
                actual_count, oracle_count,
                "count mismatch for proto={proto:?}"
            );

            let actual_facets = local.protocol_facets(Query {
                section: 0,
                from,
                to,
                filter: Predicate::Protocol(proto),
            })?;
            let mut expected_facets: Vec<_> = oracle_facets
                .into_iter()
                .map(|(p, (c, b))| (p, c, b))
                .collect();
            expected_facets.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            assert_eq!(
                actual_facets, expected_facets,
                "facets mismatch for proto={proto:?}"
            );
        }
    }

    // 2. Verify expanded QueryExpr variants against Rust oracle!
    let exprs: Vec<(
        &str,
        QueryExpr,
        Box<dyn Fn(&protocol_analyzer_core::Packet) -> bool>,
    )> = vec![
        (
            "case_insensitive_tcp",
            QueryExpr::Protocol("tcp".into()),
            Box::new(|p| p.protocol.eq_ignore_ascii_case("TCP")),
        ),
        (
            "not_tcp",
            QueryExpr::Not(Box::new(QueryExpr::Protocol("TCP".into()))),
            Box::new(|p| !p.protocol.eq_ignore_ascii_case("TCP")),
        ),
        (
            "dst_port_443",
            QueryExpr::Port {
                port_start: 443,
                port_end: 443,
                side: Side::Destination,
            },
            Box::new(|p| extract_for_index(p.linktype, &p.data).dst_port == Some(443)),
        ),
        (
            "not_dst_port_443_handles_null_ports",
            QueryExpr::Not(Box::new(QueryExpr::Port {
                port_start: 443,
                port_end: 443,
                side: Side::Destination,
            })),
            Box::new(|p| extract_for_index(p.linktype, &p.data).dst_port != Some(443)),
        ),
        (
            "port_range_either",
            QueryExpr::Port {
                port_start: 50,
                port_end: 100,
                side: Side::Either,
            },
            Box::new(|p| {
                let ex = extract_for_index(p.linktype, &p.data);
                ex.src_port.is_some_and(|v| (50..=100).contains(&v))
                    || ex.dst_port.is_some_and(|v| (50..=100).contains(&v))
            }),
        ),
        (
            "cidr_10_0_0_0_slash_16_source",
            QueryExpr::AddressRange {
                low: vec![10, 0, 0, 0],
                high: vec![10, 0, 255, 255],
                side: Side::Source,
            },
            Box::new(|p| {
                let ex = extract_for_index(p.linktype, &p.data);
                ex.endpoints.iter().any(|(a, sides)| {
                    sides & 1 != 0
                        && a.as_bytes().len() == 4
                        && a.as_bytes() >= [10, 0, 0, 0].as_slice()
                        && a.as_bytes() <= [10, 0, 255, 255].as_slice()
                })
            }),
        ),
        (
            "exact_mac_either",
            QueryExpr::Address {
                address: vec![0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
                side: Side::Either,
            },
            Box::new(|p| {
                let ex = extract_for_index(p.linktype, &p.data);
                ex.endpoints
                    .iter()
                    .any(|(a, _)| a.as_bytes() == [0x02, 0x00, 0x00, 0x00, 0x00, 0x01])
            }),
        ),
        (
            "truncated_true",
            QueryExpr::Truncated(true),
            Box::new(|p| p.data.len() < p.original_len as usize),
        ),
        (
            "truncated_false",
            QueryExpr::Truncated(false),
            Box::new(|p| p.data.len() >= p.original_len as usize),
        ),
        (
            "captured_len_range",
            QueryExpr::CapturedLen { min: 40, max: 45 },
            Box::new(|p| (40..=45).contains(&(p.data.len() as u32))),
        ),
        (
            "linktype_eth_and_iface_0",
            QueryExpr::All(vec![QueryExpr::LinkType(1), QueryExpr::Interface(0)]),
            Box::new(|p| p.linktype == 1 && p.interface_id == 0),
        ),
        (
            "compound_any_with_not",
            QueryExpr::Any(vec![
                QueryExpr::All(vec![
                    QueryExpr::Protocol("tcp".into()),
                    QueryExpr::Port {
                        port_start: 443,
                        port_end: 443,
                        side: Side::Destination,
                    },
                ]),
                QueryExpr::Protocol("arp".into()),
            ]),
            Box::new(|p| {
                (p.protocol == "TCP"
                    && extract_for_index(p.linktype, &p.data).dst_port == Some(443))
                    || p.protocol == "ARP"
            }),
        ),
    ];

    for (label, expr, pred) in &exprs {
        let expected_ids: Vec<i64> = cap
            .packets
            .iter()
            .filter(|p| pred(p))
            .map(|p| p.arrival as i64)
            .collect();

        let query = Query {
            section: 0,
            from: full_from,
            to: full_to,
            filter: Predicate::Expression(expr),
        };
        let actual_count = local.count_matching(query)?;
        assert_eq!(
            actual_count,
            expected_ids.len() as u64,
            "count failed for {label}"
        );

        // Verify single-SQL bucketing sum equals count!
        let bins = local.protocol_buckets(query, 500_000_000, || false)?;
        let bin_sum: u64 = bins.iter().flat_map(|b| b.counts.values()).sum();
        assert_eq!(
            bin_sum,
            expected_ids.len() as u64,
            "bucket sum failed for {label}"
        );

        // Verify facets sum equals count!
        let facets = local.protocol_facets(query)?;
        let facet_sum: u64 = facets.iter().map(|(_, c, _)| *c).sum();
        assert_eq!(
            facet_sum,
            expected_ids.len() as u64,
            "facet sum failed for {label}"
        );

        // Verify full pagination in newest-first order matches expected IDs reversed!
        let mut collected = Vec::new();
        let mut before = None;
        loop {
            let page = local.packets(query, before)?;
            collected.extend(page.rows.iter().map(|r| r.id));
            before = page.next_before;
            if before.is_none() {
                break;
            }
        }
        let mut expected_rev = expected_ids.clone();
        expected_rev.reverse();
        assert_eq!(collected, expected_rev, "pagination failed for {label}");
    }

    // Verify adjacent_packets (Older & Newer) and step / replay_packets.
    let q_all = Query {
        section: 0,
        from: full_from,
        to: full_to,
        filter: Predicate::Protocol(None),
    };
    let page1 = local.packets(q_all, None)?;
    assert_eq!(page1.rows.len(), 64);
    assert_eq!(page1.rows[0].id, 249);
    let older = local.adjacent_packets(q_all, PacketEdge::Older(200))?;
    assert_eq!(older.rows.first().unwrap().id, 198);
    assert!(older.more);
    let newer = local.adjacent_packets(q_all, PacketEdge::Newer(200))?;
    assert_eq!(newer.rows.last().unwrap().id, 200);
    assert_eq!(newer.rows.first().unwrap().id, 249);
    assert!(!newer.more);

    let first_step = local.step(q_all, full_from, None, true)?.unwrap();
    assert_eq!(first_step.1, 1);
    let second_step = local
        .step(q_all, full_from, Some(first_step), true)?
        .unwrap();
    assert_eq!(second_step.1, 2);
    let back_step = local
        .step(q_all, full_from, Some(second_step), false)?
        .unwrap();
    assert_eq!(back_step, first_step);

    let replay = local.replay_packets(q_all, Some(second_step))?;
    assert_eq!(replay.len(), 2);
    assert_eq!(replay[0].id, 0);
    assert_eq!(replay[1].id, 1);
    Ok(())
}

#[test]
fn overflow_i128_timestamps_and_untimed_frames_preserve_exact_precision() -> Result<()> {
    let temp = Temp::new()?;
    let dir = temp.0.join("history");
    let mut writer = Writer::create(&dir, "live", true)?;

    let make_obs = |section, ticks, rate, offset, data: Vec<u8>| ObservedFrame {
        observation: Observation {
            timestamp_ticks: ticks,
            ticks_per_second: Some(rate),
            timestamp_offset_seconds: Some(offset),
            interface_id: 2,
            section,
            linktype: 1,
            original_len: data.len() as u32 + 4,
            data,
        },
        attribution: Some(ProcessAttribution {
            process: Some(ProcessIdentity {
                pid: Some(42),
                name: Some("worker".into()),
            }),
            effective_process: None,
        }),
        direction: Some(PacketDirection::Outbound),
    };

    // Frame 0: negative timestamp (-5s + 2ns)
    // Frame 1: untimed (None)
    // Frame 2: huge i128 timestamp > i64::MAX (u64::MAX ticks at 1 MHz = 18_446_744_073_709_551_615_000 ns)
    // Frame 3: negative overflow < i64::MIN (ticks=0, offset=i64::MIN/10)
    let mut frames = vec![
        make_obs(7, Some(4), 2_000_000_000, -5, vec![1, 2, 3]),
        make_obs(7, None, 2_000_000_000, -5, vec![]),
        make_obs(7, Some(u64::MAX), 1_000_000, 0, vec![4, 5]),
        make_obs(7, Some(0), 1_000_000, -10_000_000_000, vec![6]),
    ]
    .into_iter();
    assert_eq!(writer.append(|| Ok(frames.next()))?, 4);

    let history = History::open(&dir)?;
    history.snapshot(|snap| {
        assert_eq!(snap.inventory()?.frames, 4);

        let d0 = snap.detail(0)?.unwrap();
        assert_eq!(d0.packet.timestamp_ns, Some(-4_999_999_998));

        let d1 = snap.detail(1)?.unwrap();
        assert_eq!(d1.packet.timestamp_ns, None);

        let d2 = snap.detail(2)?.unwrap();
        let expected_huge = i128::from(u64::MAX) * 1_000;
        assert_eq!(d2.packet.timestamp_ns, Some(expected_huge));

        let d3 = snap.detail(3)?.unwrap();
        let expected_neg_huge = -10_000_000_000i128 * 1_000_000_000;
        assert_eq!(d3.packet.timestamp_ns, Some(expected_neg_huge));

        let (lo, hi) = snap.time_bounds(7)?.unwrap();
        assert_eq!(lo, expected_neg_huge);
        assert_eq!(hi, expected_huge);

        let untimed = snap.page(
            Scope::Untimed { section: 7 },
            Filter::default(),
            Order::Time,
            None,
        )?;
        assert_eq!(untimed.rows.len(), 1);
        assert_eq!(untimed.rows[0].id, 1);
        assert_eq!(untimed.rows[0].timestamp_ns, None);
        Ok(())
    })
}

#[test]
fn active_index_committed_prefix_isolation_and_seal() -> Result<()> {
    let temp = Temp::new()?;
    let raw_path = temp.0.join("live.pcapng");
    let index_dir = temp.0.join("active-index");

    // Build a valid 2-section PCAPNG buffer we can append incrementally.
    let all_bytes = mixed_endian_pcapng_bytes();
    let mut stream = FileCaptureStream::new(Cursor::new(&all_bytes))?;
    let mut all_frames = Vec::new();
    while let Some(frame) = stream.next_frame()? {
        all_frames.push(frame);
    }
    let meta = stream.metadata().unwrap();
    assert_eq!(all_frames.len(), 20);

    // Find byte boundary after the first 12 frames (end of section 0).
    let mut sec1_start = 0usize;
    for pos in 1..all_bytes.len() - 4 {
        if all_bytes[pos..pos + 4] == [0x0a, 0x0d, 0x0d, 0x0a] {
            sec1_start = pos;
            break;
        }
    }
    assert!(sec1_start > 0);

    let mut recorder = OpenOptions::new()
        .create_new(true)
        .write(true)
        .read(true)
        .open(&raw_path)?;
    let reader_handle = File::open(&raw_path)?;
    let sync_handle = recorder.try_clone()?;

    let mut active = ActiveIndex::start(&index_dir, reader_handle, sync_handle)?;

    // Commit first 12 frames (section 0).
    recorder.write_all(&all_bytes[..sec1_start])?;
    recorder.flush()?;
    let prefix1 = active.commit(all_frames[..12].to_vec())?;
    assert_eq!(prefix1.frames(), 12);
    assert_eq!(prefix1.bytes(), sec1_start as u64);
    assert!(!prefix1.is_finished());

    // Open LocalHistory pinned to prefix1!
    let mut local = LocalHistory::open_active(prefix1.clone())?;
    assert_eq!(local.catalog()?.frames, 12);

    // Append remaining 8 frames (section 1) to recorder & commit prefix2.
    recorder.write_all(&all_bytes[sec1_start..])?;
    recorder.flush()?;
    let prefix2 = active.commit(all_frames[12..].to_vec())?;
    assert_eq!(prefix2.frames(), 20);

    // While still pinned to prefix1, local MUST still only see 12 frames (snapshot isolation)!
    assert_eq!(local.catalog()?.frames, 12);
    assert!(local.detail(13).is_err());
    let mut copy1 = Vec::new();
    local.copy_original(&mut copy1)?;
    assert_eq!(copy1, &all_bytes[..sec1_start]);

    // Pin to prefix2 and verify all 20 frames become visible!
    local.pin_active(prefix2)?;
    assert_eq!(local.catalog()?.frames, 20);
    assert_eq!(
        local.detail(20)?.packet.data,
        all_frames[19].observation.data
    );

    // Finish and seal.
    let final_prefix = active.finish(&FileStreamMetadata {
        format: meta.format,
        source: meta.source,
        metadata_origin: meta.metadata_origin,
        stop_reason: meta.stop_reason,
        quality: Quality {
            dropped: Knowledge::Unknown,
            application_dropped: Knowledge::Unknown,
            filtered: Knowledge::Unknown,
            truncated: meta.quality.truncated,
        },
    })?;
    assert!(final_prefix.is_finished());
    assert_eq!(final_prefix.bytes(), all_bytes.len() as u64);
    Ok(())
}

#[test]
fn cache_warm_hit_invalidation_eviction_and_scratch_fallback() -> Result<()> {
    let temp = Temp::new()?;
    let cache_root = temp.0.join("cache");
    let pcap_a = temp.0.join("a.pcap");
    let pcap_b = temp.0.join("b.pcap");
    let pcap_c = temp.0.join("c.pcap");
    write_synthetic_pcap(&pcap_a, 30, 10_000)?;
    write_synthetic_pcap(&pcap_b, 40, 10_000)?;
    write_synthetic_pcap(&pcap_c, 50, 10_000)?;

    let policy = CachePolicy {
        max_slots: 2,
        max_total_bytes: 64 * 1024 * 1024,
        max_source_bytes: 64 * 1024 * 1024,
        verify_full_hash: true,
    };

    // 1. Cold build on pcap_a.
    let open1 = LocalHistory::open_or_import_cached(&pcap_a, Some(&cache_root), policy)?;
    assert_eq!(open1.outcome, CacheOutcome::ColdBuild);
    assert_eq!(open1.history.catalog()?.frames, 30);
    let slot_a = open1.store_dir.clone();
    drop(open1);

    // 2. Warm hit on unmodified pcap_a.
    let open2 = LocalHistory::open_or_import_cached(&pcap_a, Some(&cache_root), policy)?;
    assert_eq!(open2.outcome, CacheOutcome::WarmHit);
    assert_eq!(open2.store_dir, slot_a);
    assert_eq!(open2.history.catalog()?.frames, 30);
    drop(open2);

    // 3. Modify pcap_a in-place -> MUST invalidate cache and cold-rebuild!
    write_synthetic_pcap(&pcap_a, 35, 10_000)?;
    let open3 = LocalHistory::open_or_import_cached(&pcap_a, Some(&cache_root), policy)?;
    assert_eq!(open3.outcome, CacheOutcome::ColdBuild);
    assert_eq!(open3.history.catalog()?.frames, 35);
    drop(open3);

    // 4. Add pcap_b and pcap_c -> max_slots=2 evicts oldest slots!
    let _b = LocalHistory::open_or_import_cached(&pcap_b, Some(&cache_root), policy)?;
    let _c = LocalHistory::open_or_import_cached(&pcap_c, Some(&cache_root), policy)?;
    let slot_count = fs::read_dir(cache_root.join("slots"))?.count();
    assert!(
        slot_count <= 2,
        "expected LRU eviction to enforce max_slots=2, got {slot_count}"
    );

    // 5. Scratch fallback when cache_root is None -> cleans up scratch dir on Drop!
    let scratch_open = LocalHistory::open_or_import_cached(&pcap_b, None, policy)?;
    assert_eq!(scratch_open.outcome, CacheOutcome::ScratchFallback);
    assert_eq!(scratch_open.history.catalog()?.frames, 40);
    let scratch_path = scratch_open.store_dir.clone();
    assert!(scratch_path.exists());
    drop(scratch_open);
    assert!(
        !scratch_path.exists(),
        "scratch fallback directory must be cleaned up on Drop"
    );

    Ok(())
}

#[test]
fn ipv6_cidr_anti_leakage_cancellation_and_protocol_decode_fixture() -> Result<()> {
    let temp = Temp::new()?;

    // 1. Roundtrip `protocol_decode_cases.pcapng` and verify every frame detail.
    let proto_fixture = fixture_path("protocol_decode_cases.pcapng");
    let expected = Capture::open(&proto_fixture)?;
    let proto_db = temp.0.join("proto-db");
    let (imported, _) = import::capture_offsets(&proto_fixture, &proto_db)?;
    assert_eq!(imported, expected.packets.len());
    let local = LocalHistory::open(&proto_db)?;
    let cat = local.catalog()?;
    assert_eq!(cat.frames, expected.packets.len() as u64);
    for (i, pkt) in expected.packets.iter().enumerate() {
        let d = local.detail((i as u64) + 1)?;
        assert_eq!(d.packet.data, pkt.data);
        assert_eq!(d.packet.protocol, pkt.protocol);
    }

    // 2. Verify cancellation callback aborts protocol_buckets cleanly.
    let sec = cat.sections[0];
    let err = local.protocol_buckets(
        Query {
            section: sec.section,
            from: i128::from(sec.first_ns),
            to: i128::from(sec.last_ns) + 1,
            filter: Predicate::Protocol(None),
        },
        1_000_000_000,
        || true,
    );
    assert!(err.is_err(), "cancelled query must return an error");

    // 3. Verify `AddressRange` checks `length(address)` so 6-byte MAC `[10, 0, 0, 1, 0, 0]`
    //    NEVER leaks into 4-byte IPv4 CIDR `10.0.0.0/8` (`[10,0,0,0]..=[10,255,255,255]`),
    //    and IPv6 CIDR matches only IPv6 addresses!
    let mixed_dir = temp.0.join("cidr-db");
    let mut writer = Writer::create(&mixed_dir, "live", true)?;

    // Frame 0: Ethernet frame with MAC 0a:00:00:01:00:00 -> 0a:00:00:02:00:00, IPv4 192.168.1.1 -> 192.168.1.2
    let mut f0 = vec![
        0x0a, 0x00, 0x00, 0x02, 0x00, 0x00, // dst MAC starting with 0x0a (=10)!
        0x0a, 0x00, 0x00, 0x01, 0x00, 0x00, // src MAC starting with 0x0a (=10)!
        0x08, 0x00, // IPv4
        0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x40, 0x00, 64, 17, 0, 0, 192, 168, 1,
        1, // src IP (NOT in 10.0.0.0/8!)
        192, 168, 1, 2, // dst IP (NOT in 10.0.0.0/8!)
        0x10, 0x00, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00,
    ];
    // Frame 1: IPv6 over Ethernet: 2001:db8::1 -> 2001:db8::2, TCP 50000 -> 443
    let mut f1 = vec![
        0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1, 0x86, 0xdd, // IPv6
        0x60, 0, 0, 0, 0, 20, 6, 64, // v6, payload_len=20, next=TCP
    ];
    f1.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    f1.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    f1.extend_from_slice(&50_000u16.to_be_bytes());
    f1.extend_from_slice(&443u16.to_be_bytes());
    f1.extend_from_slice(&[0; 16]);
    // Frame 2: Malformed/partial (truncated Ethernet)
    let f2 = vec![0xaa, 0xbb, 0xcc];

    let obs = |ticks, data: Vec<u8>| ObservedFrame {
        observation: Observation {
            timestamp_ticks: Some(ticks),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        },
        attribution: None,
        direction: None,
    };
    let mut items = vec![
        obs(1_000, std::mem::take(&mut f0)),
        obs(2_000, f1),
        obs(3_000, f2),
    ]
    .into_iter();
    assert_eq!(writer.append(|| Ok(items.next()))?, 3);

    let history = History::open(&mixed_dir)?;
    history.snapshot(|snap| {
        let scope = Scope::Timed {
            section: 0,
            from: 0,
            to: 10_000_000,
        };
        // 4-byte IPv4 CIDR 10.0.0.0/8 must NOT match frame 0's 6-byte MAC 0a:00:00:01:00:00!
        let ipv4_cidr = QueryExpr::AddressRange {
            low: vec![10, 0, 0, 0],
            high: vec![10, 255, 255, 255],
            side: Side::Either,
        };
        let p = snap.page_expression(scope, &ipv4_cidr, Order::Arrival, None)?;
        assert!(
            p.rows.is_empty(),
            "6-byte MAC must not leak into 4-byte IPv4 CIDR"
        );

        // 16-byte IPv6 CIDR 2001:db8::/32 matches frame 1 only!
        let ipv6_cidr = QueryExpr::AddressRange {
            low: vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            high: vec![
                0x20, 0x01, 0x0d, 0xb8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                0xff, 0xff,
            ],
            side: Side::Source,
        };
        let p6 = snap.page_expression(scope, &ipv6_cidr, Order::Arrival, None)?;
        assert_eq!(p6.rows.len(), 1);
        assert_eq!(p6.rows[0].id, 1);

        // `QueryExpr::Protocol("Malformed/partial")` must exclude unrecognized protocol labels.
        let malformed_expr = QueryExpr::Protocol("Malformed/partial".into());
        let pm = snap.page_expression(scope, &malformed_expr, Order::Arrival, None)?;
        assert!(pm.rows.is_empty());
        Ok(())
    })
}

#[test]
fn addr_cache_cap_sqlite_fallback_and_rollback() -> Result<()> {
    let make_eth_ipv4 = |src_ip: [u8; 4], dst_ip: [u8; 4], src_mac: u8, dst_mac: u8| {
        let mut pkt = vec![
            0x02, 0x00, 0x00, 0x00, 0x01, dst_mac, // dst MAC
            0x02, 0x00, 0x00, 0x00, 0x00, src_mac, // src MAC
            0x08, 0x00, // IPv4
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x40, 0x00, 64, 17, 0, 0,
        ];
        pkt.extend_from_slice(&src_ip);
        pkt.extend_from_slice(&dst_ip);
        pkt.extend_from_slice(&[0x10, 0x00, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00]);
        pkt
    };
    let make_obs = |ticks: u64, data: Vec<u8>| ObservedFrame {
        observation: Observation {
            timestamp_ticks: Some(ticks),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        },
        attribution: None,
        direction: None,
    };

    for cache_limit in [4usize, 0usize] {
        let temp = Temp::new()?;
        let dir = temp.0.join(format!("addr-cap-{cache_limit}"));
        let mut writer = Writer::create(&dir, "pcap", false)?;
        writer.set_addr_cache_limit(cache_limit);

        // Batch 1: 10 unique source/dest IP pairs (40 endpoints total -> exceeds cache_limit)
        // plus repeated addresses within the same batch to exercise intra-batch SQLite fallback.
        let mut batch1 = Vec::new();
        for i in 0..10u8 {
            batch1.push(make_obs(
                u64::from(i) * 1_000,
                make_eth_ipv4([10, 0, 0, i + 1], [192, 168, 0, i + 1], i + 1, i + 101),
            ));
        }
        // Repeat frames for i = 0 (likely cached when limit=4) and i = 7 (overflowed).
        batch1.push(make_obs(
            20_000,
            make_eth_ipv4([10, 0, 0, 1], [192, 168, 0, 1], 1, 101),
        ));
        batch1.push(make_obs(
            21_000,
            make_eth_ipv4([10, 0, 0, 8], [192, 168, 0, 8], 8, 108),
        ));
        let mut b1 = batch1.into_iter();
        assert_eq!(writer.append(|| Ok(b1.next()))?, 12);
        assert!(
            writer.addr_cache_len() <= cache_limit,
            "addr_cache exceeded cap {cache_limit}: {}",
            writer.addr_cache_len()
        );

        // Batch 2 (aborted mid-transaction): inserts brand-new addresses then errors,
        // verifying rollback does not corrupt `addresses` or `addr_cache`.
        let mut step = 0usize;
        let abort_err = writer.append(|| {
            step += 1;
            match step {
                1 => Ok(Some(make_obs(
                    30_000,
                    make_eth_ipv4([10, 9, 9, 1], [192, 168, 9, 1], 91, 191),
                ))),
                2 => Ok(Some(make_obs(
                    31_000,
                    make_eth_ipv4([10, 0, 0, 8], [192, 168, 0, 8], 8, 108),
                ))),
                _ => Err("simulated batch failure".into()),
            }
        });
        assert!(abort_err.is_err());
        assert!(writer.addr_cache_len() <= cache_limit);

        // Batch 3: re-inserts both previously-rolled-back address (10.9.9.1) and
        // previously-committed overflowed address (10.0.0.8) and cached address (10.0.0.1).
        let mut b3 = vec![
            make_obs(
                40_000,
                make_eth_ipv4([10, 9, 9, 1], [192, 168, 9, 1], 91, 191),
            ),
            make_obs(
                41_000,
                make_eth_ipv4([10, 0, 0, 8], [192, 168, 0, 8], 8, 108),
            ),
            make_obs(
                42_000,
                make_eth_ipv4([10, 0, 0, 1], [192, 168, 0, 1], 1, 101),
            ),
        ]
        .into_iter();
        assert_eq!(writer.append(|| Ok(b3.next()))?, 3);
        assert!(writer.addr_cache_len() <= cache_limit);

        writer.seal(&FileStreamMetadata {
            format: "pcap",
            source: None,
            metadata_origin: None,
            stop_reason: None,
            quality: Quality {
                dropped: Knowledge::Unknown,
                application_dropped: Knowledge::Unknown,
                filtered: Knowledge::Unknown,
                truncated: 0,
            },
        })?;
        // After seal(), addr_cache must be freed.
        assert_eq!(writer.addr_cache_len(), 0);

        let history = History::open(&dir)?;
        history.snapshot(|snap| {
            assert_eq!(snap.inventory()?.frames, 15);
            let scope = Scope::Timed {
                section: 0,
                from: 0,
                to: 100_000_000,
            };

            // Cached address 10.0.0.1 appears in frames 0, 10, 14.
            let p_cached = snap.page_expression(
                scope,
                &QueryExpr::Address {
                    address: vec![10, 0, 0, 1],
                    side: Side::Source,
                },
                Order::Arrival,
                None,
            )?;
            let ids_cached: Vec<i64> = p_cached.rows.iter().map(|r| r.id).collect();
            assert_eq!(ids_cached, vec![0, 10, 14]);

            // Overflowed address 10.0.0.8 appears in frames 7, 11, 13 (NOT aborted frame!).
            let p_overflow = snap.page_expression(
                scope,
                &QueryExpr::Address {
                    address: vec![10, 0, 0, 8],
                    side: Side::Source,
                },
                Order::Arrival,
                None,
            )?;
            let ids_overflow: Vec<i64> = p_overflow.rows.iter().map(|r| r.id).collect();
            assert_eq!(ids_overflow, vec![7, 11, 13]);

            // Rolled-back then committed address 10.9.9.1 appears ONLY in frame 12.
            let p_retry = snap.page_expression(
                scope,
                &QueryExpr::Address {
                    address: vec![10, 9, 9, 1],
                    side: Side::Source,
                },
                Order::Arrival,
                None,
            )?;
            let ids_retry: Vec<i64> = p_retry.rows.iter().map(|r| r.id).collect();
            assert_eq!(ids_retry, vec![12]);

            // Overflowed destination IP 192.168.0.8 matches frames 7, 11, 13.
            let p_dst = snap.page_expression(
                scope,
                &QueryExpr::Address {
                    address: vec![192, 168, 0, 8],
                    side: Side::Destination,
                },
                Order::Arrival,
                None,
            )?;
            let ids_dst: Vec<i64> = p_dst.rows.iter().map(|r| r.id).collect();
            assert_eq!(ids_dst, vec![7, 11, 13]);
            Ok(())
        })?;
    }
    Ok(())
}

fn rfc1071_checksum(chunks: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    let mut carry_byte: Option<u8> = None;
    for &chunk in chunks {
        let mut slice = chunk;
        if let Some(prev) = carry_byte.take() {
            if let Some((&first, rest)) = slice.split_first() {
                sum += u32::from(u16::from_be_bytes([prev, first]));
                slice = rest;
            } else {
                carry_byte = Some(prev);
                continue;
            }
        }
        let mut iter = slice.chunks_exact(2);
        for pair in &mut iter {
            sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
        }
        if let Some(&rem) = iter.remainder().first() {
            carry_byte = Some(rem);
        }
    }
    if let Some(rem) = carry_byte {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[allow(clippy::too_many_arguments)]
fn build_eth_ipv4_transport_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    ip_proto: u8,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    bad_ip_csum: bool,
    bad_transport_csum: bool,
) -> Vec<u8> {
    let transport_len = if ip_proto == 6 {
        20 + payload.len()
    } else if ip_proto == 17 {
        8 + payload.len()
    } else {
        8 + payload.len()
    };
    let total_len = (20 + transport_len) as u16;
    let mut ip_hdr = [
        0x45,
        0,
        (total_len >> 8) as u8,
        total_len as u8,
        0,
        1,
        0x40,
        0,
        64,
        ip_proto,
        0,
        0,
        src_ip[0],
        src_ip[1],
        src_ip[2],
        src_ip[3],
        dst_ip[0],
        dst_ip[1],
        dst_ip[2],
        dst_ip[3],
    ];
    let ip_csum = rfc1071_checksum(&[&ip_hdr]) ^ if bad_ip_csum { 0x00ff } else { 0 };
    ip_hdr[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let mut transport = Vec::with_capacity(transport_len);
    match ip_proto {
        6 => {
            transport.extend_from_slice(&src_port.to_be_bytes());
            transport.extend_from_slice(&dst_port.to_be_bytes());
            transport.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x10, 0x20, 0, 0, 0, 0, 0]);
            transport.extend_from_slice(payload);
            let mut pseudo = [0u8; 12];
            pseudo[0..4].copy_from_slice(&src_ip);
            pseudo[4..8].copy_from_slice(&dst_ip);
            pseudo[9] = 6;
            pseudo[10..12].copy_from_slice(&(transport.len() as u16).to_be_bytes());
            let tcp_csum = rfc1071_checksum(&[&pseudo, &transport])
                ^ if bad_transport_csum { 0x00ff } else { 0 };
            transport[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
        }
        17 => {
            transport.extend_from_slice(&src_port.to_be_bytes());
            transport.extend_from_slice(&dst_port.to_be_bytes());
            transport.extend_from_slice(&(transport_len as u16).to_be_bytes());
            transport.extend_from_slice(&[0, 0]);
            transport.extend_from_slice(payload);
            let mut pseudo = [0u8; 12];
            pseudo[0..4].copy_from_slice(&src_ip);
            pseudo[4..8].copy_from_slice(&dst_ip);
            pseudo[9] = 17;
            pseudo[10..12].copy_from_slice(&(transport.len() as u16).to_be_bytes());
            let mut udp_csum = rfc1071_checksum(&[&pseudo, &transport])
                ^ if bad_transport_csum { 0x00ff } else { 0 };
            if udp_csum == 0 {
                udp_csum = 0xffff;
            }
            transport[6..8].copy_from_slice(&udp_csum.to_be_bytes());
        }
        _ => {
            // ICMP echo request
            transport.extend_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
            transport.extend_from_slice(payload);
            let icmp_csum =
                rfc1071_checksum(&[&transport]) ^ if bad_transport_csum { 0x00ff } else { 0 };
            transport[2..4].copy_from_slice(&icmp_csum.to_be_bytes());
        }
    }

    let mut frame = Vec::with_capacity(14 + ip_hdr.len() + transport.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip_hdr);
    frame.extend_from_slice(&transport);
    frame
}

fn build_eth_ipv6_tcp_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_len = (20 + payload.len()) as u16;
    let mut tcp = Vec::with_capacity(tcp_len as usize);
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x10, 0x20, 0, 0, 0, 0, 0]);
    tcp.extend_from_slice(payload);
    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&src_ip);
    pseudo[16..32].copy_from_slice(&dst_ip);
    pseudo[32..36].copy_from_slice(&(u32::from(tcp_len)).to_be_bytes());
    pseudo[39] = 6;
    let tcp_csum = rfc1071_checksum(&[&pseudo, &tcp]);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + 40 + tcp.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    frame.extend_from_slice(&[0x60, 0, 0, 0]);
    frame.extend_from_slice(&tcp_len.to_be_bytes());
    frame.push(6); // TCP
    frame.push(64); // hop limit
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&dst_ip);
    frame.extend_from_slice(&tcp);
    frame
}

fn build_pcapng_block(block_type: u32, body: &[u8]) -> Vec<u8> {
    let total_len = (body.len() + 12) as u32;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&block_type.to_le_bytes());
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&total_len.to_le_bytes());
    out
}

fn build_pcapng_shb() -> Vec<u8> {
    let mut body = Vec::with_capacity(16);
    body.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&(-1i64).to_le_bytes());
    build_pcapng_block(0x0a0d_0d0a, &body)
}

fn build_pcapng_idb(linktype: u16, tsresol: u8, tsoffset: i64) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&linktype.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0u32.to_le_bytes());
    // if_tsresol
    body.extend_from_slice(&9u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&[tsresol, 0, 0, 0]);
    if tsoffset != 0 {
        body.extend_from_slice(&14u16.to_le_bytes());
        body.extend_from_slice(&8u16.to_le_bytes());
        body.extend_from_slice(&tsoffset.to_le_bytes());
    }
    body.extend_from_slice(&[0u8; 4]);
    build_pcapng_block(1, &body)
}

fn build_pcapng_epb(
    iface_id: u32,
    ticks: u64,
    orig_len: u32,
    data: &[u8],
    direction: Option<PacketDirection>,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&iface_id.to_le_bytes());
    body.extend_from_slice(&((ticks >> 32) as u32).to_le_bytes());
    body.extend_from_slice(&(ticks as u32).to_le_bytes());
    body.extend_from_slice(&(data.len() as u32).to_le_bytes());
    body.extend_from_slice(&orig_len.to_le_bytes());
    body.extend_from_slice(data);
    while body.len() % 4 != 0 {
        body.push(0);
    }
    if let Some(dir) = direction {
        let flag = match dir {
            PacketDirection::Inbound => 1u32,
            PacketDirection::Outbound => 2u32,
        };
        body.extend_from_slice(&2u16.to_le_bytes());
        body.extend_from_slice(&4u16.to_le_bytes());
        body.extend_from_slice(&flag.to_le_bytes());
        body.extend_from_slice(&[0u8; 4]);
    }
    build_pcapng_block(6, &body)
}

#[test]
fn process_summary_groups_effective_over_primary_and_respects_filters() -> Result<()> {
    let temp = Temp::new()?;

    // 1. Verify LocalHistory::process_summary on coursework_attribution.pcapng fixture.
    let fixture = fixture_path("coursework_attribution.pcapng");
    let raw = fs::read(&fixture)?;
    let cap = Capture::from_bytes(raw)?;
    let store = temp.0.join("fixture-proc");
    import::capture_offsets(&fixture, &store)?;
    let local = LocalHistory::open(&store)?;
    let bounds = local.catalog()?.sections[0];
    let full_query = Query {
        section: 0,
        from: i128::from(bounds.first_ns),
        to: i128::from(bounds.last_ns) + 1,
        filter: Predicate::Protocol(None),
    };
    let fixture_rows = local.process_summary(full_query, 16)?;
    let mut expected_map: BTreeMap<(Option<i32>, Option<String>), (u64, u64)> = BTreeMap::new();
    for (idx, pkt) in cap.packets.iter().enumerate() {
        if let Some(attr) = cap.attribution(idx) {
            let pid = attr
                .effective_process
                .as_ref()
                .and_then(|p| p.pid)
                .or_else(|| attr.process.as_ref().and_then(|p| p.pid));
            let name = attr
                .effective_process
                .as_ref()
                .and_then(|p| p.name.clone())
                .or_else(|| attr.process.as_ref().and_then(|p| p.name.clone()));
            if pid.is_some() || name.is_some() {
                let e = expected_map.entry((pid, name)).or_insert((0, 0));
                e.0 += 1;
                e.1 += pkt.data.len() as u64;
            }
        }
    }
    let mut expected_rows: Vec<ProcessSummaryRow> = expected_map
        .into_iter()
        .map(|((pid, name), (frames, bytes))| ProcessSummaryRow {
            pid,
            name,
            frames,
            bytes,
        })
        .collect();
    expected_rows.sort_by(|a, b| {
        b.frames
            .cmp(&a.frames)
            .then_with(|| b.bytes.cmp(&a.bytes))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.pid.cmp(&b.pid))
    });
    assert!(!expected_rows.is_empty());
    assert_eq!(fixture_rows, expected_rows);

    // 2. Verify COALESCE(effective, primary), unattributed exclusion, sorting, limit, and filtering.
    let custom_dir = temp.0.join("custom-proc");
    let mut writer = Writer::create(&custom_dir, "pcapng", false)?;
    let tcp_small = build_eth_ipv4_transport_frame(
        [2, 0, 0, 0, 0, 1],
        [2, 0, 0, 0, 0, 2],
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        6,
        50000,
        443,
        &[0u8; 10],
        false,
        false,
    );
    let tcp_large = build_eth_ipv4_transport_frame(
        [2, 0, 0, 0, 0, 1],
        [2, 0, 0, 0, 0, 2],
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        6,
        50001,
        443,
        &[0u8; 200],
        false,
        false,
    );
    let udp_pkt = build_eth_ipv4_transport_frame(
        [2, 0, 0, 0, 0, 1],
        [2, 0, 0, 0, 0, 2],
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        17,
        53000,
        53,
        &[0u8; 40],
        false,
        false,
    );
    let make_obs = |ts_us: u64, data: &[u8]| Observation {
        timestamp_ticks: Some(ts_us),
        ticks_per_second: Some(1_000_000),
        timestamp_offset_seconds: Some(0),
        interface_id: 0,
        section: 0,
        linktype: 1,
        original_len: data.len() as u32,
        data: data.to_vec(),
    };
    let frames = vec![
        // Effective overrides primary -> (200, "Safari")
        ObservedFrame {
            observation: make_obs(1_000, &tcp_small),
            direction: Some(PacketDirection::Outbound),
            attribution: Some(ProcessAttribution {
                process: Some(ProcessIdentity {
                    pid: Some(100),
                    name: Some("nsurlsessiond".into()),
                }),
                effective_process: Some(ProcessIdentity {
                    pid: Some(200),
                    name: Some("Safari".into()),
                }),
            }),
        },
        // Primary only -> (200, "Safari") merges into same group!
        ObservedFrame {
            observation: make_obs(2_000, &udp_pkt),
            direction: None,
            attribution: Some(ProcessAttribution {
                process: Some(ProcessIdentity {
                    pid: Some(200),
                    name: Some("Safari".into()),
                }),
                effective_process: None,
            }),
        },
        // Same frame count (2) as Safari, MORE bytes -> (300, "curl") should rank #2 or #1?
        // Wait: Safari gets 3 frames (below), curl gets 2 frames (larger bytes).
        ObservedFrame {
            observation: make_obs(3_000, &tcp_large),
            direction: None,
            attribution: Some(ProcessAttribution {
                process: Some(ProcessIdentity {
                    pid: Some(300),
                    name: Some("curl".into()),
                }),
                effective_process: None,
            }),
        },
        ObservedFrame {
            observation: make_obs(4_000, &tcp_large),
            direction: None,
            attribution: Some(ProcessAttribution {
                process: Some(ProcessIdentity {
                    pid: Some(300),
                    name: Some("curl".into()),
                }),
                effective_process: None,
            }),
        },
        // Effective PID only: must keep `(Some(200), None)` and never inherit primary name "Safari".
        ObservedFrame {
            observation: make_obs(5_000, &tcp_small),
            direction: None,
            attribution: Some(ProcessAttribution {
                process: Some(ProcessIdentity {
                    pid: Some(999),
                    name: Some("Safari".into()),
                }),
                effective_process: Some(ProcessIdentity {
                    pid: Some(200),
                    name: None,
                }),
            }),
        },
        // Unattributed frame WITH direction + inline bytes in frame_extra -> MUST be excluded!
        ObservedFrame {
            observation: make_obs(6_000, &tcp_large),
            direction: Some(PacketDirection::Inbound),
            attribution: None,
        },
    ];
    let mut iter = frames.into_iter();
    writer.append(|| Ok(iter.next()))?;
    writer.seal(&FileStreamMetadata {
        format: "pcapng",
        source: None,
        metadata_origin: None,
        stop_reason: None,
        quality: Quality {
            dropped: Knowledge::Unknown,
            application_dropped: Knowledge::Unknown,
            filtered: Knowledge::Unknown,
            truncated: 0,
        },
    })?;

    let history = History::open(&custom_dir)?;
    history.snapshot(|snap| {
        let all = snap.process_summary(
            0,
            0,
            10_000_000,
            crate::history::QueryFilter::Basic(Filter::default()),
            10,
        )?;
        assert_eq!(
            all,
            vec![
                ProcessSummaryRow {
                    pid: Some(300),
                    name: Some("curl".into()),
                    frames: 2,
                    bytes: (tcp_large.len() * 2) as u64,
                },
                ProcessSummaryRow {
                    pid: Some(200),
                    name: Some("Safari".into()),
                    frames: 2,
                    bytes: (tcp_small.len() + udp_pkt.len()) as u64,
                },
                ProcessSummaryRow {
                    pid: Some(200),
                    name: None,
                    frames: 1,
                    bytes: tcp_small.len() as u64,
                },
            ]
        );
        // Limit = 1 returns top process only; limit = 0 returns empty.
        assert_eq!(
            snap.process_summary(
                0,
                0,
                10_000_000,
                crate::history::QueryFilter::Basic(Filter::default()),
                1,
            )?
            .len(),
            1
        );
        assert!(snap
            .process_summary(
                0,
                0,
                10_000_000,
                crate::history::QueryFilter::Basic(Filter::default()),
                0,
            )?
            .is_empty());
        // Protocol filter (TCP only) drops Safari's UDP frame -> curl has 2 frames, Safari and (200, None) have 1 each.
        let tcp_only = snap.process_summary(
            0,
            0,
            10_000_000,
            crate::history::QueryFilter::Basic(Filter {
                protocol: Some("TCP"),
                endpoint: None,
            }),
            10,
        )?;
        assert_eq!(
            tcp_only,
            vec![
                ProcessSummaryRow {
                    pid: Some(300),
                    name: Some("curl".into()),
                    frames: 2,
                    bytes: (tcp_large.len() * 2) as u64,
                },
                ProcessSummaryRow {
                    pid: Some(200),
                    name: None,
                    frames: 1,
                    bytes: tcp_small.len() as u64,
                },
                ProcessSummaryRow {
                    pid: Some(200),
                    name: Some("Safari".into()),
                    frames: 1,
                    bytes: tcp_small.len() as u64,
                },
            ]
        );
        Ok(())
    })?;
    Ok(())
}

#[test]
fn top_endpoints_formats_ipv4_ipv6_mac_and_sorts_by_bytes_then_frames() -> Result<()> {
    let temp = Temp::new()?;
    let pcapng_path = temp.0.join("endpoints.pcapng");
    let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0xaa];
    let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0xbb];
    let mac_c = [0x02, 0x00, 0x00, 0x00, 0x00, 0xcc];

    // 3 small IPv4 frames between 10.0.0.1 <-> 10.0.0.2 (mac_a <-> mac_b)
    let small_v4 = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        6,
        12345,
        80,
        &[1u8; 8],
        false,
        false,
    );
    // 1 huge IPv6 frame between 2001:db8::1 <-> 2001:db8::2 (mac_a <-> mac_c)
    let big_v6 = build_eth_ipv6_tcp_frame(
        mac_a,
        mac_c,
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        55000,
        443,
        &[2u8; 500],
    );
    assert!(big_v6.len() > small_v4.len() * 3);

    let mut raw = build_pcapng_shb();
    raw.extend(build_pcapng_idb(1, 6, 0));
    raw.extend(build_pcapng_epb(
        0,
        1_000,
        small_v4.len() as u32,
        &small_v4,
        None,
    ));
    raw.extend(build_pcapng_epb(
        0,
        2_000,
        small_v4.len() as u32,
        &small_v4,
        None,
    ));
    raw.extend(build_pcapng_epb(
        0,
        3_000,
        small_v4.len() as u32,
        &small_v4,
        None,
    ));
    raw.extend(build_pcapng_epb(
        0,
        4_000,
        big_v6.len() as u32,
        &big_v6,
        None,
    ));
    fs::write(&pcapng_path, &raw)?;

    let store = temp.0.join("ep-store");
    import::capture_offsets(&pcapng_path, &store)?;
    let local = LocalHistory::open(&store)?;

    let q_all = Query {
        section: 0,
        from: 0,
        to: 10_000_000,
        filter: Predicate::Protocol(None),
    };
    let top = local.top_endpoints(q_all, 10)?;
    // mac_a appears in all 4 frames -> highest bytes!
    assert_eq!(
        top[0],
        EndpointSummaryRow {
            address: "02:00:00:00:00:aa".into(),
            frames: 4,
            bytes: (small_v4.len() * 3 + big_v6.len()) as u64,
        }
    );
    // Next are mac_c, 2001:db8::1, 2001:db8::2 (each 1 frame, big_v6.len() bytes)
    let v6_group: Vec<&str> = top[1..4].iter().map(|r| r.address.as_str()).collect();
    assert!(v6_group.contains(&"02:00:00:00:00:cc"));
    assert!(v6_group.contains(&"2001:db8::1"));
    assert!(v6_group.contains(&"2001:db8::2"));
    for row in &top[1..4] {
        assert_eq!(row.frames, 1);
        assert_eq!(row.bytes, big_v6.len() as u64);
    }
    // Next are mac_b, 10.0.0.1, 10.0.0.2 (each 3 frames, small_v4.len()*3 bytes)
    let v4_group: Vec<&str> = top[4..7].iter().map(|r| r.address.as_str()).collect();
    assert!(v4_group.contains(&"02:00:00:00:00:bb"));
    assert!(v4_group.contains(&"10.0.0.1"));
    assert!(v4_group.contains(&"10.0.0.2"));
    for row in &top[4..7] {
        assert_eq!(row.frames, 3);
        assert_eq!(row.bytes, (small_v4.len() * 3) as u64);
    }

    // Verify limit = 2 and limit = 0.
    assert_eq!(local.top_endpoints(q_all, 2)?.len(), 2);
    assert!(local.top_endpoints(q_all, 0)?.is_empty());

    // Verify QueryExpr::Address anchor scoping (only frames touching 10.0.0.1).
    let expr = QueryExpr::Address {
        address: vec![10, 0, 0, 1],
        side: Side::Either,
    };
    let scoped = local.top_endpoints(
        Query {
            section: 0,
            from: 0,
            to: 10_000_000,
            filter: Predicate::Expression(&expr),
        },
        10,
    )?;
    assert_eq!(scoped.len(), 4);
    assert!(scoped
        .iter()
        .all(|r| r.frames == 3 && r.bytes == (small_v4.len() * 3) as u64));
    assert!(scoped.iter().all(|r| !r.address.starts_with("2001:")));
    Ok(())
}

#[test]
fn top_ports_deduplicates_self_port_sorts_by_frames_bytes_port_and_handles_zero() -> Result<()> {
    let temp = Temp::new()?;
    let pcapng_path = temp.0.join("top-ports.pcapng");
    let mac_a = [0x02, 0x00, 0x00, 0x00, 0x00, 0xaa];
    let mac_b = [0x02, 0x00, 0x00, 0x00, 0x00, 0xbb];

    // 3 small TCP frames on 50000 -> 443
    let f_https = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        6,
        50000,
        443,
        &[1u8; 8],
        false,
        false,
    );
    // 1 larger TCP frame on 50001 -> 443 (so port 443 has 4 frames total)
    let f_https_big = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        6,
        50001,
        443,
        &[2u8; 100],
        false,
        false,
    );
    // 2 UDP frames with src_port == dst_port == 123 (must count as 2 frames, NOT 4!)
    let f_ntp = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        17,
        123,
        123,
        &[3u8; 48],
        false,
        false,
    );
    // 1 UDP frame with port 0 -> 53
    let f_zero = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        17,
        0,
        53,
        &[4u8; 12],
        false,
        false,
    );
    // 1 ICMP frame without ports (must be ignored)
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
        &f_https,
        &f_https,
        &f_https,
        &f_https_big,
        &f_ntp,
        &f_ntp,
        &f_zero,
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

    let store = temp.0.join("port-store");
    import::capture_offsets(&pcapng_path, &store)?;
    let local = LocalHistory::open(&store)?;
    let q_all = Query {
        section: 0,
        from: 0,
        to: 10_000_000,
        filter: Predicate::Protocol(None),
    };

    let rows = local.top_ports(q_all, 16)?;
    assert_eq!(
        rows,
        vec![
            PortSummaryRow {
                port: 443,
                frames: 4,
                bytes: (f_https.len() * 3 + f_https_big.len()) as u64,
            },
            PortSummaryRow {
                port: 50000,
                frames: 3,
                bytes: (f_https.len() * 3) as u64,
            },
            PortSummaryRow {
                port: 123,
                frames: 2,
                bytes: (f_ntp.len() * 2) as u64,
            },
            PortSummaryRow {
                port: 50001,
                frames: 1,
                bytes: f_https_big.len() as u64,
            },
            PortSummaryRow {
                port: 0,
                frames: 1,
                bytes: f_zero.len() as u64,
            },
            PortSummaryRow {
                port: 53,
                frames: 1,
                bytes: f_zero.len() as u64,
            },
        ]
    );

    assert_eq!(local.top_ports(q_all, 2)?.len(), 2);
    assert!(local.top_ports(q_all, 0)?.is_empty());

    // Verify protocol filtering (UDP only -> 123, 0, 53).
    let udp_rows = local.top_ports(
        Query {
            filter: Predicate::Protocol(Some("UDP")),
            ..q_all
        },
        16,
    )?;
    assert_eq!(
        udp_rows.iter().map(|r| (r.port, r.frames)).collect::<Vec<_>>(),
        vec![(123, 2), (0, 1), (53, 1)]
    );

    // Verify QueryExpr::Address anchor path works with top_ports too.
    let expr = QueryExpr::Address {
        address: vec![10, 0, 0, 1],
        side: Side::Source,
    };
    let anchored = local.top_ports(
        Query {
            filter: Predicate::Expression(&expr),
            ..q_all
        },
        16,
    )?;
    assert_eq!(anchored, rows);

    // Verify investigation::Analytics includes top_ports and legacy JSON omits/defaults it cleanly.
    let req = crate::investigation::Request {
        through_id: 8,
        window: crate::investigation::Window {
            section: 0,
            from: 0,
            to: 10_000_000,
            expression: None,
        },
        operation: crate::investigation::Operation::Analytics,
    };
    let resp = req.execute(&local, &std::sync::atomic::AtomicBool::new(false))?;
    let crate::investigation::Response::Analytics(analytics) = resp else {
        panic!("expected analytics response");
    };
    assert_eq!(analytics.ports, rows);
    let legacy_json = serde_json::json!({
        "processes": [],
        "endpoints": [],
        "diagnostics": PagedDiagnostics::default(),
    });
    let legacy: crate::investigation::Analytics = serde_json::from_value(legacy_json)?;
    assert!(legacy.ports.is_empty());
    Ok(())
}

#[test]
fn bandwidth_buckets_matches_oracle_across_grid_fallback_and_cancellation() -> Result<()> {
    let temp = Temp::new()?;
    let pcap_path = temp.0.join("bw.pcap");
    // 120 frames spaced 30ms apart -> ~3.6 seconds (exercises GRID_1S, GRID_100MS, and edges!)
    write_synthetic_pcap(&pcap_path, 120, 30_000)?;
    let cap = Capture::open(&pcap_path)?;

    let store = temp.0.join("bw-store");
    import::capture_offsets(&pcap_path, &store)?;
    let local = LocalHistory::open(&store)?;
    let bounds = local.catalog()?.sections[0];
    let from = i128::from(bounds.first_ns);
    let to = i128::from(bounds.last_ns) + 1;

    let oracle = |from: i128,
                  to: i128,
                  width: i128,
                  pred: &dyn Fn(&protocol_analyzer_core::Packet) -> bool|
     -> Vec<BandwidthBin> {
        let mut bins: BTreeMap<i128, (u64, u64)> = BTreeMap::new();
        for pkt in &cap.packets {
            let Some(ts) = pkt.timestamp_ns else {
                continue;
            };
            if ts >= from && ts < to && pred(pkt) {
                let idx = (ts - from) / width;
                let start = from + idx * width;
                let entry = bins.entry(start).or_insert((0, 0));
                entry.0 += 1;
                entry.1 += pkt.data.len() as u64;
            }
        }
        bins.into_iter()
            .map(|(start_ns, (frames, bytes))| BandwidthBin {
                start_ns,
                frames,
                bytes,
            })
            .collect()
    };

    // 1. Aligned 1s bins (GRID_1S fast path)
    let aligned_from = (from / 1_000_000_000) * 1_000_000_000;
    let aligned_to = ((to / 1_000_000_000) + 1) * 1_000_000_000;
    let actual_1s = local.bandwidth_buckets(
        Query {
            section: 0,
            from: aligned_from,
            to: aligned_to,
            filter: Predicate::Protocol(None),
        },
        1_000_000_000,
        || false,
    )?;
    assert_eq!(
        actual_1s,
        oracle(aligned_from, aligned_to, 1_000_000_000, &|_| true)
    );

    // 2. Unaligned 350ms bins (GRID_100MS + edge slices)
    let sub_from = from + 15_000_000;
    let sub_to = to - 15_000_000;
    let actual_350ms = local.bandwidth_buckets(
        Query {
            section: 0,
            from: sub_from,
            to: sub_to,
            filter: Predicate::Protocol(None),
        },
        350_000_000,
        || false,
    )?;
    assert_eq!(
        actual_350ms,
        oracle(sub_from, sub_to, 350_000_000, &|_| true)
    );

    // 3. Protocol-filtered via time_grid (TCP)
    let actual_tcp = local.bandwidth_buckets(
        Query {
            section: 0,
            from: sub_from,
            to: sub_to,
            filter: Predicate::Protocol(Some("TCP")),
        },
        500_000_000,
        || false,
    )?;
    assert_eq!(
        actual_tcp,
        oracle(sub_from, sub_to, 500_000_000, &|p| p.protocol == "TCP")
    );

    // 4. Single-protocol QueryExpr::Protocol("UDP") via time_grid
    let udp_expr = QueryExpr::Protocol("UDP".into());
    let actual_udp = local.bandwidth_buckets(
        Query {
            section: 0,
            from,
            to,
            filter: Predicate::Expression(&udp_expr),
        },
        500_000_000,
        || false,
    )?;
    assert_eq!(
        actual_udp,
        oracle(from, to, 500_000_000, &|p| p.protocol == "UDP")
    );

    // 5. Sub-100ms width (50ms) -> single-SQL GROUP BY fallback
    let actual_50ms = local.bandwidth_buckets(
        Query {
            section: 0,
            from,
            to,
            filter: Predicate::Protocol(None),
        },
        50_000_000,
        || false,
    )?;
    assert_eq!(actual_50ms, oracle(from, to, 50_000_000, &|_| true));

    // 6. Complex QueryExpr (Port 443) -> single-SQL GROUP BY fallback
    let port_443 = QueryExpr::Port {
        port_start: 443,
        port_end: 443,
        side: Side::Destination,
    };
    let actual_443 = local.bandwidth_buckets(
        Query {
            section: 0,
            from,
            to,
            filter: Predicate::Expression(&port_443),
        },
        500_000_000,
        || false,
    )?;
    assert_eq!(
        actual_443,
        oracle(from, to, 500_000_000, &|p| {
            extract_for_index(p.linktype, &p.data).dst_port == Some(443)
        })
    );

    // 7. Cancellation callback aborts cleanly
    let cancelled = local.bandwidth_buckets(
        Query {
            section: 0,
            from,
            to,
            filter: Predicate::Protocol(None),
        },
        500_000_000,
        || true,
    );
    assert!(cancelled.is_err());
    Ok(())
}

#[test]
fn diagnostics_summary_counts_truncated_malformed_and_samples_checksums() -> Result<()> {
    let temp = Temp::new()?;
    let pcapng_path = temp.0.join("diag.pcapng");
    let mac_a = [2, 0, 0, 0, 0, 1];
    let mac_b = [2, 0, 0, 0, 0, 2];

    // Frame 1 (id=1): valid TCP checksum, not truncated
    let f1_valid = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        6,
        1000,
        80,
        b"hello",
        false,
        false,
    );
    // Frame 2 (id=2): bad IPv4 header checksum
    let f2_bad_ip = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        6,
        1001,
        80,
        b"badip",
        true,
        false,
    );
    // Frame 3 (id=3): valid checksums, TRUNCATED (orig_len = len + 50)
    let f3_trunc = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        6,
        1002,
        80,
        b"trunc",
        false,
        false,
    );
    // Frame 4 (id=4): MALFORMED (Ethernet says IPv4, but only 5 bytes of IPv4 header)
    let mut f4_malformed = Vec::new();
    f4_malformed.extend_from_slice(&mac_b);
    f4_malformed.extend_from_slice(&mac_a);
    f4_malformed.extend_from_slice(&0x0800u16.to_be_bytes());
    f4_malformed.extend_from_slice(&[0x45, 0, 0, 40, 0]);
    // Frame 5 (id=5): valid IPv4 checksum, BAD TCP checksum, ALSO truncated? No, full length so TCP checksum is verified!
    let f5_bad_tcp = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        6,
        1003,
        443,
        b"badtcp",
        false,
        true,
    );
    // Frame 6 (id=6): valid UDP checksum, TRUNCATED
    let f6_udp_trunc = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 0, 0, 1],
        [10, 0, 0, 2],
        17,
        53000,
        53,
        b"dns",
        false,
        false,
    );

    let mut raw = build_pcapng_shb();
    raw.extend(build_pcapng_idb(1, 6, 0));
    raw.extend(build_pcapng_epb(
        0,
        1_000,
        f1_valid.len() as u32,
        &f1_valid,
        None,
    ));
    raw.extend(build_pcapng_epb(
        0,
        2_000,
        f2_bad_ip.len() as u32,
        &f2_bad_ip,
        None,
    ));
    raw.extend(build_pcapng_epb(
        0,
        3_000,
        (f3_trunc.len() + 50) as u32,
        &f3_trunc,
        None,
    ));
    raw.extend(build_pcapng_epb(
        0,
        4_000,
        f4_malformed.len() as u32,
        &f4_malformed,
        None,
    ));
    raw.extend(build_pcapng_epb(
        0,
        5_000,
        f5_bad_tcp.len() as u32,
        &f5_bad_tcp,
        None,
    ));
    raw.extend(build_pcapng_epb(
        0,
        6_000,
        (f6_udp_trunc.len() + 30) as u32,
        &f6_udp_trunc,
        None,
    ));
    fs::write(&pcapng_path, &raw)?;

    let store = temp.0.join("diag-store");
    import::capture_offsets(&pcapng_path, &store)?;
    let local = LocalHistory::open(&store)?;
    let q_all = Query {
        section: 0,
        from: 0,
        to: 10_000_000,
        filter: Predicate::Protocol(None),
    };

    // Full sample_limit = 256
    let diag = local.diagnostics_summary(q_all, 256)?;
    assert_eq!(
        diag,
        PagedDiagnostics {
            truncated_frames: 2,
            malformed_frames: 1,
            bad_checksum_frames: 2,
            bad_checksum_sampled: 6,
            sample_truncated_ids: vec![3, 6],
            sample_malformed_ids: vec![4],
            sample_bad_checksum_ids: vec![2, 5],
        }
    );

    // Bounded sample_limit = 3 -> samples frames 1, 2, 3 (catches id=2, stops before id=5)
    let diag_bounded = local.diagnostics_summary(q_all, 3)?;
    assert_eq!(diag_bounded.truncated_frames, 2);
    assert_eq!(diag_bounded.malformed_frames, 1);
    assert_eq!(diag_bounded.bad_checksum_sampled, 3);
    assert_eq!(diag_bounded.bad_checksum_frames, 1);
    assert_eq!(diag_bounded.sample_bad_checksum_ids, vec![2]);

    // sample_limit = 0 -> skips checksum scan, keeps exact truncated/malformed counts
    let diag_zero = local.diagnostics_summary(q_all, 0)?;
    assert_eq!(diag_zero.truncated_frames, 2);
    assert_eq!(diag_zero.malformed_frames, 1);
    assert_eq!(diag_zero.bad_checksum_sampled, 0);
    assert_eq!(diag_zero.bad_checksum_frames, 0);
    assert!(diag_zero.sample_bad_checksum_ids.is_empty());

    // Scoped by protocol = UDP -> only frame 6 (truncated, valid checksum)
    let diag_udp = local.diagnostics_summary(
        Query {
            section: 0,
            from: 0,
            to: 10_000_000,
            filter: Predicate::Protocol(Some("UDP")),
        },
        256,
    )?;
    assert_eq!(
        diag_udp,
        PagedDiagnostics {
            truncated_frames: 1,
            malformed_frames: 0,
            bad_checksum_frames: 0,
            bad_checksum_sampled: 1,
            sample_truncated_ids: vec![6],
            sample_malformed_ids: vec![],
            sample_bad_checksum_ids: vec![],
        }
    );
    Ok(())
}

#[test]
fn flow_neighbors_matches_bidirectional_flows_and_isolates_unrelated_traffic() -> Result<()> {
    let temp = Temp::new()?;
    let pcapng_path = temp.0.join("flows.pcapng");
    let mac_a = [2, 0, 0, 0, 0, 1];
    let mac_b = [2, 0, 0, 0, 0, 2];

    let ip_a = [10, 0, 0, 1];
    let ip_b = [192, 168, 1, 10];
    let ip_lo = [127, 0, 0, 1];
    let v6_a = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let v6_b = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    // Section 0 frames (1-based IDs 1..=12):
    // 1: TCP A:40000 -> B:443 (target flow)
    let f1 = build_eth_ipv4_transport_frame(
        mac_a, mac_b, ip_a, ip_b, 6, 40000, 443, b"syn", false, false,
    );
    // 2: TCP B:443 -> A:40000 (reverse of target flow)
    let f2 = build_eth_ipv4_transport_frame(
        mac_b, mac_a, ip_b, ip_a, 6, 443, 40000, b"synack", false, false,
    );
    // 3: TCP A:443 -> B:40000 (swapped ports on SAME direction -> DIFFERENT flow, must NOT match!)
    let f3 = build_eth_ipv4_transport_frame(
        mac_a, mac_b, ip_a, ip_b, 6, 443, 40000, b"other", false, false,
    );
    // 4: UDP A:40000 -> B:443 (different protocol -> must NOT match!)
    let f4 = build_eth_ipv4_transport_frame(
        mac_a, mac_b, ip_a, ip_b, 17, 40000, 443, b"udp", false, false,
    );
    // 5: TCP A:40000 -> B:443 (forward of target flow)
    let f5 = build_eth_ipv4_transport_frame(
        mac_a, mac_b, ip_a, ip_b, 6, 40000, 443, b"get", false, false,
    );
    // 6: Loopback TCP 127.0.0.1:50000 -> 127.0.0.1:8080
    let f6 = build_eth_ipv4_transport_frame(
        mac_a, mac_a, ip_lo, ip_lo, 6, 50000, 8080, b"req", false, false,
    );
    // 7: Loopback TCP 127.0.0.1:8080 -> 127.0.0.1:50000 (reverse loopback)
    let f7 = build_eth_ipv4_transport_frame(
        mac_a, mac_a, ip_lo, ip_lo, 6, 8080, 50000, b"resp", false, false,
    );
    // 8: IPv6 TCP v6_a:51000 -> v6_b:80
    let f8 = build_eth_ipv6_tcp_frame(mac_a, mac_b, v6_a, v6_b, 51000, 80, b"v6req");
    // 9: IPv6 TCP v6_b:80 -> v6_a:51000
    let f9 = build_eth_ipv6_tcp_frame(mac_b, mac_a, v6_b, v6_a, 80, 51000, b"v6resp");
    // 10: ICMP 10.0.0.5 -> 10.0.0.6 (portless)
    let f10 = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 0, 0, 5],
        [10, 0, 0, 6],
        1,
        0,
        0,
        b"ping",
        false,
        false,
    );
    // 11: ICMP 10.0.0.6 -> 10.0.0.5 (reverse portless)
    let f11 = build_eth_ipv4_transport_frame(
        mac_b,
        mac_a,
        [10, 0, 0, 6],
        [10, 0, 0, 5],
        1,
        0,
        0,
        b"pong",
        false,
        false,
    );
    // 12: TCP B:443 -> A:40000 (reverse of target flow)
    let f12 = build_eth_ipv4_transport_frame(
        mac_b, mac_a, ip_b, ip_a, 6, 443, 40000, b"200ok", false, false,
    );

    // Section 1 frame (1-based ID 13): same TCP 5-tuple as flow 1, must NOT leak into section 0!
    let f13 = build_eth_ipv4_transport_frame(
        mac_a, mac_b, ip_a, ip_b, 6, 40000, 443, b"sec1", false, false,
    );

    let mut raw = build_pcapng_shb();
    raw.extend(build_pcapng_idb(1, 6, 0));
    for (idx, frame) in [
        &f1, &f2, &f3, &f4, &f5, &f6, &f7, &f8, &f9, &f10, &f11, &f12,
    ]
    .iter()
    .enumerate()
    {
        raw.extend(build_pcapng_epb(
            0,
            1_000 + (idx as u64) * 1_000,
            frame.len() as u32,
            frame,
            None,
        ));
    }
    // Section 1
    raw.extend(build_pcapng_shb());
    raw.extend(build_pcapng_idb(1, 6, 0));
    raw.extend(build_pcapng_epb(0, 50_000, f13.len() as u32, &f13, None));
    fs::write(&pcapng_path, &raw)?;

    let store = temp.0.join("flows-store");
    import::capture_offsets(&pcapng_path, &store)?;
    let local = LocalHistory::open(&store)?;

    // Flow 1 (from frame #5, which is 0-based id=4) -> must return 0-based IDs [0, 1, 4, 11] in arrival order!
    let flow1 = local.flow_neighbors(5, 32)?;
    let flow1_ids: Vec<i64> = flow1.iter().map(|r| r.id).collect();
    assert_eq!(flow1_ids, vec![0, 1, 4, 11]);
    assert_eq!(
        (flow1[0].source_port, flow1[0].destination_port),
        (Some(40000), Some(443))
    );
    assert_eq!(
        (flow1[1].source_port, flow1[1].destination_port),
        (Some(443), Some(40000))
    );

    // A short neighbourhood includes the anchor, even if the flow started much earlier.
    let flow1_lim = local.flow_neighbors(5, 2)?;
    let flow1_lim_ids: Vec<i64> = flow1_lim.iter().map(|r| r.id).collect();
    assert_eq!(flow1_lim_ids, vec![1, 4]);
    for (id,limit,expected) in [(5,1,vec![4]),(1,2,vec![0,1]),(12,3,vec![1,4,11])] {
        assert_eq!(local.flow_neighbors(id,limit)?.iter().map(|r|r.id).collect::<Vec<_>>(),expected);
    }

    // Section 1 frame #13 only matches itself (0-based id=12)
    let sec1_flow = local.flow_neighbors(13, 32)?;
    assert_eq!(sec1_flow.iter().map(|r| r.id).collect::<Vec<_>>(), vec![12]);

    // Swapped-port same-direction frame #3 only matches itself (0-based id=2)
    let swapped = local.flow_neighbors(3, 32)?;
    assert_eq!(swapped.iter().map(|r| r.id).collect::<Vec<_>>(), vec![2]);

    // Loopback bidirectional flow (#6 and #7 -> 0-based ids [5, 6])
    let loopback = local.flow_neighbors(6, 32)?;
    assert_eq!(
        loopback.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![5, 6]
    );

    // IPv6 bidirectional flow (#8 and #9 -> 0-based ids [7, 8])
    let v6_flow = local.flow_neighbors(9, 32)?;
    assert_eq!(v6_flow.iter().map(|r| r.id).collect::<Vec<_>>(), vec![7, 8]);

    // Portless ICMP bidirectional flow (#10 and #11 -> 0-based ids [9, 10])
    let icmp_flow = local.flow_neighbors(10, 32)?;
    assert_eq!(
        icmp_flow.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![9, 10]
    );

    // Invalid IDs error cleanly
    assert!(local.flow_neighbors(0, 10).is_err());
    assert!(local.flow_neighbors(14, 10).is_err());
    assert!(local.flow_neighbors(1, 0)?.is_empty());
    Ok(())
}

#[test]
fn export_matching_pcapng_streams_lossless_roundtrip() -> Result<()> {
    let temp = Temp::new()?;
    let pcapng_path = temp.0.join("multi-iface.pcapng");
    let mac_a = [2, 0, 0, 0, 0, 1];
    let mac_b = [2, 0, 0, 0, 0, 2];

    // Interface 0: Ethernet (linktype=1), microsecond (tsresol=6), offset=0
    // Interface 1: Raw IP (linktype=101), nanosecond (tsresol=9), offset=3600
    let eth_tcp_1 = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 1, 0, 1],
        [10, 1, 0, 2],
        6,
        40001,
        443,
        b"eth-tcp-1",
        false,
        false,
    );
    let eth_udp = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 1, 0, 1],
        [10, 1, 0, 2],
        17,
        53000,
        53,
        b"eth-udp",
        false,
        false,
    );
    // Raw IP TCP frame (strip 14-byte Ethernet header!)
    let raw_tcp = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 1, 0, 1],
        [10, 1, 0, 2],
        6,
        40002,
        443,
        b"raw-tcp-payload",
        false,
        false,
    )[14..]
        .to_vec();
    let eth_tcp_2 = build_eth_ipv4_transport_frame(
        mac_b,
        mac_a,
        [10, 1, 0, 2],
        [10, 1, 0, 1],
        6,
        443,
        40001,
        b"eth-tcp-2-trunc",
        false,
        false,
    );

    let mut raw = build_pcapng_shb();
    raw.extend(build_pcapng_idb(1, 6, 0)); // iface 0: EN10MB, 1e6 Hz, offset 0
    raw.extend(build_pcapng_idb(101, 9, 3600)); // iface 1: RAW IP, 1e9 Hz, offset +3600s
                                                // Frame 1: iface 0, TCP, Outbound, ts = 1_700_000_000s + 100us
    raw.extend(build_pcapng_epb(
        0,
        1_700_000_000_000_100,
        eth_tcp_1.len() as u32,
        &eth_tcp_1,
        Some(PacketDirection::Outbound),
    ));
    // Frame 2: iface 0, UDP, Inbound, ts = 1_700_000_000s + 200us
    raw.extend(build_pcapng_epb(
        0,
        1_700_000_000_000_200,
        eth_udp.len() as u32,
        &eth_udp,
        Some(PacketDirection::Inbound),
    ));
    // Frame 3: iface 1, RAW TCP, Inbound, ts = (1_699_996_400s + 3600s) + 300_500ns
    raw.extend(build_pcapng_epb(
        1,
        1_699_996_400_000_300_500,
        raw_tcp.len() as u32,
        &raw_tcp,
        Some(PacketDirection::Inbound),
    ));
    // Frame 4: iface 0, TCP, Inbound, TRUNCATED (orig_len = len + 128), ts = 1_700_000_000s + 400us
    raw.extend(build_pcapng_epb(
        0,
        1_700_000_000_000_400,
        (eth_tcp_2.len() + 128) as u32,
        &eth_tcp_2,
        Some(PacketDirection::Inbound),
    ));
    fs::write(&pcapng_path, &raw)?;

    let orig_cap = Capture::from_bytes(raw)?;
    let store = temp.0.join("export-store");
    import::capture_offsets(&pcapng_path, &store)?;
    let local = LocalHistory::open(&store)?;
    let bounds = local.catalog()?.sections[0];

    // 1. Export only TCP frames (frames 0, 2, 3 -> spans BOTH interfaces, different linktypes/frequencies/offsets, truncated original_len, and directions!)
    let mut exported_tcp = Vec::new();
    let count = local.export_matching_pcapng(
        Query {
            section: 0,
            from: i128::from(bounds.first_ns),
            to: i128::from(bounds.last_ns) + 1,
            filter: Predicate::Protocol(Some("TCP")),
        },
        &mut exported_tcp,
    )?;
    assert_eq!(count, 3);

    let roundtrip = Capture::from_bytes(exported_tcp)?;
    assert_eq!(roundtrip.format, "pcapng");
    assert_eq!(roundtrip.packets.len(), 3);
    let expected_indices = [0usize, 2, 3];
    for (out_idx, &orig_idx) in expected_indices.iter().enumerate() {
        let got = &roundtrip.packets[out_idx];
        let want = &orig_cap.packets[orig_idx];
        assert_eq!(got.data, want.data, "frame {out_idx} raw bytes mismatch");
        assert_eq!(got.original_len, want.original_len);
        assert_eq!(got.linktype, want.linktype);
        assert_eq!(got.timestamp_ns, want.timestamp_ns);
        assert_eq!(got.timestamp_ticks, want.timestamp_ticks);
        assert_eq!(got.ticks_per_second, want.ticks_per_second);
        assert_eq!(got.timestamp_offset_seconds, want.timestamp_offset_seconds);
        assert_eq!(
            roundtrip.packet_direction(out_idx),
            orig_cap.packet_direction(orig_idx)
        );
    }

    // 2. Empty match -> writes valid empty PCAPNG (0 packets) and returns 0!
    let no_match_expr = QueryExpr::Port {
        port_start: 65000,
        port_end: 65000,
        side: Side::Either,
    };
    let mut exported_empty = Vec::new();
    let empty_count = local.export_matching_pcapng(
        Query {
            section: 0,
            from: i128::from(bounds.first_ns),
            to: i128::from(bounds.last_ns) + 1,
            filter: Predicate::Expression(&no_match_expr),
        },
        &mut exported_empty,
    )?;
    assert_eq!(empty_count, 0);
    let empty_cap = Capture::from_bytes(exported_empty)?;
    assert_eq!(empty_cap.format, "pcapng");
    assert!(empty_cap.packets.is_empty());

    // 3. Export from classic PCAP fixture (`demo_traffic.pcap`) -> lossless PCAPNG round-trip!
    let demo_path = fixture_path("demo_traffic.pcap");
    let demo_orig = Capture::open(&demo_path)?;
    let demo_store = temp.0.join("demo-export-store");
    import::capture_offsets(&demo_path, &demo_store)?;
    let demo_local = LocalHistory::open(&demo_store)?;
    let demo_bounds = demo_local.catalog()?.sections[0];
    let mut demo_out = Vec::new();
    let demo_exported = demo_local.export_matching_pcapng(
        Query {
            section: 0,
            from: i128::from(demo_bounds.first_ns),
            to: i128::from(demo_bounds.last_ns) + 1,
            filter: Predicate::Protocol(None),
        },
        &mut demo_out,
    )?;
    assert_eq!(demo_exported as usize, demo_orig.packets.len());
    let demo_rt = Capture::from_bytes(demo_out)?;
    assert_eq!(demo_rt.format, "pcapng");
    assert_eq!(demo_rt.packets.len(), demo_orig.packets.len());
    for (got, want) in demo_rt.packets.iter().zip(demo_orig.packets.iter()) {
        assert_eq!(got.data, want.data);
        assert_eq!(got.original_len, want.original_len);
        assert_eq!(got.linktype, want.linktype);
        assert_eq!(got.timestamp_ns, want.timestamp_ns);
    }

    Ok(())
}

#[test]
fn active_capture_analytics_and_export_respect_committed_prefix() -> Result<()> {
    let temp = Temp::new()?;
    let raw_path = temp.0.join("live-analytics.pcapng");
    let index_dir = temp.0.join("live-analytics-idx");

    let mac_a = [2, 0, 0, 0, 0, 1];
    let mac_b = [2, 0, 0, 0, 0, 2];
    let f_fwd = build_eth_ipv4_transport_frame(
        mac_a,
        mac_b,
        [10, 9, 0, 1],
        [10, 9, 0, 2],
        6,
        41000,
        443,
        b"prefix1",
        false,
        false,
    );
    let f_rev = build_eth_ipv4_transport_frame(
        mac_b,
        mac_a,
        [10, 9, 0, 2],
        [10, 9, 0, 1],
        6,
        443,
        41000,
        b"prefix2-later",
        true, // bad IPv4 checksum in prefix2!
        false,
    );

    let mut part1 = build_pcapng_shb();
    part1.extend(build_pcapng_idb(1, 6, 0));
    part1.extend(build_pcapng_epb(
        0,
        1_700_000_000_000_000,
        f_fwd.len() as u32,
        &f_fwd,
        Some(PacketDirection::Outbound),
    ));
    let part2 = build_pcapng_epb(
        0,
        1_700_000_000_500_000,
        (f_rev.len() + 20) as u32, // truncated in prefix2!
        &f_rev,
        Some(PacketDirection::Inbound),
    );
    let mut all_bytes = part1.clone();
    all_bytes.extend_from_slice(&part2);

    let mut stream = FileCaptureStream::new(Cursor::new(&all_bytes))?;
    let mut all_frames = Vec::new();
    while let Some(frame) = stream.next_frame()? {
        all_frames.push(frame);
    }
    assert_eq!(all_frames.len(), 2);

    let mut recorder = OpenOptions::new()
        .create_new(true)
        .write(true)
        .read(true)
        .open(&raw_path)?;
    let reader_handle = File::open(&raw_path)?;
    let sync_handle = recorder.try_clone()?;
    let mut active = ActiveIndex::start(&index_dir, reader_handle, sync_handle)?;

    // Commit prefix1 (1 frame).
    recorder.write_all(&part1)?;
    recorder.flush()?;
    let prefix1 = active.commit(vec![all_frames[0].clone()])?;
    let mut local = LocalHistory::open_active(prefix1)?;

    // Commit prefix2 into DB (now db_ceiling = 1 while local.ceiling = 0!).
    recorder.write_all(&part2)?;
    recorder.flush()?;
    let prefix2 = active.commit(vec![all_frames[1].clone()])?;

    let wide_query = Query {
        section: 0,
        from: 1_699_999_999_000_000_000,
        to: 1_700_000_002_000_000_000,
        filter: Predicate::Protocol(None),
    };

    // While pinned to prefix1, NONE of the 6 analytics/export methods may see frame #2!
    let bw1 = local.bandwidth_buckets(wide_query, 1_000_000_000, || false)?;
    assert_eq!(bw1.iter().map(|b| b.frames).sum::<u64>(), 1);
    assert_eq!(bw1.iter().map(|b| b.bytes).sum::<u64>(), f_fwd.len() as u64);

    let eps1 = local.top_endpoints(wide_query, 10)?;
    assert!(eps1
        .iter()
        .all(|e| e.frames == 1 && e.bytes == f_fwd.len() as u64));

    let diag1 = local.diagnostics_summary(wide_query, 256)?;
    assert_eq!(diag1.truncated_frames, 0);
    assert_eq!(diag1.bad_checksum_frames, 0);
    assert_eq!(diag1.bad_checksum_sampled, 1);

    let flow1 = local.flow_neighbors(1, 10)?;
    assert_eq!(flow1.len(), 1);
    assert!(local.flow_neighbors(2, 10).is_err());

    let mut exp1 = Vec::new();
    assert_eq!(local.export_matching_pcapng(wide_query, &mut exp1)?, 1);
    let rt1 = Capture::from_bytes(exp1)?;
    assert_eq!(rt1.packets.len(), 1);
    assert_eq!(rt1.packets[0].data, f_fwd);

    // Pin to prefix2 -> now frame #2 becomes visible across all methods!
    local.pin_active(prefix2)?;
    let bw2 = local.bandwidth_buckets(wide_query, 1_000_000_000, || false)?;
    assert_eq!(bw2.iter().map(|b| b.frames).sum::<u64>(), 2);
    let diag2 = local.diagnostics_summary(wide_query, 256)?;
    assert_eq!(diag2.truncated_frames, 1);
    assert_eq!(diag2.bad_checksum_frames, 1);
    assert_eq!(diag2.bad_checksum_sampled, 2);
    assert_eq!(local.flow_neighbors(1, 10)?.len(), 2);

    let mut exp2 = Vec::new();
    assert_eq!(local.export_matching_pcapng(wide_query, &mut exp2)?, 2);
    let rt2 = Capture::from_bytes(exp2)?;
    assert_eq!(rt2.packets.len(), 2);
    assert_eq!(rt2.packets[1].data, f_rev);
    assert_eq!(rt2.packets[1].original_len, (f_rev.len() + 20) as u32);
    assert_eq!(rt2.packet_direction(1), Some(PacketDirection::Inbound));
    Ok(())
}
