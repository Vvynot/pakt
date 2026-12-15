//! Opt-in desktop controller probe against scripts/ubuntu/loopback_soak.py.
//! Refuses to open a session on anything other than an isolated, explicit
//! QA profile with a single loopback device.
use super::{range_view::*, *};
use protocol_analyzer_paged_history::{topology, workbench::QueryExpr};
use std::{
    path::PathBuf,
    sync::{atomic::AtomicBool, Arc},
    time::{Duration, Instant},
};

fn wait_for(remote: &mut Remote, ctx: &egui::Context, done: impl Fn(&Remote) -> bool) {
    let start = Instant::now();
    loop {
        remote.poll_background(ctx);
        if let Some((op, msg)) = &remote.error {
            panic!("{}: {msg}", op.wire())
        }
        if done(remote) {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(35),
            "timed out: {}, {:?} {}",
            remote.source_status(),
            remote.selected_source_state(),
            remote.status["packets"]
        );
        remote.schedule(ctx);
        std::thread::sleep(Duration::from_millis(10));
    }
}
fn run(worker: &RangeView, req: Request, ctx: &egui::Context) -> Data {
    let generation = worker.submit(req.clone(), ctx).unwrap();
    let start = Instant::now();
    loop {
        if let Some(page) = worker.take() {
            assert_eq!(generation, page.generation);
            assert_eq!(req, page.request);
            assert_eq!(&page.source, worker.source());
            return page.result.unwrap();
        }
        assert!(start.elapsed() < Duration::from_secs(60), "timeout {req:?}");
        std::thread::sleep(Duration::from_millis(2))
    }
}
fn metrics(label: &str, start: Instant) {
    eprintln!(
        "INDEXED_QA {label} {:.3} ms",
        start.elapsed().as_secs_f64() * 1000.
    );
}
#[test]
#[ignore = "requires a fresh --interactive isolated namespace and explicit config"]
fn isolated_ssh_start_snapshot_disconnect_stop_download() {
    let config_path =
        PathBuf::from(std::env::var_os("PA_ISOLATED_AGENT_CONFIG").expect("test profile"));
    let config = config::RemoteConfig::load_from(&config_path).unwrap();
    assert!(
        config.strict_host_key
            && config.state_dir.contains("/qa110-")
            && config.state_dir.ends_with("/state")
            && config.agent_bin.contains("/qa110-")
            && config.service_start_command.is_empty()
    );
    let mut remote = Remote::from_config(config);
    let ctx = egui::Context::default();
    remote.open = true;
    let connected = Instant::now();
    remote.connect(&ctx);
    wait_for(&mut remote, &ctx, |r| r.ready() && !r.discovery);
    metrics("connect", connected);
    assert!(remote.workbench_query);
    assert!(remote.sessions.is_empty() && !is_active(&remote.recording));
    assert_eq!(remote.interfaces.len(), 1);
    assert_eq!(remote.interfaces[0]["name"], "lo");
    assert_eq!(remote.interfaces[0]["supported"], true);
    remote.interface = "lo".into();
    let t = Instant::now();
    remote.begin_listening(&ctx);
    wait_for(&mut remote, &ctx, |r| {
        r.selected_source().is_some_and(|(_, n, on)| n >= 256 && on)
    });
    metrics("explicit_start_to_first_256", t);
    let (id, n, _) = remote.selected_source().unwrap();
    let (first, last) = remote.selected_time_bounds().unwrap();
    assert!(remote.supports_indexed_view());
    let scope = Scope {
        local_section: Some(0),
        through_id: n,
        start_ns: first as i128,
        end_ns: last as i128 + 1,
        filter: Filter {
            local_expression: Some(Arc::new(QueryExpr::Protocol("UDP".into()))),
            ..Default::default()
        },
    };
    let w = remote.start_range_view().unwrap();
    let t = Instant::now();
    let Data::Rows(p) = run(
        &w,
        Request::Rows {
            scope: scope.clone(),
            before_id: None,
            limit: 64,
        },
        &ctx,
    ) else {
        panic!()
    };
    metrics("first_rows", t);
    assert_eq!(p.rows.len(), 64);
    let packet = p.rows[0].clone();
    let t = Instant::now();
    let Data::Detail(d) = run(
        &w,
        Request::Detail {
            through_id: n,
            packet_id: packet.packet_id,
        },
        &ctx,
    ) else {
        panic!()
    };
    metrics("evidence", t);
    assert!(detail_matches_row(&d, &packet));
    assert!(d.raw.windows(8).any(|b| b == b"PA-SOAK-"));
    let width = (scope.end_ns - scope.start_ns + 31) / 32;
    let view = topology::View {
        interval: (scope.start_ns, scope.end_ns),
        edges_ns: (0..=32).map(|i| scope.start_ns + i * width).collect(),
        through: None,
        focus: None,
        rank: topology::Rank::Bytes,
        mode: Default::default(),
        cards: [10, 10],
        page: 0,
        search: String::new(),
    };
    let t = Instant::now();
    let map = w
        .index
        .as_ref()
        .unwrap()
        .topology(&scope, &view, &AtomicBool::new(false))
        .unwrap();
    metrics("map", t);
    assert!(remote.supports_comparison());
    if remote.workbench_lanes {
        let t = Instant::now();
        let spec = protocol_analyzer_paged_history::lanes::List::default();
        let result = w
            .index
            .as_ref()
            .unwrap()
            .lanes(&scope, spec, &AtomicBool::new(false))
            .unwrap();
        assert!(result.valid(spec, n));
        metrics("application_lanes", t);
    }
    if remote.workbench_review {
        let t = Instant::now();
        let service = w.index.as_ref().unwrap();
        let mut checked = 0;
        loop {
            let report = service
                .review(&scope, Default::default(), &AtomicBool::new(false))
                .unwrap();
            assert!(report.coverage.checked > checked);
            checked = report.coverage.checked;
            if checked == n {
                assert_eq!(report.coverage.matched, n);
                assert_eq!(report.flows.iter().map(|f| f.frames()).sum::<u64>(), n);
                let packet_id = report.flows[0].first;
                let Data::Detail(item) = run(
                    &w,
                    Request::Detail {
                        through_id: n,
                        packet_id,
                    },
                    &ctx,
                ) else {
                    panic!()
                };
                assert!(item.raw.windows(8).any(|b| b == b"PA-SOAK-"));
                metrics("review_and_jump", t);
                break;
            }
        }
    }
    let middle = scope.start_ns + (scope.end_ns - scope.start_ns) / 2;
    let t = Instant::now();
    use protocol_analyzer_paged_history::comparison::{Comparison, Dimension, Metric, Subject};
    let spec = Comparison {
        periods: [(middle, scope.end_ns), (scope.start_ns, middle)],
        dimension: Dimension::Protocol,
        metric: Metric::Bytes,
        page: 0,
        through: None,
    };
    let comparison = w
        .index
        .as_ref()
        .unwrap()
        .compare(&scope, &spec, &AtomicBool::new(false))
        .unwrap();
    metrics("compare", t);
    assert_eq!(comparison.totals.iter().map(|s| s.packets).sum::<u64>(), n);
    assert_eq!(comparison.entries.len(), 1);
    assert_eq!(
        comparison.entries[0].subject,
        Subject::Protocol("UDP".into())
    );
    for ((lo, hi), sample) in spec.periods.into_iter().zip(comparison.totals) {
        if let Some(packet_id) = sample.example {
            let Data::Detail(item) = run(
                &w,
                Request::Detail {
                    through_id: n,
                    packet_id,
                },
                &ctx,
            ) else {
                panic!()
            };
            assert_eq!(item.row.packet_id, packet_id);
            assert!((lo..hi).contains(&i128::from(item.row.time_ns)));
            assert!(item.raw.windows(8).any(|b| b == b"PA-SOAK-"));
        }
    }
    assert_eq!(map.frames, n);
    assert_eq!(map.links.iter().map(|e| e.count.frames).sum::<u64>(), n);
    for _ in 0..4 {
        let t = Instant::now();
        let Data::ProtocolBuckets(page) = run(
            &w,
            Request::ProtocolBuckets {
                scope: scope.clone(),
                width_ns: width,
                after_id: None,
            },
            &ctx,
        ) else {
            panic!()
        };
        metrics("buckets", t);
        assert_eq!(page.snapshot, n);
        assert_eq!(page.buckets.iter().map(|b| b.count).sum::<u64>(), n);
        let t = Instant::now();
        let Data::LocalCount { count, .. } = run(
            &w,
            Request::LocalCount {
                scope: scope.clone(),
                through: None,
            },
            &ctx,
        ) else {
            panic!()
        };
        metrics("filter", t);
        assert_eq!(count, n);
    }
    drop(w);
    remote.disconnect();
    assert!(remote.selected_source().is_some_and(|(_, _, ok)| !ok));
    remote.connect(&ctx);
    wait_for(&mut remote, &ctx, |r| {
        r.selected_source()
            .is_some_and(|(s, m, c)| s == id && m > n && c)
            && r.ready()
    });
    let live = remote.selected_source().unwrap().1;
    let w = remote.start_range_view().unwrap();
    let Data::Detail(again) = run(
        &w,
        Request::Detail {
            through_id: n,
            packet_id: packet.packet_id,
        },
        &ctx,
    ) else {
        panic!()
    };
    assert_eq!(d.raw, again.raw);
    drop(w);
    remote.stop_capture(id.session.clone(), &ctx);
    wait_for(&mut remote, &ctx, |r| {
        r.ready() && r.selected_source_state() == Some("stopped")
    });
    let (saved, count, ok) = remote.selected_source().unwrap();
    assert!(ok && saved == id && count >= live);
    remote.request_segments(0, &ctx);
    wait_for(&mut remote, &ctx, |r| {
        r.ready() && !r.archive.segments.is_empty()
    });
    let file = config_path.with_file_name(format!("{}.pcap", id.session));
    let segment = remote.archive.segments[0].clone();
    remote.start_download(segment.clone(), file.clone(), &ctx);
    wait_for(&mut remote, &ctx, |r| r.ready() && r.download.is_none());
    assert_eq!(std::fs::metadata(&file).unwrap().len(), segment.bytes);
    let capture = protocol_analyzer_core::Capture::open(&file).unwrap();
    assert_eq!(capture.packets.len() as u64, count);
    assert_eq!(capture.packets[packet.packet_id as usize - 1].data, d.raw);
    eprintln!("INDEXED_QA initial={n} after_reconnect={live} saved={count} same_frame={} bytes={} kernel_dropped={}",
        packet.packet_id,segment.bytes,remote.status["kernel_dropped"]);
    remote.disconnect();
}
