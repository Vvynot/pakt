//! Lifecycle checks against the same service request shape used by the app.
use super::*;
use protocol_analyzer_core::Capture;
use protocol_analyzer_paged_history::investigation::{Operation, Request, Response, Window};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Fixture {
    fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt;
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "pa-index-test-{}-{}-{}",
            std::process::id(),
            now_ns(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        private_dir(&root.join("sessions")).unwrap();
        let f = Self(root);
        f.add("test");
        f
    }
    fn add(&self, id: &str) {
        self.add_sequence(id, 5, |i| 50 + i)
    }
    fn add_sequence(&self, id: &str, count: u64, time: impl Fn(u64) -> u64) {
        let dir = self.0.join("sessions").join(id);
        private_dir(&dir).unwrap();
        let mut s = Session::running(id.into(), "lo".into(), 1 << 24, None);
        s.generation = Some("a".repeat(32));
        let records = dir.join("records");
        let mut store = Store::open(records.clone(), s.quota_bytes, MIN_SEGMENT).unwrap();
        let sample = Capture::open(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap"),
        )
        .unwrap();
        for n in 0..count {
            let p = &sample.packets[(n % 5) as usize];
            let timestamp = time(n);
            if store.would_rotate(p.data.len()) {
                store.commit_buffered(false).unwrap();
            }
            store
                .append_buffered(timestamp, p.original_len, &p.data)
                .unwrap();
            if n % 1024 == 1023 {
                store.commit_buffered(false).unwrap();
            }
            s.observe_timestamp(timestamp);
        }
        store.seal().unwrap();
        update_storage(&mut s, &store);
        assert_eq!(s.packets, count);
        drop(store);
        finalize_capture(&dir, &mut s, Ok("requested"));
        persist(&dir, &s).unwrap();
        for item in fs::read_dir(&records).unwrap() {
            fs::set_permissions(item.unwrap().path(), fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::set_permissions(&records, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(dir.join("session.json"), fs::Permissions::from_mode(0o600)).unwrap();
    }
    fn slot(&self) -> PathBuf {
        self.0.join(".pa-analysis-v1")
    }
    fn data(&self) -> PathBuf {
        self.0
            .join("sessions/test/records/segment-0000000000000000.pcap")
    }
    fn database(&self) -> PathBuf {
        self.slot().join("history.sqlite3")
    }
    fn agent(&self) -> Agent {
        Agent::open(&self.0, Limits::default(), vec![]).unwrap()
    }
    fn saved(&self) -> Vec<u8> {
        fs::read(self.slot().join("projection.json")).unwrap()
    }
}

fn query(agent: &Agent, id: &str, n: u64, op: Operation) -> Result<Response, RpcError> {
    let q = Request {
        through_id: n,
        operation: op,
        window: Window {
            section: 0,
            from: 0,
            to: 100,
            expression: None,
        },
    };
    let arg = json!({"session_id":id,"generation":"a".repeat(32),"request":q});
    let response = agent.dispatch("workbench_v2", arg.as_object().unwrap().clone())?;
    assert_eq!(response["phase"], "ready");
    assert_eq!(response["through_id"], n);
    assert_eq!(response["indexed"], n);
    Ok(serde_json::from_value(response["result"].clone()).unwrap())
}

fn count(agent: &Agent, id: &str, n: u64) {
    let Response::Count(result) = query(agent, id, n, Operation::Count { through: None }).unwrap()
    else {
        panic!()
    };
    assert_eq!(result, n);
}

#[test]
fn only_a_complete_projection_reopens_and_older_windows_keep_their_ceiling() {
    let f = Fixture::new();
    count(&f.agent(), "test", 3);
    assert!(!f.slot().exists());
    count(&f.agent(), "test", 5);
    let original = f.saved();
    let file = File::open(f.database()).unwrap();
    let agent = f.agent();
    count(&agent, "test", 2);
    count(&agent, "test", 5);
    assert!(query(&agent, "test", 2, Operation::Frame { packet_id: 3 }).is_err());
    let Response::Frame(v) = query(&agent, "test", 2, Operation::Frame { packet_id: 2 }).unwrap()
    else {
        panic!()
    };
    assert_eq!(v.ticks, Some(51));
    assert!(!v.raw.is_empty());
    assert_eq!(f.saved(), original);
    assert_eq!(
        file.metadata().unwrap().ino(),
        fs::metadata(f.database()).unwrap().ino()
    );
    assert_eq!(fs::read_dir(f.slot()).unwrap().count(), 3);
}

#[test]
fn changed_payload_invalidates_the_live_reader_and_an_equal_length_replacement_rebuilds() {
    use std::os::unix::fs::FileExt;
    let f = Fixture::new();
    count(&f.agent(), "test", 5);
    let original = f.saved();
    let live = f.agent();
    count(&live, "test", 5);
    let mut data = fs::read(f.data()).unwrap();
    data[40] ^= 1;
    let tmp = f.0.join("replacement");
    fs::write(&tmp, &data).unwrap();
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(tmp, f.data()).unwrap();
    assert!(query(&live, "test", 5, Operation::Count { through: None }).is_err());
    drop(live);
    let Response::Frame(v) =
        query(&f.agent(), "test", 5, Operation::Frame { packet_id: 1 }).unwrap()
    else {
        panic!()
    };
    assert_eq!(v.raw[0], data[40]);
    let current = f.saved();
    assert_ne!(current, original);
    let mut from_disk = OpenOptions::new().write(true).open(f.data()).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(4));
    from_disk.write_all_at(&[data[40] ^ 2], 40).unwrap();
    from_disk.flush().unwrap();
    count(&f.agent(), "test", 5);
    assert_ne!(current, f.saved());
}

#[test]
fn corrupt_analysis_and_foreign_generation_cannot_override_recorded_bytes() {
    let f = Fixture::new();
    count(&f.agent(), "test", 5);
    let original = fs::read(f.data()).unwrap();
    fs::write(f.database(), b"incomplete").unwrap();
    count(&f.agent(), "test", 5);
    let path = f.slot().join("projection.json");
    let mut stale: Value = serde_json::from_slice(&f.saved()).unwrap();
    stale["key"][1] = json!("b".repeat(32));
    fs::write(&path, serde_json::to_vec(&stale).unwrap()).unwrap();
    count(&f.agent(), "test", 5);
    let fresh: Value = serde_json::from_slice(&f.saved()).unwrap();
    assert_eq!(fresh["key"][1], "a".repeat(32));
    fs::write(&path, b"{").unwrap();
    count(&f.agent(), "test", 5);
    assert!(f.saved().len() > 1);
    assert_eq!(fs::read(f.data()).unwrap(), original);
}

#[test]
fn private_slot_refuses_links_and_unrecognized_files_without_touching_their_contents() {
    let f = Fixture::new();
    let other = f.0.join("unrelated");
    private_dir(&other).unwrap();
    let foreign = other.join("history.sqlite3");
    fs::write(&foreign, b"unrelated").unwrap();
    symlink(&other, f.slot()).unwrap();
    count(&f.agent(), "test", 5);
    fs::remove_file(f.slot()).unwrap();
    count(&f.agent(), "test", 5);
    fs::remove_file(f.database()).unwrap();
    symlink(&foreign, f.database()).unwrap();
    count(&f.agent(), "test", 5);
    assert!(f.database().is_symlink());
    fs::remove_file(f.database()).unwrap();
    fs::hard_link(&foreign, f.database()).unwrap();
    count(&f.agent(), "test", 5);
    assert_eq!(fs::metadata(&foreign).unwrap().nlink(), 2);
    assert_eq!(fs::read(&foreign).unwrap(), b"unrelated");
    let extra = f.slot().join("my-record.pcap");
    fs::write(&extra, b"keep me").unwrap();
    count(&f.agent(), "test", 5);
    assert_eq!(fs::read(extra).unwrap(), b"keep me");
}

#[test]
fn one_slot_only_and_eviction_does_not_remove_other_recordings() {
    let f = Fixture::new();
    f.add("other");
    let agent = f.agent();
    count(&agent, "test", 5);
    let receipt = f.saved();
    count(&agent, "other", 5);
    assert_ne!(f.saved(), receipt);
    assert!(f.data().is_file());
    let mut index = agent.analysis.lock().unwrap();
    index.forget(&f.0, "test");
    assert!(f.database().is_file());
    index.forget(&f.0, "other");
    assert!(!f.slot().exists());
    assert!(f.data().is_file());
}

#[test]
fn opt_out_drops_only_analysis_and_prevents_its_recreation() {
    let f = Fixture::new();
    count(&f.agent(), "test", 5);
    assert!(f.database().exists());
    let original = fs::read(f.data()).unwrap();
    let limits = Limits {
        keep_stopped_index: false,
        ..Limits::default()
    };
    let a = Agent::open(&f.0, limits, vec![]).unwrap();
    assert!(!f.slot().exists());
    count(&a, "test", 5);
    a.shutdown().unwrap();
    drop(a);
    assert!(!f.slot().exists());
    assert_eq!(fs::read(f.data()).unwrap(), original);
}

#[test]
fn orderly_exit_can_finish_one_short_tail_but_never_imports_a_fresh_recording() {
    let f = Fixture::new();
    f.agent().shutdown().unwrap();
    assert!(!f.slot().exists());
    let a = f.agent();
    count(&a, "test", 3);
    assert!(!f.slot().exists());
    a.shutdown().unwrap();
    drop(a);
    let first = f.saved();
    count(&f.agent(), "test", 5);
    assert_eq!(first, f.saved());
    // External removal of a recording directory cannot leave an orphan slot.
    let unrelated = f.0.join("not-in-sessions");
    fs::rename(f.0.join("sessions/test"), &unrelated).unwrap();
    drop(f.agent());
    assert!(!f.slot().exists());
    assert!(unrelated
        .join("records/segment-0000000000000000.pcap")
        .is_file());
}

#[test]
fn missing_generation_or_partial_recovery_never_produces_a_durable_index() {
    let f = Fixture::new();
    let file = f.0.join("sessions/test/session.json");
    let mut session: Session = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    session.state = State::Failed;
    session.observed_uncommitted = Some(1);
    assert!(!session.reusable_projection());
    session.generation = None;
    assert!(!session.reusable_projection());
    session.generation = Some("a".repeat(32));
    fs::write(file, serde_json::to_vec(&session).unwrap()).unwrap();
    let a = f.agent();
    count(&a, "test", 5);
    a.shutdown().unwrap();
    drop(a);
    assert!(!f.slot().exists());
}

#[test]
fn untagged_scratch_and_arbitrary_database_are_never_adopted_or_deleted() {
    let f = Fixture::new();
    let foreign = f.0.join(".pa-view-999-1-2");
    for path in [&foreign, &f.slot()] {
        private_dir(path).unwrap();
        for name in ["history.sqlite3", "projection.json"] {
            let target = path.join(name);
            fs::write(&target, b"unknown contents").unwrap();
            fs::set_permissions(target, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    count(&f.agent(), "test", 5);
    for path in [&foreign, &f.slot()] {
        assert_eq!(
            fs::read(path.join("history.sqlite3")).unwrap(),
            b"unknown contents"
        );
        assert_eq!(
            fs::read(path.join("projection.json")).unwrap(),
            b"unknown contents"
        );
    }
}

#[test]
fn recovery_reclaims_its_own_abandoned_view_only() {
    let f = Fixture::new();
    count(&f.agent(), "test", 5);
    let dir = f.0.join(".pa-view-999-41-27");
    fs::rename(f.slot(), &dir).unwrap();
    let unknown = f.0.join(".pa-view-999-41-28");
    fs::create_dir(&unknown).unwrap();
    fs::write(unknown.join("projection.json"), b"manual").unwrap();
    drop(f.agent());
    assert!(!dir.exists());
    assert!(unknown.exists());
    assert!(f.data().is_file());
}

#[test]
fn first_window_checks_all_pages_keeps_ids_and_cannot_be_published_as_a_prefix() {
    const N: u64 = 65_600;
    let fixture = Fixture::new();
    // One late event several pages away and one duplicate at the upper
    // boundary. Neither binary searching arrival order nor inclusive ends work.
    fixture.add_sequence("late", N, |i| match i {
        63_123 => 65_261,
        65_588 => 65_262,
        _ => i,
    });
    let agent = fixture.agent();
    let ask = |through, from, to, operation| {
        let request = Request {
            through_id: through,
            operation,
            window: Window {
                section: 0,
                from,
                to,
                expression: None,
            },
        };
        let args = json!({"request":request,"session_id":"late","generation":"a".repeat(32)});
        agent
            .dispatch("workbench_v2", args.as_object().unwrap().clone())
            .unwrap()
    };
    let count = Operation::Count { through: None };
    let out = ask(N, 65_260, 65_262, count.clone());
    assert_eq!(out["phase"], "ready");
    assert_eq!(out["result"]["count"], 3);
    assert!(out["decoded_ordinals"][0].as_u64().unwrap() > 60_000);
    let page = ask(N, 65_260, 65_262, Operation::Rows { before: None });
    let ids = page["result"]["rows"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_u64().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(ids, vec![65_261, 65_260, 63_123]);
    assert_eq!(
        ask(65_261, 65_260, 65_262, count.clone())["result"]["count"],
        2
    );
    assert_eq!(ask(N, 70_000, 71_001, count.clone())["result"]["count"], 0);
    let frame = ask(N, 0, 1, Operation::Frame { packet_id: 63_124 });
    assert_eq!(frame["result"]["frame"]["row"]["id"], 63_123);
    assert_eq!(frame["result"]["frame"]["row"]["timestamp_ns"], 65_261);
    let direct = Capture::open(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/demo_traffic.pcap"),
    )
    .unwrap();
    assert_eq!(
        frame["result"]["frame"]["raw"],
        json!(direct.packets[3].data)
    );
    assert!(!fixture.slot().exists());
    drop(agent);
    assert!(!fixture.slot().exists());
    let dir = &fixture.0;
    assert!(!fs::read_dir(dir).unwrap().any(|e| e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with(".pa-view-")));
}

#[test]
fn cold_overview_and_bidirectional_packet_pages_equal_the_complete_history() {
    use protocol_analyzer_paged_history::workbench::PacketEdge::{Newer, Older};
    const N: u64 = 65_607;
    let fixture = Fixture::new();
    fixture.add_sequence("bulk", N, |i| if i % 17 == 0 { N - i } else { i / 2 });
    let agent = fixture.agent();
    use protocol_analyzer_paged_history::workbench::{Fact, QueryExpr};
    use QueryExpr::{Any, IsNot, Missing, Protocol};
    let ask = |n: u64, from: i128, to: i128, op: Operation, expression| {
        let request = Request {
            through_id: n,
            window: Window {
                section: 0,
                from,
                to,
                expression,
            },
            operation: op,
        };
        let args = json!({"request":request,"session_id":"bulk","generation":"a".repeat(32)});
        let mut previous = 0;
        loop {
            let response = agent
                .dispatch("workbench_v2", args.as_object().unwrap().clone())
                .unwrap();
            if response["phase"] == "ready" {
                break response;
            }
            assert_eq!(response["phase"], "indexing");
            let index = response["indexed"].as_u64().unwrap();
            assert!(index > previous && index < n);
            previous = index;
        }
    };
    let end = i128::from(N) + 1;
    let cases = [
        (N - 73, 0, end, Operation::Facets),
        (N, 0, end, Operation::Count { through: None }),
        (N, 0, end, Operation::Buckets { width_ns: 347 }),
        (N, 350, 61_004, Operation::Buckets { width_ns: 300 }),
        (N, 3, end, Operation::Facets),
        (N, 0, end, Operation::Rows { before: None }),
        (N, 0, end, Operation::Rows { before: Some(1) }),
        (N, 0, end, Operation::Rows { before: Some(74) }),
        (
            N,
            0,
            end,
            Operation::Rows {
                before: Some(52_234),
            },
        ),
        (N, 0, end, Operation::Adjacent { edge: Older(300) }),
        (
            N,
            0,
            end,
            Operation::Adjacent {
                edge: Newer(45_677),
            },
        ),
        (N, 0, end, Operation::Adjacent { edge: Newer(N) }),
        (N, 0, end, Operation::Adjacent { edge: Older(1) }),
    ];
    let conditions = [
        None,
        Some(Protocol("tCp".into())),
        Some(Any(vec![Protocol("ICMPv4".into()), Protocol("UDP".into())])),
        Some(IsNot(Box::new(Protocol("arp".into())))),
        Some(Missing(Fact::Protocol)),
    ];
    let cases = conditions
        .into_iter()
        .flat_map(|expr| {
            cases
                .clone()
                .into_iter()
                .map(move |(n, a, b, op)| (n, a, b, op, expr.clone()))
        })
        .collect::<Vec<_>>();
    let recent = cases
        .iter()
        .map(|(n, a, b, op, expr)| {
            let reply = ask(*n, *a, *b, op.clone(), expr.clone());
            assert!(
                reply["stage"] == "protocols" || reply["decoded_ordinals"].is_array(),
                "{op:?}"
            );
            reply["result"].clone()
        })
        .collect::<Vec<_>>();
    assert!(!fixture.slot().exists());
    // Out-of-order arrivals far from this packet prevent proving a local
    // neighbourhood. Repeat every query
    // through that independent SQL path and compare all public fields.
    let full = ask(N, 0, end, Operation::Flow { packet_id: 113 }, None);
    assert!(full["decoded_ordinals"].is_null());
    assert!(fixture.slot().exists());
    for ((n, a, b, op, expr), old) in cases.into_iter().zip(recent) {
        let reply = ask(n, a, b, op.clone(), expr.clone());
        assert_eq!(reply["result"], old, "{op:?} at {n}, {expr:?}");
    }
}

#[test]
fn first_flow_neighbours_are_exact_at_both_ends_and_after_a_short_prefix() {
    const N: u64 = 65_608;
    let fixture = Fixture::new();
    fixture.add_sequence("channel", N, |i| i / 16);
    let agent = fixture.agent();
    let ask = |n, operation| {
        let request = Request {
            through_id: n,
            operation,
            window: Window {
                section: 0,
                from: 0,
                to: i128::from(N),
                expression: None,
            },
        };
        let args = json!({"request":request,"session_id":"channel","generation":"a".repeat(32)});
        loop {
            let r = agent
                .dispatch("workbench_v2", args.as_object().unwrap().clone())
                .unwrap();
            if r["phase"] == "ready" {
                break r;
            }
            assert_eq!(r["phase"], "indexing");
        }
    };
    let anchors = [2, 32_002, 65_607];
    let saved = anchors.map(|packet_id| {
        let r = ask(N, Operation::Flow { packet_id });
        assert!(
            r["decoded_ordinals"].is_array(),
            "full import for {packet_id}"
        );
        assert_eq!(r["result"]["flow"].as_array().unwrap().len(), 128);
        r["result"].clone()
    });
    let short = ask(512, Operation::Count { through: None });
    assert_eq!(short["result"]["count"], 512);
    let frame = ask(N, Operation::Frame { packet_id: N });
    assert!(frame["decoded_ordinals"].is_array());
    assert_eq!(frame["result"]["frame"]["row"]["id"], N - 1);
    assert!(!fixture.slot().exists());
    ask(
        N,
        Operation::Count {
            through: Some((i128::from(N), N)),
        },
    );
    assert!(fixture.slot().exists());
    for (packet_id, value) in anchors.into_iter().zip(saved) {
        let r = ask(N, Operation::Flow { packet_id });
        assert_eq!(value, r["result"]);
    }
}
