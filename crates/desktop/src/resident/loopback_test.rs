//! Explicit opt-in acceptance on a Mac. Both UDP sockets are owned here.
//! This path never ships in desktop builds and never captures a host adapter.
use super::*;
use protocol_analyzer_core::FileCaptureStream;
use protocol_analyzer_paged_history::workbench::{LocalHistory, Predicate, Query};
use std::{io::BufReader, net::UdpSocket, thread, time::Duration};
const MAGIC: &[u8] = b"PA110-loopback-sequence:";
fn sequence(data: &[u8]) -> Option<u64> {
    let i = data.windows(MAGIC.len()).position(|s| s == MAGIC)? + MAGIC.len();
    Some(u64::from_be_bytes(data.get(i..i + 8)?.try_into().ok()?))
}

fn exercise(recorder: &mut Recorder, dir: &Path, seconds: u64, pps: u64) -> Result<(), String> {
    let (tx, rx) = (
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        UdpSocket::bind("127.0.0.1:0").unwrap(),
    );
    let (src, dst) = (tx.local_addr().unwrap(), rx.local_addr().unwrap());
    rx.connect(src).unwrap();
    tx.connect(dst).unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let filter = format!(
        "ip and udp and src host 127.0.0.1 and dst host 127.0.0.1 and src port {} and dst port {}",
        src.port(),
        dst.port()
    );
    recorder.command(Command::Start {
        interface: "lo0".into(),
        filter,
        request: 314159,
        folder: None,
    });
    let start = Instant::now();
    while recorder.state.phase == Phase::Request && start.elapsed() < Duration::from_secs(110) {
        recorder.tick();
        thread::sleep(Duration::from_millis(20));
    }
    if recorder.state.phase != Phase::Live {
        return Err(format!("start {:?}", recorder.state.failed));
    }
    eprintln!("QA_OPEN live after {:?}", start.elapsed());
    let start = Instant::now();
    let sender = thread::spawn(move || {
        let mut data = [0x5au8; 100];
        let mut received = [0u8; 128];
        data[..MAGIC.len()].copy_from_slice(MAGIC);
        let mut count = 0;
        let rounds = seconds * 100;
        for j in 1..=rounds {
            let due = j * pps / 100;
            while count < due {
                data[MAGIC.len()..MAGIC.len() + 8].copy_from_slice(&count.to_be_bytes());
                assert_eq!(tx.send(&data).unwrap(), data.len());
                let n = rx.recv(&mut received).unwrap();
                assert_eq!(received[..n], data);
                count += 1;
            }
            thread::sleep(
                (start + Duration::from_millis(j * 10)).saturating_duration_since(Instant::now()),
            );
        }
        (count, tx, rx)
    });
    let mut checks = 0;
    let mut last = 0;
    let mut checkpoint = None;
    let mut last_query = start;
    let mut at_500k = None;
    let mut first = None;
    while !sender.is_finished() {
        recorder.tick();
        if recorder.state.phase != Phase::Live {
            return Err(format!("stopped {:?}", recorder.state.failed));
        }
        if let Some((owner, latest)) = &recorder.lease {
            let n = latest.prefix.frames();
            if first.is_none() {
                first = Some(start.elapsed());
                eprintln!("QA_FIRST {:?} frames={n}", first);
            }
            if n >= 500_000 && at_500k.is_none() {
                at_500k = Some(Instant::now());
            }
            if n > last && last_query.elapsed() >= Duration::from_millis(680) {
                // Reattach each time. No retained connection or page may hide a stale read.
                let (guard, mut reader) =
                    ActiveRecording::rejoin(&owner.location()?, recorder.state.id())?;
                let pubn = recorder.state.publication.as_ref().unwrap();
                let prefix = reader
                    .publish(n, pubn.bytes, pubn.sections.clone(), false)
                    .unwrap();
                let section = prefix.sections()[0];
                let view = LocalHistory::open_active(prefix).unwrap();
                let to = if checks % 4 == 3 {
                    section.first_ns + (section.last_ns - section.first_ns) / 2
                } else {
                    section.last_ns
                } + 1;
                let query = Query {
                    section: section.section,
                    from: i128::from(to.saturating_sub([1, 4, 8, 30][checks % 4] * 1_000_000_000)),
                    to: to.into(),
                    filter: Predicate::Protocol(Some("UDP")),
                };
                let began = Instant::now();
                let count = view.count_matching(query).unwrap();
                let count_us = began.elapsed().as_micros();
                let t = Instant::now();
                let page = view.packets(query, None).unwrap();
                let page_us = t.elapsed().as_micros();
                assert!(count > 0 && page.rows.len() as u64 == count.min(64));
                let t = Instant::now();
                let detail = view.detail((page.rows[0].id + 1) as u64).unwrap();
                let detail_us = t.elapsed().as_micros();
                let round_us = began.elapsed().as_micros();
                let seq = sequence(&detail.packet.data).expect("only test traffic");
                assert!(view.detail(n + 1).is_err());
                drop(view);
                let mut save_prefix_us = None;
                if n >= 500_000 && checkpoint.is_none() {
                    let path = dir.join("live-prefix.pcapng");
                    let save_started = Instant::now();
                    guard.save_prefix(&latest.prefix, &path)?;
                    save_prefix_us = Some(save_started.elapsed().as_micros());
                    assert_eq!(path.metadata().unwrap().len(), latest.prefix.bytes());
                    checkpoint = Some((n, path));
                }
                eprintln!(
                    "QA_QUERY {}",
                    serde_json::json!({"elapsed":start.elapsed().as_secs_f64(),"match":count,"seq":seq,"n":n,"count_us":count_us,"page_us":page_us,"detail_us":detail_us,"round_us":round_us,"save_prefix_us":save_prefix_us,"pid":detail.attribution.is_some(),"direction":detail.direction.is_some()})
                );
                if checks == 0 || checks == 5 {
                    recorder.mark();
                }
                last = n;
                checks += 1;
                last_query = Instant::now();
            }
        }
        thread::sleep(Duration::from_millis(22));
    }
    let (sent, _tx, _rx) = sender.join().unwrap();
    thread::sleep(Duration::from_millis(500));
    recorder.command(Command::Stop { save: false, op: 1 });
    let stopping = Instant::now();
    while recorder.busy() && stopping.elapsed() < Duration::from_secs(120) {
        recorder.tick();
        thread::sleep(Duration::from_millis(25));
    }
    if recorder.busy() || recorder.state.failed.is_some() {
        return Err(format!("stop {:?}", recorder.state.failed));
    }
    let (owner, window) = recorder.lease.as_ref().ok_or("no committed frames")?;
    eprintln!("QA_KERNEL_DROPPED {:?}", recorder.state.kernel_dropped);
    assert!(window.prefix.is_finished());
    let target = save(
        &dir.join("verified"),
        owner,
        window,
        &recorder.state.markers,
        true,
        recorder.state.kernel_dropped,
    )?;
    assert_eq!(
        recording_marks::open(&target).kernel_dropped,
        recorder.state.kernel_dropped
    );
    for (n, path) in checkpoint
        .iter()
        .chain(std::iter::once(&(window.prefix.frames(), target)))
    {
        let mut reader = FileCaptureStream::new(BufReader::new(File::open(path).unwrap())).unwrap();
        let mut observed = vec![0u8; sent as usize];
        let mut total = 0;
        while let Some(frame) = reader.next_frame().unwrap() {
            let idx = sequence(&frame.observation.data).unwrap() as usize;
            observed[idx] = observed[idx].saturating_add(1);
            total += 1;
        }
        let missing = observed.iter().filter(|&&x| x == 0).count();
        eprintln!(
            "QA_SAVED {}",
            serde_json::json!({"n":n,"observed":total,"distinct":observed.len()-missing,"repeated":observed.iter().filter(|&&x|x>1).count(),"sent":sent,"markers":recorder.state.markers.len(),"path":path,"post500_s":at_500k.map(|x|x.elapsed().as_secs_f64())})
        );
        assert_eq!(total, *n);
        if *n == window.prefix.frames() {
            assert_eq!(missing, 0);
        }
    }
    assert!(checks > 0);
    Ok(())
}

#[test]
#[ignore = "explicit QA only: macOS will ask the operator for capture authorization"]
fn mac_owned_loopback_session() {
    let dir = PathBuf::from(
        std::env::var_os("PA_MAC_LOOPBACK_NEW_FOLDER").expect("provide a new private QA directory"),
    );
    assert!(dir.is_absolute());
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let seconds = std::env::var("PA_MAC_LOOPBACK_SECONDS")
        .map(|v| v.parse::<u64>().unwrap())
        .unwrap_or(8)
        .clamp(4, 7200);
    let pps = std::env::var("PA_MAC_LOOPBACK_PPS")
        .map(|v| v.parse::<u64>().unwrap())
        .unwrap_or(250)
        .clamp(5, 5000);
    let mut recorder = Recorder::default();
    let result = exercise(&mut recorder, &dir, seconds, pps);
    if recorder.busy() {
        recorder.stop(false);
    }
    result.unwrap()
}
