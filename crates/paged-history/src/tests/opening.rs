use super::*;
use crate::{
    history::DATABASE_FILE,
    import::{ImportControl, ImportPhase},
    sqlite::Db,
};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

#[test]
fn high_cardinality_offline_merge_matches_the_live_commit() -> Result<()> {
    let tmp = Temp::new()?;
    let indexed = tmp.0.join("offline");
    let active = tmp.0.join("active");
    let metadata = FileStreamMetadata {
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
    };
    for (dir, live) in [(&indexed, false), (&active, true)] {
        let mut writer = Writer::create(dir, "pcap", live)?;
        // First a direct batch. The next batch crosses the threshold while
        // retaining duplicate endpoints, untimed packets and tied timestamps.
        for batch in [0..32, 32..6500, 6500..6800] {
            let mut input = batch.map(|i: u32| {
                let mut data = synthetic_ipv4_frame(0);
                let addr = (0x0a000000 + i).to_be_bytes();
                data[26..30].copy_from_slice(&addr);
                if i % 17 == 0 {
                    data[30..34].copy_from_slice(&addr);
                }
                ObservedFrame {
                    observation: Observation {
                        timestamp_ticks: (i % 41 != 0).then_some(u64::from(i % 52)),
                        ticks_per_second: (i % 41 != 0).then_some(1_000_000),
                        timestamp_offset_seconds: None,
                        interface_id: 0,
                        section: i % 2,
                        linktype: 1,
                        original_len: data.len() as u32,
                        data,
                    },
                    attribution: None,
                    direction: None,
                }
            });
            writer.append(|| Ok(input.next()))?;
        }
        if live {
            let db = Db::open(&dir.join(DATABASE_FILE), false, false)?;
            let mut stmt = db.prepare("SELECT count(DISTINCT id) FROM endpoint_postings")?;
            assert_eq!(stmt.next()?.unwrap().int(0)?, 6800);
        }
        writer.seal(&metadata)?;
    }
    let postings = |dir: &Path| -> Result<Vec<[i64; 5]>> {
        let db = Db::open(&dir.join(DATABASE_FILE), false, false)?;
        let mut q = db.prepare(
            "SELECT section,addr_id,ns,id,sides FROM endpoint_postings ORDER BY 1,2,3,4",
        )?;
        let mut rows = Vec::new();
        while let Some(r) = q.next()? {
            rows.push([r.int(0)?, r.int(1)?, r.int(2)?, r.int(3)?, r.int(4)?]);
        }
        Ok(rows)
    };
    let rows = postings(&indexed)?;
    assert!(rows.iter().any(|row| row[4] == 3));
    assert_eq!(rows, postings(&active)?);
    Ok(())
}

#[test]
fn cancel_cache_wait_without_reimporting_or_replacing_the_slot() -> Result<()> {
    let temp = Temp::new()?;
    let input = temp.0.join("reopen.pcap");
    let root = temp.0.join("cache");
    write_synthetic_pcap(&input, 20, 1)?;
    let policy = CachePolicy::default();
    let opened = LocalHistory::open_or_import_cached(&input, Some(&root), policy)?;
    assert_eq!(opened.outcome, CacheOutcome::ColdBuild);
    let file = crate::platform::open_private_lock_file(&root.join("cache.lock"))?;
    crate::platform::lock_exclusive(&file)?;
    let progress = Arc::new(ImportControl::default());
    let token = Arc::clone(&progress);
    let worker = std::thread::spawn(move || {
        LocalHistory::open_with_progress(&input, Some(&root), policy, &token).is_err()
    });
    let start = Instant::now();
    while progress.phase() != ImportPhase::WaitingForCache {
        assert!(start.elapsed() < Duration::from_secs(5) && !worker.is_finished());
        std::thread::sleep(Duration::from_millis(5));
    }
    progress.cancel();
    while !worker.is_finished() {
        assert!(start.elapsed() < Duration::from_secs(8));
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(worker.join().unwrap());
    drop(file);
    assert_eq!(opened.history.inventory()?.frames, 20);
    assert_eq!(crate::inspect_cache(&temp.0.join("cache"))?.slots, 1);
    Ok(())
}

#[test]
fn cancelling_mid_parse_discards_private_build_then_allows_retry() -> Result<()> {
    let temp = Temp::new()?;
    let root = temp.0.join("cache");
    let input = temp.0.join("long.pcap");
    write_synthetic_pcap(&input, 32_768, 20)?;
    let original = fs::read(&input)?;
    let control = Arc::new(ImportControl::default());
    let token = Arc::clone(&control);
    let result = std::thread::scope(|scope| {
        let t = scope.spawn(|| {
            LocalHistory::open_with_progress(&input, Some(&root), CachePolicy::default(), &token)
                .is_err()
        });
        let start = Instant::now();
        while !matches!(control.phase(), ImportPhase::Reading { .. }) {
            assert!(!t.is_finished() && start.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(2));
        }
        control.cancel();
        t.join().unwrap()
    });
    assert!(result);
    assert_eq!(fs::read(&input)?, original);
    assert!(!fs::read_dir(&root)?
        .flatten()
        .any(|e| e.file_name().to_string_lossy().starts_with("building-")));
    assert_eq!(crate::inspect_cache(&root)?.slots, 0);
    let retry = LocalHistory::open_or_import_cached(&input, Some(&root), CachePolicy::default())?;
    assert_eq!(retry.outcome, CacheOutcome::ColdBuild);
    assert_eq!(retry.history.inventory()?.frames, 32_768);
    Ok(())
}

#[test]
fn cancellation_during_address_sort_discards_only_its_private_files() -> Result<()> {
    let temp = Temp::new()?;
    let input = temp.0.join("distinct.pcap");
    let root = temp.0.join("cache");
    let unrelated = root.join("building-notes");
    crate::platform::create_private_dir_all(&unrelated)?;
    fs::write(unrelated.join(DATABASE_FILE), b"untouched")?;
    write_synthetic_pcap(&input, 32768, 25)?;
    let mut bytes = fs::read(&input)?;
    let mut at = 24usize;
    for index in 0..32768u32 {
        let len = u32::from_le_bytes(bytes[at + 8..at + 12].try_into()?) as usize;
        at += 16;
        // Unique Ethernet source, including ARP frames.
        bytes[at + 8..at + 12].copy_from_slice(&index.to_be_bytes());
        at += len;
    }
    fs::write(&input, &bytes)?;
    let progress = ImportControl::default();
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| {
            LocalHistory::open_with_progress(&input, Some(&root), CachePolicy::default(), &progress)
                .is_err()
        });
        let start = Instant::now();
        while progress.phase() != ImportPhase::Addresses {
            assert!(!worker.is_finished() && start.elapsed() < Duration::from_secs(40));
            std::thread::sleep(Duration::from_millis(1));
        }
        progress.cancel();
        assert!(worker.join().unwrap());
    });
    assert_eq!(fs::read(&input)?, bytes);
    assert_eq!(fs::read(unrelated.join(DATABASE_FILE))?, b"untouched");
    assert_eq!(crate::inspect_cache(&root)?.slots, 0);
    assert!(fs::read_dir(&root)?.flatten().all(|e| {
        e.path() == unrelated || !e.file_name().to_string_lossy().starts_with("building-")
    }));
    Ok(())
}
