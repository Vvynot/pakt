use super::*;
use crate::{
    history::{QueryFilter, Snapshot, DATABASE_FILE},
    sqlite::{Db, Value},
    workbench::ProtocolBin,
};

const MS: i128 = 1_000_000;

// Read the visible frames in arrival order independently of time_grid, time
// indexes, SQL grouping, and the production boundary calculations.
fn check_prefix(db: &Db, snap: &Snapshot<'_>) -> Result<()> {
    let ceiling = snap.through_id().unwrap();
    let mut scan = db.prepare(
        "SELECT id, ns, protocol, caplen, original_len FROM frames NOT INDEXED
         WHERE id <= ? AND section = 0 ORDER BY id",
    )?;
    scan.bind(&[Value::Int(ceiling)])?;
    let mut frames = Vec::new();
    while let Some(row) = scan.next()? {
        frames.push((
            row.int(0)?,
            i128::from(row.int(1)?),
            row.text_or_none(2)?.unwrap(),
            row.int(3)? as u64,
            row.int(4)? as u64,
        ));
    }
    assert_eq!(frames.len(), (ceiling + 1) as usize);
    for (from, to, width) in [
        (0, 6000, 1000),   // 1 s cells, guard on a boundary or inside a cell
        (17, 4973, 333),   // 100 ms cells split across unaligned bins
        (0, 1000, 250),    // entirely safe, half-open upper bound
        (1000, 2750, 250), // guard at the left edge
        (1500, 3100, 100), // a late arrival can precede the entire query
        (2500, 2800, 200), // guard and visible frames within the same cell
        (2531, 2580, 200), // partial final bin, upper bound at a timestamp tie
        (2579, 2581, 1),   // too narrow for the grid
    ] {
        let (from, to, width) = (from * MS, to * MS, width * MS);
        for protocol in [None, Some("tcp"), Some("UDP")] {
            let basic = Filter {
                protocol,
                endpoint: None,
            };
            let filter = QueryFilter::Basic(basic);
            let mut bins = BTreeMap::new();
            let mut bandwidth = BTreeMap::new();
            let mut facets = BTreeMap::<String, (u64, u64)>::new();
            let mut count = 0;
            let mut bytes = 0;
            let through = (2580 * MS, 13);
            let mut through_count = 0;
            for &(id, ns, ref name, caplen, original_len) in &frames {
                if !(from..to).contains(&ns)
                    || protocol.is_some_and(|p| !p.eq_ignore_ascii_case(name))
                {
                    continue;
                }
                count += 1;
                bytes += caplen;
                through_count += u64::from((ns, id) <= through);
                let start_ns = from + (ns - from) / width * width;
                let bin = bins.entry(start_ns).or_insert_with(|| ProtocolBin {
                    start_ns,
                    counts: BTreeMap::new(),
                    wire_bytes: BTreeMap::new(),
                });
                *bin.counts.entry(name.clone()).or_default() += 1;
                *bin.wire_bytes.entry(name.clone()).or_default() += original_len;
                let bw = bandwidth.entry(start_ns).or_insert(BandwidthBin {
                    start_ns,
                    frames: 0,
                    bytes: 0,
                });
                bw.frames += 1;
                bw.bytes += caplen;
                let facet = facets.entry(name.clone()).or_default();
                facet.0 += 1;
                facet.1 += caplen;
            }
            let mut facets: Vec<_> = facets.into_iter().map(|(p, (n, b))| (p, n, b)).collect();
            facets.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let case = format!("ceiling={ceiling} [{from},{to}) width={width} {protocol:?}");
            assert_eq!(
                snap.fixed_protocol_buckets(0, from, to, width, protocol, || false)?,
                bins.into_values().collect::<Vec<_>>(),
                "{case}"
            );
            assert_eq!(snap.protocol_facets(0, from, to, filter)?, facets, "{case}");
            assert_eq!(
                snap.count_range(0, from, to, filter, None)?,
                count,
                "{case}"
            );
            assert_eq!(
                snap.count_range(0, from, to, filter, Some(through))?,
                through_count,
                "{case}"
            );
            assert_eq!(
                snap.bandwidth_buckets(0, from, to, width, filter, || false)?,
                bandwidth.into_values().collect::<Vec<_>>(),
                "{case}"
            );
            let bucket = &snap.aggregate(
                Scope::Timed {
                    section: 0,
                    from,
                    to,
                },
                basic,
                1,
            )?[0];
            assert_eq!(
                (bucket.frames, bucket.captured_bytes),
                (count, bytes),
                "{case}"
            );
        }
    }
    Ok(())
}

#[test]
fn active_prefix_matches_frame_scan_after_ordered_and_late_commits() -> Result<()> {
    let temp = Temp::new()?;
    let path = temp.0.join("live.pcapng");
    let index = temp.0.join("index");
    let mut recorder = File::create(&path)?;
    let mut active = ActiveIndex::start(&index, File::open(&path)?, recorder.try_clone()?)?;
    recorder.write_all(&build_pcapng_shb())?;
    recorder.write_all(&build_pcapng_idb(1, 9, 0))?;
    let mut prefixes = Vec::new();
    let mut id = 0;
    let db = Db::open(&index.join(DATABASE_FILE), false, false)?;
    for times_ms in [
        &[
            0, 99, 100, 101, 999, 1000, 1200, 1700, 1999, 2000, 2100, 2450, 2550, 2580,
        ][..],
        &[2580, 2700, 3000, 3500, 4000],
        // The minimum of the hidden suffix is neither its first nor last frame.
        &[5000, 1370, 1000, 3050],
    ] {
        let mut batch = Vec::new();
        for &ms in times_ms {
            let data = synthetic_ipv4_frame(id);
            let ns = ms * 1_000_000u64;
            let original_len = data.len() as u32 + id as u32;
            recorder.write_all(&build_pcapng_epb(0, ns, original_len, &data, None))?;
            batch.push(ObservedFrame {
                observation: Observation {
                    timestamp_ticks: Some(ns),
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
            id += 1;
        }
        recorder.flush()?;
        prefixes.push(LocalHistory::open_active(active.commit(batch)?)?);
        for pinned in &prefixes {
            pinned.snapshot(|snap| check_prefix(&db, snap))?;
        }
    }
    Ok(())
}
