use protocol_analyzer_paged_history::{
    cache::{directory_bytes, CachePolicy},
    history::DATABASE_FILE,
    import,
    sqlite::Result,
    workbench::{LocalHistory, Predicate, Query},
};
use serde_json::json;
use std::{
    env, fs,
    path::{Path, PathBuf},
    time::Instant,
};

fn sqlite_bytes(dir: &Path) -> u64 {
    let mut sum = 0u64;
    for name in [DATABASE_FILE, "history.sqlite3-wal", "history.sqlite3-shm"] {
        if let Ok(meta) = fs::metadata(dir.join(name)) {
            sum = sum.saturating_add(meta.len());
        }
    }
    sum
}

struct QueryBench {
    bucket_ms: f64,
    count_ms: f64,
    facets_ms: f64,
    page_ms: f64,
    detail_ms: f64,
    detail_verified: bool,
    matched_frames: u64,
    bucket_count: usize,
    page_rows: usize,
    facets: Vec<(String, u64, u64)>,
    frames: u64,
}

fn run_query_bench(history: &LocalHistory, protocol: Option<&str>) -> Result<QueryBench> {
    let catalog = history.catalog()?;
    let section = catalog
        .sections
        .first()
        .ok_or("catalog contains no sections")?;
    let from = i128::from(section.first_ns);
    let to = i128::from(section.last_ns) + 1;
    let span = (to - from).max(1);
    let width = ((span + 255) / 256).max(1);
    let query = Query {
        section: section.section,
        from,
        to,
        filter: Predicate::Protocol(protocol),
    };

    let t0 = Instant::now();
    let bins = history.protocol_buckets(query, width, || false)?;
    let bucket_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let matched_frames = history.count_matching(query)?;
    let count_ms = t1.elapsed().as_secs_f64() * 1000.0;

    let t2 = Instant::now();
    let facets = history.protocol_facets(query)?;
    let facets_ms = t2.elapsed().as_secs_f64() * 1000.0;

    let t3 = Instant::now();
    let page = history.packets(query, None)?;
    let page_ms = t3.elapsed().as_secs_f64() * 1000.0;

    let t4 = Instant::now();
    let detail_verified = if let Some(first_row) = page.rows.first() {
        let detail = history.detail((first_row.id as u64) + 1)?;
        detail.packet.data.len() == first_row.captured_len
            && detail.packet.timestamp_ns == first_row.timestamp_ns
            && detail.packet.protocol == first_row.protocol
    } else {
        matched_frames == 0
    };
    let detail_ms = t4.elapsed().as_secs_f64() * 1000.0;

    Ok(QueryBench {
        bucket_ms,
        count_ms,
        facets_ms,
        page_ms,
        detail_ms,
        detail_verified,
        matched_frames,
        bucket_count: bins.len(),
        page_rows: page.rows.len(),
        facets,
        frames: catalog.frames,
    })
}

fn cmd_bench_import(pcap: &Path, db_dir: &Path) -> Result<()> {
    let (frames, elapsed_s) = import::capture_offsets(pcap, db_dir)?;
    let sql_b = sqlite_bytes(db_dir);
    let total_b = directory_bytes(db_dir)?;
    let history = LocalHistory::open(db_dir)?;
    let qb = run_query_bench(&history, None)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "command": "bench-import",
            "elapsed_ms": elapsed_s * 1000.0,
            "frames": frames,
            "sqlite_bytes": sql_b,
            "total_bytes": total_b,
            "bucket_ms": qb.bucket_ms,
            "count_ms": qb.count_ms,
            "facets_ms": qb.facets_ms,
            "page_ms": qb.page_ms,
            "detail_ms": qb.detail_ms,
            "detail_verified": qb.detail_verified,
            "bucket_count": qb.bucket_count,
            "page_rows": qb.page_rows,
        }))?
    );
    Ok(())
}

fn cmd_bench_cached(pcap: &Path, cache_dir: &Path) -> Result<()> {
    let started = Instant::now();
    let opened =
        LocalHistory::open_or_import_cached(pcap, Some(cache_dir), CachePolicy::default())?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let sql_b = sqlite_bytes(&opened.store_dir);
    let total_b = directory_bytes(&opened.store_dir)?;
    let qb = run_query_bench(&opened.history, None)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "command": "bench-cached",
            "outcome": opened.outcome.as_str(),
            "elapsed_ms": elapsed_ms,
            "frames": qb.frames,
            "sqlite_bytes": sql_b,
            "total_bytes": total_b,
            "bucket_ms": qb.bucket_ms,
            "count_ms": qb.count_ms,
            "facets_ms": qb.facets_ms,
            "page_ms": qb.page_ms,
            "detail_ms": qb.detail_ms,
            "detail_verified": qb.detail_verified,
        }))?
    );
    Ok(())
}

fn cmd_bench_query(db_dir: &Path, protocol: Option<&str>) -> Result<()> {
    let started = Instant::now();
    let history = LocalHistory::open(db_dir)?;
    let qb = run_query_bench(&history, protocol)?;
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let sql_b = sqlite_bytes(db_dir);
    let total_b = directory_bytes(db_dir)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "command": "bench-query",
            "protocol": protocol,
            "elapsed_ms": elapsed_ms,
            "frames": qb.frames,
            "matched_frames": qb.matched_frames,
            "sqlite_bytes": sql_b,
            "total_bytes": total_b,
            "bucket_ms": qb.bucket_ms,
            "count_ms": qb.count_ms,
            "facets_ms": qb.facets_ms,
            "page_ms": qb.page_ms,
            "detail_ms": qb.detail_ms,
            "detail_verified": qb.detail_verified,
            "bucket_count": qb.bucket_count,
            "page_rows": qb.page_rows,
            "facets": qb.facets,
        }))?
    );
    Ok(())
}


fn cmd_topology(db_dir:&Path, rounds:usize) -> Result<()> {
    use protocol_analyzer_paged_history::topology::{View,Rank};
    use std::sync::atomic::AtomicBool;
    let db=LocalHistory::open(db_dir)?;
    let sec=db.catalog()?.sections[0];
    let from=i128::from(sec.first_ns);
    let to=i128::from(sec.last_ns)+1;
    let cancel=AtomicBool::new(false);
    for n in 0..rounds.clamp(1,100) {
        for (case,start) in [("all", from), ("latest30", (to-30_000_000_000).max(from))] {
            let q=Query{section:sec.section,from:start,to,filter:Predicate::Protocol(None)};
            let span=to-start;
            let bins=48.min(span);
            let params=View{interval:(start,to),edges_ns:(0..=bins).map(|i|start+i*span/bins).collect(),
                           through:None,focus:None,rank:Rank::Bytes,mode:Default::default(),cards:[10,12],search:String::new(),page:0};
            let begin=Instant::now();
            let graph=db.topology(q,&params,&cancel)?;
            let ms=begin.elapsed().as_secs_f64()*1e3;
            assert_eq!(graph.frames+graph.unpaired,db.count_matching(q)?);
            for side in &graph.sides {
                for node in &side.visible {
                    assert_eq!(node.count.frames,node.buckets.iter().flat_map(|b|b.packets).sum::<u64>());
                    assert_eq!(node.count.bytes,node.buckets.iter().flat_map(|b|b.bytes).sum::<u64>());
                    assert!(db.detail(node.count.example)?.packet.timestamp_ns.is_some_and(|ts|ts>=start && ts<to));
                }
            }
            println!("{}",json!({"round":n+1,"scope":case,"frames":graph.frames,"unpaired":graph.unpaired,"left":graph.sides[0].total,"right":graph.sides[1].total,"edges":graph.links.len(),"ms":ms,"validated":true}));
        }
    }
    Ok(())
}

fn cmd_review(path:&Path,rounds:usize)->Result<()> {
    use protocol_analyzer_paged_history::review::{Cache,View,Tab};
    use std::sync::atomic::AtomicBool;
    let db=LocalHistory::open(path)?;
    let catalog=db.catalog()?;
    let sec=catalog.sections.first().ok_or("empty input")?;
    let q=Query{section:sec.section,from:sec.first_ns.into(),to:i128::from(sec.last_ns)+1,filter:Predicate::Protocol(None)};
    let cancel=AtomicBool::new(false);
    for round in 1..=rounds{
        let mut cache=Cache::default();
        let mut first=0.;
        let mut durations=Vec::<f64>::new();
        let start=Instant::now();
        let mut checked=0;
        let report=loop{
            let t=Instant::now();
            let p=cache.advance(&db,q,catalog.frames,View::default(),&cancel)?;
            durations.push(t.elapsed().as_secs_f64()*1e3);
            if durations.len()==1{first=durations[0]}
            assert!(p.coverage.checked>checked);
            checked=p.coverage.checked;
            if checked==catalog.frames{break p}
        };
        let scan_ms=start.elapsed().as_secs_f64()*1e3;
        durations.sort_by(f64::total_cmp);
        assert_eq!(report.coverage.matched,db.count_matching(q)?);
        if report.totals[0]<=report.flows.len() as u64{
            assert_eq!(report.flows.iter().map(|f|f.frames()).sum::<u64>(),report.coverage.transport);
        }
        let mut jumps=vec![];
        let mut pages=vec![];
        for tab in [Tab::Flows,Tab::Exchanges,Tab::Notices]{
            let t=Instant::now();
            let page=cache.advance(&db,q,catalog.frames,View{tab,page:0},&cancel)?;
            pages.push(t.elapsed().as_secs_f64()*1e3);
            assert_eq!(page.coverage,report.coverage);
            let ids=page.flows.iter().flat_map(|f| [f.first,f.last]).chain(page.events.iter().flat_map(|e|e.frames.iter().copied()));
            for id in ids {
                let t=Instant::now();
                let detail=db.detail(id)?;
                assert_eq!(detail.packet.arrival as u64+1,id);
                jumps.push(t.elapsed().as_secs_f64()*1e3);
            }
        }
        jumps.sort_by(f64::total_cmp);
        println!("{}",json!({"round":round,"frames":catalog.frames,"matched":report.coverage.matched,"totals":report.totals,
            "checksum_checked":report.coverage.checksum_checked,"limited":report.coverage.limited_state,
            "skipped":report.coverage.skipped,"withheld":report.coverage.withheld,
            "first_ms":first,"scan_ms":scan_ms,"slices":durations.len(),"slice_p95_ms":durations[(durations.len()*95).div_ceil(100)-1],
            "slice_max_ms":durations.last(),"cached_pages_ms":pages,"jump_samples":jumps.len(),
            "jump_p95_ms":jumps.get((jumps.len()*95).div_ceil(100).saturating_sub(1)), "validated":true}));
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("bench-import") if args.len() == 3 => {
            cmd_bench_import(&PathBuf::from(&args[1]), &PathBuf::from(&args[2]))
        }
        Some("bench-cached") if args.len() == 3 => {
            cmd_bench_cached(&PathBuf::from(&args[1]), &PathBuf::from(&args[2]))
        }
        Some("bench-review") if args.len()==2||args.len()==3=>{
            cmd_review(Path::new(&args[1]),args.get(2).and_then(|s|s.parse().ok()).unwrap_or(3))
        }
        Some("bench-topology") if args.len() == 2 || args.len()==3 => {
            cmd_topology(Path::new(&args[1]), args.get(2).and_then(|n| n.parse().ok()).unwrap_or(3))
        }
        Some("bench-query") if args.len() == 2 || args.len() == 3 => {
            cmd_bench_query(&PathBuf::from(&args[1]), args.get(2).map(String::as_str))
        }
        _ => {
            eprintln!(
                "Usage:\n  paged-history-bench bench-import <pcap> <db_dir>\n  paged-history-bench bench-cached <pcap> <cache_dir>\n  paged-history-bench bench-query <db_dir> [protocol]\n  paged-history-bench bench-topology <db_dir> [rounds]\n  paged-history-bench bench-review <db_dir> [rounds]"
            );
            std::process::exit(2);
        }
    };
    if let Err(err) = result {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
