use super::*;
use crate::{
    investigation::{Operation, Request, Response, Window},
    selection::Stream,
};
use std::sync::atomic::AtomicBool;

#[test]
fn selection_export_pages_match_local_bytes_and_reject_replay_and_truncation() -> Result<()> {
    let t = Temp::new()?;
    let src = t.0.join("many.pcap");
    let root = t.0.join("index");
    write_synthetic_pcap(&src, 4200, 2000)?;
    import::capture_offsets(&src, &root)?;
    let history = LocalHistory::open(&root)?;
    let bounds = history.catalog()?.sections[0];
    let window = Window {
        section: 0,
        from: i128::from(bounds.first_ns) + 20_000_000,
        to: i128::from(bounds.last_ns),
        expression: Some(QueryExpr::Not(Box::new(QueryExpr::Protocol(
            "no-such-protocol".into(),
        )))),
    };
    let expected = history.count_matching(window.query()?)?;
    assert_eq!(expected, 4189);
    let mut local = Vec::new();
    assert_eq!(
        history.export_matching_pcapng(window.query()?, &mut local)?,
        expected
    );
    let mut result = Vec::new();
    let mut stream = Stream::new(&mut result)?;
    let mut cursor = 0;
    let mut pages = 0;
    loop {
        let r = Request {
            through_id: 4200,
            window: window.clone(),
            operation: Operation::Export { after: cursor },
        };
        let answer = r.execute(&history, &AtomicBool::new(false))?;
        let wire = serde_json::to_vec(&answer)?;
        assert!(wire.len() < 1024 * 1024);
        let read = || -> Result<crate::selection::Page> {
            match serde_json::from_slice(&wire)? {
                Response::Export(page) => Ok(page),
                _ => Err("wrong page kind".into()),
            }
        };
        let next = stream.append(read()?, &window, r.through_id, expected)?;
        if pages == 0 {
            assert!(stream
                .append(read()?, &window, r.through_id, expected)
                .is_err());
            let shifted = Window {
                from: window.to - 1,
                ..window.clone()
            };
            assert!(Stream::new(Vec::new())?
                .append(read()?, &shifted, r.through_id, expected)
                .is_err());
            assert!(Stream::new(Vec::new())?
                .append(read()?, &window, r.through_id, 1)
                .is_err());
        }
        pages += 1;
        let Some(edge) = next else { break };
        assert!(edge > cursor);
        cursor = edge;
    }
    assert!(pages >= 9);
    assert_eq!(stream.finish()?, expected);
    assert_eq!(local, result);
    let parsed = Capture::from_bytes(result)?;
    assert_eq!(parsed.packets.len() as u64, expected);
    assert_eq!(parsed.packets[0].data, synthetic_ipv4_frame(10));
    assert_eq!(
        parsed.packets.last().unwrap().data,
        synthetic_ipv4_frame(4198)
    );
    assert!(Request {
        through_id: 4200,
        window,
        operation: Operation::Export { after: 4200 }
    }
    .validate()
    .is_err());
    Ok(())
}
