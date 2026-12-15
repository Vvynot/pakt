//! The scan is resumable while a capture grows. Only the page and a bounded
//! set of in-flight requests live on the heap. SQLite's empty filename opens
//! a private temporary database removed as soon as the reader is discarded.
use super::key::Key;
use super::*;
use crate::sqlite::{Db, Value};
use protocol_analyzer_core::http::{HttpResponse, HttpSink, L7TransactionEvent};
use std::{collections::BTreeMap, path::Path};

const EVENT_BYTES: u64 = 112 * 1024 * 1024;
const CREATE:&str="
PRAGMA page_size=4096;
PRAGMA max_page_count=131072;
PRAGMA cache_size=-1536;
PRAGMA journal_mode=OFF;
PRAGMA synchronous=OFF;
CREATE TABLE flows(
 id INTEGER PRIMARY KEY, key BLOB UNIQUE NOT NULL, wire INTEGER, packets0 INTEGER, packets1 INTEGER,
 bytes0 INTEGER, bytes1 INTEGER, head INTEGER, tail INTEGER, handshake BLOB, duration INTEGER,
 resets INTEGER, repeats INTEGER, zeroes INTEGER, server_name TEXT, variants INTEGER, starts INTEGER
);
CREATE INDEX by_volume ON flows(wire DESC,head);
CREATE TABLE arp_claims(address INTEGER PRIMARY KEY,mac BLOB NOT NULL,frame INTEGER NOT NULL);
CREATE TABLE events(category INTEGER, ordinal INTEGER, content BLOB, PRIMARY KEY(category, ordinal)) WITHOUT ROWID;";
const UPSERT:&str="INSERT INTO flows(key,wire,packets0,packets1,bytes0,bytes1,head,tail,handshake,duration,resets,repeats,zeroes,server_name,variants,starts)
 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
 ON CONFLICT(key) DO UPDATE SET wire=wire+excluded.wire,packets0=packets0+excluded.packets0,
 packets1=packets1+excluded.packets1,bytes0=bytes0+excluded.bytes0,bytes1=bytes1+excluded.bytes1,
 tail=excluded.tail, handshake=coalesce(handshake,excluded.handshake),
 duration=CASE WHEN handshake IS NULL THEN excluded.duration ELSE duration END,
 resets=resets+excluded.resets, repeats=repeats+excluded.repeats,zeroes=zeroes+excluded.zeroes,
 variants=(variants OR excluded.variants OR (server_name<>'' AND excluded.server_name<>'' AND server_name<>excluded.server_name)),
 starts=starts+excluded.starts,server_name=CASE WHEN server_name='' THEN excluded.server_name ELSE server_name END";

pub(super) fn compact(mut s: String, limit: usize) -> String {
    if s.len() > limit {
        let mut end = limit - 3;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push('…');
    }
    if s.chars().any(char::is_control) {
        s = s.replace(char::is_control, " ")
    }
    s
}
#[derive(Default)]
pub(super) struct Pending {
    totals: [u64; 3],
    stored_bytes: u64,
    pub coverage: Coverage,
    pub flows: BTreeMap<TransportFlowKey, Flow>,
    entries: Vec<(usize, u64, Event)>,
    responses: Vec<(usize, u64, String, Option<u64>)>,
    claims: Vec<(i64, [u8; 6], u64)>,
    pending_bytes: usize,
}
impl Pending {
    pub(super) fn push_event(&mut self, tab: Tab, mut e: Event) {
        let k = tab as usize;
        if self.stored_bytes >= EVENT_BYTES {
            self.coverage.withheld += 1;
            return;
        }
        e.summary = compact(e.summary, 512);
        e.note = compact(e.note, 1024);
        e.frames.truncate(4);
        self.totals[k] += 1;
        let size = e.summary.len() + e.note.len() + 160;
        self.pending_bytes += size;
        self.stored_bytes += size as u64;
        self.entries.push((k, self.totals[k], e))
    }
    pub(super) fn claim(
        &mut self,
        domain: u32,
        address: std::net::Ipv4Addr,
        mac: [u8; 6],
        id: u64,
    ) {
        self.claims.push((
            (i64::from(domain) << 32) | i64::from(u32::from(address)),
            mac,
            id,
        ));
    }
    pub(super) fn ready(&self) -> bool {
        self.claims.len() >= 1024
            || self.pending_bytes >= 512 * 1024
            || self.flows.len() >= 1024
            || self.responses.len() >= 512
    }
    pub(super) fn flow(&mut self, key: TransportFlowKey, id: u64) -> &mut Flow {
        self.flows.entry(key).or_insert_with(|| Flow {
            key,
            packets: [0; 2],
            bytes: [0; 2],
            first: id,
            last: id,
            handshake: None,
            handshake_ns: None,
            resets: 0,
            repeats: 0,
            zero_window: 0,
            name: String::new(),
            multiple_names: false,
            handshakes: 0,
        })
    }
}
impl HttpSink for Pending {
    fn next_id(&self) -> usize {
        self.totals[Tab::Exchanges as usize] as usize + 1
    }
    fn push(&mut self, e: L7TransactionEvent) {
        self.push_event(
            Tab::Exchanges,
            Event {
                kind: Kind::Http,
                summary: e.primary,
                note: e.status,
                frames: vec![e.focus as u64],
                elapsed_ns: None,
            },
        )
    }
    fn respond(&mut self, index: usize, r: HttpResponse<'_>) {
        if index == 0 {
            // Hidden request, visible response: keep the response on its own.
            self.push_event(
                Tab::Exchanges,
                Event {
                    kind: Kind::Http,
                    summary: r.summary.into(),
                    note: "请求不在当前范围".into(),
                    frames: vec![r.id as u64],
                    elapsed_ns: None,
                },
            )
        } else if index <= self.totals[1] as usize {
            self.responses.push((
                index,
                r.id as u64,
                compact(r.summary.into(), 512),
                r.elapsed.and_then(|d| u64::try_from(d).ok()),
            ))
        }
    }
}
pub(super) struct Store(Db);
impl Store {
    pub(super) fn new() -> Result<Self> {
        let db = Db::open(Path::new(""), true, true)?;
        db.exec(CREATE)?;
        Ok(Self(db))
    }
    pub(super) fn flush(&self, p: &mut Pending) -> Result<()> {
        if p.flows.is_empty()
            && p.claims.is_empty()
            && p.entries.is_empty()
            && p.responses.is_empty()
        {
            return Ok(());
        }
        let db = &self.0;
        db.transaction(true,||{
            let mut upsert=db.prepare(UPSERT)?;
            use Value::{Int,Text,Blob,Null};
            for (key,f) in std::mem::take(&mut p.flows){
                let handshake=f.handshake.map(|h|serde_json::to_vec(&h)).transpose()?;
                upsert.execute(&[Blob(Key::encode(key)?.bytes()),Int(i64::try_from(f.volume())?),
                    Int(f.packets[0] as i64),Int(f.packets[1] as i64),
                    Int(f.bytes[0] as i64),Int(f.bytes[1] as i64), Int(f.first as i64),Int(f.last as i64),
                    handshake.as_deref().map_or(Null,Blob),
                    f.handshake_ns.and_then(|d|i64::try_from(d).ok()).map_or(Null,Int),
                    Int(f.resets as i64),Int(f.repeats as i64),Int(f.zero_window as i64),Text(&f.name),Int(i64::from(f.multiple_names)),Int(f.handshakes as i64)])?;
                }
            // No DELETE or AUTOINCREMENT: ON CONFLICT never consumes a new ID.
            // Read the high watermark once per batch, not for every frame.
            let mut count=db.prepare("SELECT coalesce(max(id),0) FROM flows")?;
            p.totals[0]=u64::try_from(count.next()?.ok_or("missing count")?.int(0)?)?;
            if !p.claims.is_empty(){
                let mut prev=db.prepare("SELECT mac,frame FROM arp_claims WHERE address=?")?;
                let mut put=db.prepare("INSERT INTO arp_claims VALUES(?,?,?) ON CONFLICT(address) DO UPDATE SET mac=excluded.mac,frame=excluded.frame")?;
                let mut claims=std::mem::take(&mut p.claims);
                for (address,mac,id) in claims.drain(..){
                    prev.bind(&[Int(address)])?;
                    if let Some(row)=prev.next()?{
                        let old=<[u8;6]>::try_from(row.blob(0)?.as_slice())?;
                        let prior=u64::try_from(row.int(1)?)?;
                        if old!=mac && prior!=0 && id!=0{
                            let ip=std::net::Ipv4Addr::from(address as u32);
                            let display=super::tracker::display_mac;
                            p.record(Tab::Notices,Kind::ChangedMac,format!("ARP · {ip} 对应的地址变化"),
                             format!("{} → {}",display(old),display(mac)),vec![prior,id],None);
                        }
                    }
                    put.execute(&[Int(address),Blob(&mac),Int(id as i64)])?;
                }
                p.claims=claims;
            }
            let mut insert=db.prepare("INSERT INTO events VALUES(?,?,?)")?;
            for (category,ordinal,event) in p.entries.drain(..){
                insert.execute(&[Int(category as i64),Int(ordinal as i64),Blob(&serde_json::to_vec(&event)?)])?
            }
            p.pending_bytes=0;
            if !p.responses.is_empty(){
                let mut find=db.prepare("SELECT content FROM events WHERE category=1 AND ordinal=?")?;
                let mut update=db.prepare("UPDATE events SET content=? WHERE category=1 AND ordinal=?")?;
                for (ordinal,id,note,elapsed) in p.responses.drain(..){
                    find.bind(&[Int(ordinal as i64)])?;
                    let mut e:Event=serde_json::from_slice(&find.next()?.ok_or("HTTP request not found")?.blob(0)?)?;
                    if e.kind!=Kind::Http||e.frames.len()!=1{return Err("HTTP response did not name a pending request".into())}
                    e.frames.push(id);
                    e.elapsed_ns=elapsed;e.note=note;
                    update.execute(&[Blob(&serde_json::to_vec(&e)?),Int(ordinal as i64)])?;
                }
            }
            Ok(())
        })
    }
    pub(super) fn page(&self, view: View, p: &Pending) -> Result<Page> {
        let mut result = Page {
            view,
            coverage: p.coverage.clone(),
            totals: p.totals,
            ..Page::default()
        };
        let offset = i64::from(view.page) * PAGE as i64;
        use Value::Int;
        if view.tab == Tab::Flows {
            let mut stmt=self.0.prepare("SELECT key,packets0,packets1,bytes0,bytes1,head,tail,handshake,duration,resets,repeats,zeroes,server_name,variants,starts FROM flows ORDER BY wire DESC,head LIMIT ? OFFSET ?")?;
            stmt.bind(&[Int(PAGE as i64), Int(offset)])?;
            while let Some(row) = stmt.next()? {
                let key = Key::decode(&row.blob(0)?)?;
                let num = |i| -> Result<u64> { Ok(u64::try_from(row.int(i)?)?) };
                let multiple_names = num(13)? != 0;
                let handshakes = num(14)?;
                result.flows.push(Flow {
                    key,
                    multiple_names,
                    handshakes,
                    packets: [num(1)?, num(2)?],
                    bytes: [num(3)?, num(4)?],
                    first: num(5)?,
                    last: num(6)?,
                    handshake: if handshakes == 1 {
                        row.blob_or_none(7)?
                            .map(|b| serde_json::from_slice(&b))
                            .transpose()?
                    } else {
                        None
                    },
                    handshake_ns: row
                        .int_or_none(8)
                        .filter(|_| handshakes == 1)
                        .map(|d| d as u64),
                    resets: num(9)?,
                    repeats: num(10)?,
                    zero_window: num(11)?,
                    name: row
                        .text_or_none(12)?
                        .filter(|_| !multiple_names)
                        .unwrap_or_default(),
                })
            }
        } else {
            let mut stmt=self.0.prepare("SELECT content FROM events WHERE category=? AND ordinal>? ORDER BY ordinal LIMIT ?")?;
            stmt.bind(&[Int(view.tab as i64), Int(offset), Int(PAGE as i64)])?;
            while let Some(row) = stmt.next()? {
                result.events.push(serde_json::from_slice(&row.blob(0)?)?)
            }
        }
        Ok(result)
    }
}
