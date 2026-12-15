use crate::{
    extract::{
        extract_endpoints_and_ports, extract_for_ingest, extract_for_row, parse_pktap_attribution,
        EndpointAddr,
    },
    import::{ImportControl, ImportPhase},
    platform,
    recording::{Identity, ReaderLease, Recording, CANONICAL_SEGMENT},
    sqlite::{Db, Query, Result, Row, Value},
};
use protocol_analyzer_core::{
    pktap::{ProcessAttribution, ProcessIdentity},
    verify_frame_checksums, Capture, FileStreamMetadata, Knowledge, MetadataOrigin, Observation,
    ObservedFrame, Packet, PacketDirection, Quality, SourceMetadata, StopReason,
};
use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap},
    fs::File,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};

pub const DATABASE_FILE: &str = "history.sqlite3";
pub const APPLICATION_ID: i64 = 1_346_454_344;
pub const SCHEMA_VERSION: i64 = 5;
pub const PAGE_ROWS: usize = 64;
pub const INGEST_BATCH: usize = 16_384;
/// Maximum unique endpoints cached in `Writer::addr_cache` before falling back
/// to SQLite `SELECT addr_id FROM addresses WHERE address=?`.
/// Sized below `7/8 * 2^18` (229_376) so hashbrown stays at 262_144 slots (~6.5 MiB)
/// instead of doubling to 524_288 slots.
const DEFAULT_ADDR_CACHE_LIMIT: usize = 220_000;
/// Maximum pending offline `time_grid` rollup cells retained in RAM before
/// flushing incrementally to SQLite (bounds RAM on long sparse traces).
const MAX_PENDING_GRID_CELLS: usize = 32_768;
const MAX_FRAME: usize = 16 * 1024 * 1024;
const MAX_BUCKETS: usize = 256;
const DIAGNOSTIC_SAMPLE_ID_CAP: usize = 16;
pub const GRID_100MS: i64 = 100_000_000;
pub const GRID_1S: i64 = 1_000_000_000;

/// Sentinel stored in `frames.ns` and `endpoint_postings.ns` for untimed frames.
/// Guaranteed strictly less than every timed timestamp (`TIMED_MIN_NS..=TIMED_MAX_NS`).
pub const UNTIMED_NS: i64 = i64::MIN;
const TIMED_MIN_NS: i64 = i64::MIN + 1;
const TIMED_MAX_NS: i64 = i64::MAX;

const SCHEMA_TABLES: &str = "
PRAGMA application_id=1346454344;
PRAGMA user_version=5;
CREATE TABLE source (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    format TEXT NOT NULL,
    state TEXT NOT NULL,
    backend TEXT, interface TEXT, clock TEXT, metadata_origin TEXT,
    stop TEXT, failure TEXT, truncated INTEGER,
    kernel_dropped INTEGER, application_dropped INTEGER, filtered INTEGER
);
CREATE TABLE source_segment (
    segment INTEGER PRIMARY KEY CHECK(segment=0),
    dev INTEGER NOT NULL, inode INTEGER NOT NULL, size INTEGER NOT NULL,
    mtime_sec INTEGER NOT NULL, mtime_ns INTEGER NOT NULL,
    ctime_sec INTEGER NOT NULL, ctime_ns INTEGER NOT NULL
);
CREATE TABLE frames (
    id INTEGER PRIMARY KEY,
    section INTEGER NOT NULL,
    interface INTEGER NOT NULL,
    ns INTEGER NOT NULL,
    ticks INTEGER,
    frequency INTEGER,
    clock_offset INTEGER,
    linktype INTEGER NOT NULL,
    caplen INTEGER NOT NULL,
    original_len INTEGER NOT NULL,
    protocol TEXT NOT NULL COLLATE NOCASE,
    src_port INTEGER,
    dst_port INTEGER,
    segment INTEGER,
    raw_offset INTEGER,
    src_ip INTEGER, dst_ip INTEGER,
    mac_sides INTEGER NOT NULL,
    icmp_v4 INTEGER,
    full_transport INTEGER NOT NULL,
    node_a INTEGER, node_b INTEGER, orientation INTEGER NOT NULL
);
-- The common untagged case adds no data to either the hot table or this index.
CREATE TABLE frame_vlan(id INTEGER PRIMARY KEY, vids BLOB NOT NULL);
CREATE TABLE arrival_order(
    section INTEGER PRIMARY KEY, last_ns INTEGER NOT NULL, ordered INTEGER NOT NULL
);
CREATE TABLE subjects(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL);
CREATE TABLE peer_pairs(id INTEGER PRIMARY KEY, a INTEGER NOT NULL, b INTEGER NOT NULL, UNIQUE(a,b));
-- Text is cold. Keeping it out of the hot frame B-tree limits cache pressure
-- while preserving the exact packet-list search surface, including interface.
CREATE TABLE frame_text (
    id INTEGER PRIMARY KEY, info TEXT NOT NULL
);
CREATE TABLE frame_extra (
    id INTEGER PRIMARY KEY,
    bytes BLOB,
    direction INTEGER,
    process_pid INTEGER,
    process_name TEXT,
    effective_pid INTEGER,
    effective_name TEXT,
    ns_overflow BLOB
);
CREATE TABLE addresses (
    addr_id INTEGER PRIMARY KEY,
    address BLOB NOT NULL UNIQUE
);
CREATE TABLE endpoint_postings (
    section INTEGER NOT NULL,
    addr_id INTEGER NOT NULL,
    ns INTEGER NOT NULL,
    id INTEGER NOT NULL,
    sides INTEGER NOT NULL,
    PRIMARY KEY(section, addr_id, ns, id)
) WITHOUT ROWID;
CREATE TABLE map_totals (
    section INTEGER NOT NULL, protocol TEXT NOT NULL COLLATE NOCASE,
    packets INTEGER NOT NULL, unknown INTEGER NOT NULL, unpaired INTEGER NOT NULL,
    PRIMARY KEY(section,protocol)
) WITHOUT ROWID;
CREATE TABLE map_nodes (
    section INTEGER NOT NULL, axis INTEGER NOT NULL, subject INTEGER NOT NULL,
    packets INTEGER NOT NULL, volume INTEGER NOT NULL, truncated INTEGER NOT NULL, fid INTEGER NOT NULL,
    PRIMARY KEY(section,axis,subject)
) WITHOUT ROWID;
CREATE INDEX map_apps ON frames(section,node_a,ns) WHERE node_a<0;
CREATE INDEX map_peers ON frames(section,node_b,ns) WHERE node_b<0;
CREATE TABLE time_grid (
    section INTEGER NOT NULL,
    quantum INTEGER NOT NULL,
    bucket_ns INTEGER NOT NULL,
    protocol TEXT NOT NULL COLLATE NOCASE,
    frames INTEGER NOT NULL,
    captured_bytes INTEGER NOT NULL,
    wire_bytes INTEGER NOT NULL,
    PRIMARY KEY(section, quantum, bucket_ns, protocol)
) WITHOUT ROWID;
";

const SCHEMA_INDEXES: &str = "
CREATE INDEX IF NOT EXISTS frame_time ON frames(section, ns, id, protocol, caplen, original_len);
CREATE INDEX IF NOT EXISTS frame_protocol ON frames(section, protocol, ns, id, caplen, original_len);
CREATE INDEX IF NOT EXISTS endpoint_postings_time ON endpoint_postings(section, ns, id, addr_id);
";

pub(crate) type FrameReader = dyn Fn(u64) -> Result<Vec<u8>> + Send;
pub struct History {
    external:Option<(u64, Box<FrameReader>)>,
    db: Db,
    schema: i64,
    recording: Option<Recording>,
    _lease: Option<ReaderLease>,
}

type GridKey = (u32, i64, i64, u32);

/// Compact posting tuple sorted in `endpoint_postings` primary-key order
/// `(section, addr_id, ns, frame_id)`. 32 bytes instead of 40 bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct PostingEntry {
    section: u32,
    addr_id: i64,
    ns: i64,
    frame_id: i64,
    sides: u8,
}

pub struct Writer {
    external:bool,
    directory: PathBuf,
    db: Db,
    source: Option<Identity>,
    live: bool,
    active_locators: bool,
    next_id: i64,
    next_addr_id: i64,
    addr_cache: HashMap<EndpointAddr, u32>,
    addr_cache_limit: usize,
    addr_cache_overflowed: bool,
    proto_intern: Vec<String>,
    pending_grid: HashMap<GridKey, (u64, u64, u64)>,
    batch_grid: HashMap<GridKey, (u64, u64, u64)>,
    postings_buf: Vec<PostingEntry>,
}

pub struct Snapshot<'a> {
    external:Option<&'a FrameReader>,
    db: &'a Db,
    ceiling: i64,
    db_ceiling: i64,
    // All queries on this snapshot share the same SQLite read transaction.
    grid_guard_ns: Cell<Option<i64>>,
    recording: Option<&'a Recording>,
    active_recording: Option<(&'a File, u64)>,
}

#[derive(Clone, Copy, Debug)]
pub enum Scope {
    Timed { section: u32, from: i128, to: i128 },
    Untimed { section: u32 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq,serde::Serialize,serde::Deserialize)]
pub enum Side {
    Either = 3,
    Source = 1,
    Destination = 2,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Filter<'a> {
    pub protocol: Option<&'a str>,
    pub endpoint: Option<(&'a [u8], Side)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq,serde::Serialize,serde::Deserialize)]
pub enum Fact {
    Protocol, IcmpV4, Address { side: Side, mac: bool }, Port(Side),
    ProcessName, ProcessId, Direction,
}

/// Complete typed query expression supporting desktop filter parity.
/// Groups compose like boolean logic (`All` = AND, `Any` = OR, `Not` = NOT).
/// All leaf predicates evaluate to strict booleans (never SQL NULL).
#[derive(Clone, Debug, PartialEq, Eq,serde::Serialize,serde::Deserialize)]
pub enum QueryExpr {
    All(Vec<QueryExpr>),
    Any(Vec<QueryExpr>),
    Not(Box<QueryExpr>),
    /// A desktop inequality requires an observed field. Unlike logical NOT it
    /// must not include records that have no such value.
    IsNot(Box<QueryExpr>),
    /// Inclusive replay boundary. The frame number is one-based, just like
    /// selection, windowless replay and the public detail API.
    Through { time_ns: i128, packet_id: u64 },
    Missing(Fact),
    IcmpV4(u8),
    Application { effective: bool, identity: Option<ProcessIdentity> },
    DisplayProcess(Option<String>),
    DisplayHost(Vec<u8>),
    Group(membership::Group),
    Flow(protocol_analyzer_core::TransportFlowKey),
    Text(String),
    Protocol(String),
    ProcessId(i32),
    ProcessName(String),
    Direction(PacketDirection),
    Address {
        address: Vec<u8>,
        side: Side,
    },
    AddressRange {
        low: Vec<u8>,
        high: Vec<u8>,
        side: Side,
    },
    Port {
        port_start: u16,
        port_end: u16,
        side: Side,
    },
    CapturedLen {
        min: u32,
        max: u32,
    },
    LinkType(u32),
    Interface(u32),
    Truncated(bool),
}

#[derive(Clone, Copy)]
pub(crate) enum QueryFilter<'a> {
    Basic(Filter<'a>),
    Expression(&'a QueryExpr),
}

#[derive(Clone, Copy, Debug)]
pub enum Order {
    Time,
    Arrival,
    Newest,
    LatestTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub time: Option<i128>,
    pub id: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bucket {
    pub frames: u64,
    pub captured_bytes: u64,
    pub start_ns: Option<i128>,
    pub end_ns: Option<i128>,
}

#[derive(Clone, Debug, PartialEq, Eq,serde::Serialize,serde::Deserialize)]
pub struct ListRow {
    pub id: i64,
    pub timestamp_ns: Option<i128>,
    pub protocol: String,
    pub summary: String,
    pub captured_len: usize,
    pub original_len: u32,
    pub linktype: u32,
    pub section: u32,
    pub interface: u32,
    pub source_ip: Option<String>,
    pub destination_ip: Option<String>,
    #[serde(default)]
    pub source_port: Option<u16>,
    #[serde(default)]
    pub destination_port: Option<u16>,
    pub source_mac: Option<String>,
    pub destination_mac: Option<String>,
}

impl ListRow {
    /// Decode a previously validated source record with the same columns as a
    /// materialized page. Arrival IDs are absolute, zero-based recording IDs.
    pub fn from_observation(id: i64, obs: &Observation) -> Result<Self> {
        let (_, src, dst) = extract_endpoints_and_ports(obs.linktype, &obs.data);
        Self::from_observation_with_ports(id, obs, src, dst)
    }

    fn from_observation_with_ports(
        id: i64,
        obs: &Observation,
        source_port: Option<u16>,
        destination_port: Option<u16>,
    ) -> Result<Self> {
        if id < 0 {
            return Err("invalid arrival ID".into());
        }
        let extracted = extract_for_row(obs.linktype, &obs.data);
        Ok(ListRow {
            id,
            timestamp_ns: obs.validated_timestamp_ns()?,
            protocol: extracted.summary.protocol,
            summary: extracted.summary.summary,
            captured_len: obs.data.len(),
            original_len: obs.original_len,
            linktype: obs.linktype,
            section: obs.section,
            interface: obs.interface_id,
            source_ip: extracted.source_ip,
            destination_ip: extracted.destination_ip,
            source_port,
            destination_port,
            source_mac: extracted.source_mac,
            destination_mac: extracted.destination_mac,
        })
    }

    pub fn from_packet(packet: &Packet) -> Self {
        let extracted = extract_for_row(packet.linktype, &packet.data);
        let (_, source_port, destination_port) =
            extract_endpoints_and_ports(packet.linktype, &packet.data);
        Self {
            id: packet.arrival as i64,
            timestamp_ns: packet.timestamp_ns,
            protocol: packet.protocol.clone(),
            summary: packet.summary.clone(),
            captured_len: packet.data.len(),
            original_len: packet.original_len,
            linktype: packet.linktype,
            section: packet.section,
            interface: packet.interface_id,
            source_ip: extracted.source_ip,
            destination_ip: extracted.destination_ip,
            source_port,
            destination_port,
            source_mac: extracted.source_mac,
            destination_mac: extracted.destination_mac,
        }
    }
}

#[derive(Debug)]
pub struct Page {
    pub rows: Vec<ListRow>,
    pub next: Option<Cursor>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameLocator {
    pub segment: i64,
    pub offset: u64,
    pub captured_len: usize,
}

pub struct Detail {
    pub packet: Packet,
    pub locator: Option<FrameLocator>,
    pub direction: Option<PacketDirection>,
    pub attribution: Option<ProcessAttribution>,
}

#[derive(Clone, Debug)]
pub struct Inventory {
    pub state: String,
    pub format: String,
    pub frames: u64,
    pub source: Option<SourceMetadata>,
    pub metadata_origin: Option<String>,
    pub stop: Option<String>,
    pub failure: Option<String>,
    pub quality: Option<Quality>,
}

#[derive(Clone, Debug, PartialEq, Eq,serde::Serialize,serde::Deserialize)]
pub struct ProcessSummaryRow {
    pub pid: Option<i32>,
    pub name: Option<String>,
    pub frames: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq,serde::Serialize,serde::Deserialize)]
pub struct EndpointSummaryRow {
    pub address: String,
    pub frames: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PortSummaryRow {
    pub port: u16,
    pub frames: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq,serde::Serialize,serde::Deserialize)]
pub struct BandwidthBin {
    pub start_ns: i128,
    pub frames: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq,serde::Serialize,serde::Deserialize)]
pub struct PagedDiagnostics {
    pub truncated_frames: u64,
    pub malformed_frames: u64,
    pub bad_checksum_frames: u64,
    pub bad_checksum_sampled: u64,
    pub sample_truncated_ids: Vec<u64>,
    pub sample_malformed_ids: Vec<u64>,
    pub sample_bad_checksum_ids: Vec<u64>,
}

struct RawFrameMeta {
    id: i64,
    section: u32,
    interface: u32,
    ns: i64,
    ticks: Option<u64>,
    frequency: Option<u64>,
    clock_offset: Option<i64>,
    linktype: u32,
    caplen: usize,
    original_len: u32,
    segment: Option<i64>,
    raw_offset: Option<u64>,
    source_port: Option<u16>,
    destination_port: Option<u16>,
}

impl RawFrameMeta {
    const COLUMNS: &'static str = "frames.id, frames.section, frames.interface, frames.ns, \
        frames.ticks, frames.frequency, frames.clock_offset, frames.linktype, frames.caplen, \
        frames.original_len, frames.segment, frames.raw_offset, frames.src_port, frames.dst_port";

    fn from_row(row: &Row<'_>) -> Result<Self> {
        let caplen_i64 = row.int(8)?;
        if !(0..=MAX_FRAME as i64).contains(&caplen_i64) {
            return Err("invalid stored frame size".into());
        }
        Ok(Self {
            id: row.int(0)?,
            section: u32::try_from(row.int(1)?)?,
            interface: u32::try_from(row.int(2)?)?,
            ns: row.int(3)?,
            ticks: row.int_or_none(4).map(|v| v as u64),
            frequency: row.int_or_none(5).map(|v| v as u64),
            clock_offset: row.int_or_none(6),
            linktype: u32::try_from(row.int(7)?)?,
            caplen: usize::try_from(caplen_i64)?,
            original_len: u32::try_from(row.int(9)?)?,
            segment: row.int_or_none(10),
            raw_offset: row.int_or_none(11).map(u64::try_from).transpose()?,
            source_port: row.int_or_none(12).map(u16::try_from).transpose()?,
            destination_port: row.int_or_none(13).map(u16::try_from).transpose()?,
        })
    }
}

fn encode_i128_be(value: i128) -> [u8; 16] {
    ((value as u128) ^ (1u128 << 127)).to_be_bytes()
}

fn encode_i128_hex(value: i128) -> String {
    let bytes = encode_i128_be(value);
    let mut out = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn grid_time_range(from: i128, to: i128) -> bool {
    from > i128::from(TIMED_MIN_NS) && to < i128::from(TIMED_MAX_NS)
}

struct FixedGrid {
    quantum: i64,
    end: i64,
}

fn floor_grid_bucket(ns: i64, quantum: i64) -> Option<i64> {
    let q = i128::from(quantum);
    let floored = i128::from(ns).div_euclid(q) * q;
    i64::try_from(floored).ok()
}

fn ceil_grid_bucket(ns: i64, quantum: i64) -> Option<i64> {
    let q = i128::from(quantum);
    let n = i128::from(ns);
    let div = n.div_euclid(q);
    let ceiled = (div + i128::from(n.rem_euclid(q) != 0)) * q;
    i64::try_from(ceiled).ok()
}

fn decode_i128_be(bytes: &[u8]) -> Result<i128> {
    let raw: [u8; 16] = bytes
        .try_into()
        .map_err(|_| "invalid overflow timestamp length")?;
    Ok((u128::from_be_bytes(raw) ^ (1u128 << 127)) as i128)
}

fn encode_time(time: Option<i128>) -> (i64, Option<[u8; 16]>) {
    let Some(t) = time else {
        return (UNTIMED_NS, None);
    };
    if t < i128::from(TIMED_MIN_NS) {
        (TIMED_MIN_NS, Some(encode_i128_be(t)))
    } else if t > i128::from(TIMED_MAX_NS) {
        (TIMED_MAX_NS, Some(encode_i128_be(t)))
    } else {
        (t as i64, None)
    }
}

fn decode_time(ns: i64, overflow: Option<&[u8]>) -> Result<Option<i128>> {
    if ns == UNTIMED_NS {
        if overflow.is_some() {
            return Err("untimed frame cannot carry overflow timestamp".into());
        }
        return Ok(None);
    }
    if let Some(bytes) = overflow {
        return Ok(Some(decode_i128_be(bytes)?));
    }
    Ok(Some(i128::from(ns)))
}

fn normalize_protocol_filter(protocol: &str) -> Result<String> {
    if protocol.is_empty()
        || protocol.len() > 64
        || !protocol
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return Err("invalid protocol label in filter".into());
    }
    Ok(if protocol.eq_ignore_ascii_case("icmpv4") {
        "ICMP".to_owned()
    } else {
        protocol.to_owned()
    })
}

fn is_unrecognized_protocol_label(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("Malformed/partial")
        || (protocol.len() >= 9 && protocol[..9].eq_ignore_ascii_case("LINKTYPE "))
}

fn decode_full_packet(
    observation: Observation,
    id: i64,
) -> Result<(Packet, Option<ProcessAttribution>)> {
    let mut capture = Capture::from_observations(
        vec![observation],
        SourceMetadata {
            backend: String::new(),
            interface: None,
            clock: None,
        },
        StopReason::Completed,
        Knowledge::Unknown,
        Knowledge::Unknown,
    )?;
    let attribution = capture.attribution(0);
    let mut packet = capture
        .packets
        .pop()
        .ok_or("decoder did not produce a packet")?;
    packet.arrival = usize::try_from(id)?;
    Ok((packet, attribution))
}

fn optional_int(value: Option<i64>) -> Value<'static> {
    value.map_or(Value::Null, Value::Int)
}

fn optional_text(value: Option<&str>) -> Value<'_> {
    value.map_or(Value::Null, Value::Text)
}

fn optional_blob(value: Option<&[u8]>) -> Value<'_> {
    value.map_or(Value::Null, Value::Blob)
}

fn detail_identity(row: &Row<'_>, pid: i32, name: i32) -> Result<Option<ProcessIdentity>> {
    let pid = row.int_or_none(pid).map(i32::try_from).transpose()?;
    let name = row.text_or_none(name)?;
    Ok((pid.is_some() || name.is_some()).then_some(ProcessIdentity { pid, name }))
}

fn has_format(db: &Db, format: &str) -> Result<bool> {
    let mut stmt = db.prepare("SELECT format FROM source WHERE singleton=1")?;
    Ok(stmt.next()?.ok_or("missing source")?.text_or_none(0)?.as_deref() == Some(format))
}
fn current_ceiling(db: &Db) -> Result<i64> {
    let mut query = db.prepare("SELECT COALESCE(MAX(id),-1) FROM frames")?;
    query.next()?.ok_or("missing history ceiling")?.int(0)
}

fn create_private_directory(directory: &Path) -> Result<()> {
    platform::create_private_dir(directory)?;
    Ok(())
}

fn add_buckets(mut a: Bucket, b: Bucket) -> Result<Bucket> {
    a.frames = a
        .frames
        .checked_add(b.frames)
        .ok_or("frame count overflow")?;
    a.captured_bytes = a
        .captured_bytes
        .checked_add(b.captured_bytes)
        .ok_or("captured byte count overflow")?;
    Ok(a)
}

fn intern_protocol(protocols: &mut Vec<String>, name: &str) -> Result<u32> {
    if let Some(idx) = protocols.iter().position(|existing| existing == name) {
        return Ok(idx as u32);
    }
    let idx = u32::try_from(protocols.len()).map_err(|_| "protocol dictionary overflow")?;
    protocols.push(name.to_owned());
    Ok(idx)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteKind {
    Live,
    Import,
    /// A bounded private scratch index. No readers while writing, never
    /// reopened after restart. All raw evidence belongs to the external store.
    Window,
}

impl Writer {
    /// A disposable, size-bounded SQL index for an Agent-owned segment
    /// store. Payloads stay exclusively in the recorder's original files.
    pub fn create_external(directory: &Path, max_bytes: u64) -> Result<Self> {
        Self::external_at(directory, max_bytes, None)
    }

    /// Private query scratch. Keep the recorder's absolute ordinals and
    /// distinguish this store from a reusable prefix even when it starts at 0.
    #[cfg(unix)]
    pub fn create_external_window(directory: &Path, max_bytes: u64, first: u64) -> Result<Self> {
        Self::external_at(directory, max_bytes, Some(first))
    }

    fn external_at(directory: &Path, max_bytes: u64, first: Option<u64>) -> Result<Self> {
        if !(8 * 1024 * 1024..=8 * 1024 * 1024 * 1024).contains(&max_bytes) {
            return Err("invalid external index budget".into());
        }
        let mut w = match first {
            None => Self::create(directory, "agent-segments-v1", true)?,
            Some(id) => {
                let start = i64::try_from(id)?;
                create_private_directory(directory)?;
                let mut writer =
                    Self::initialize(directory, "agent-window-v1", WriteKind::Window, None)?;
                writer.next_id = start;
                writer
            }
        };
        let size = {
            let mut size = w.db.prepare("PRAGMA page_size")?;
            let page_size = size.next()?.ok_or("missing sqlite page size")?.int(0)?;
            u64::try_from(page_size)?
        };
        if size == 0 {
            return Err("invalid sqlite page size".into());
        }
        w.db.exec(&format!(
            "PRAGMA cache_size=-3072; PRAGMA max_page_count={};",
            max_bytes / size
        ))?;
        w.external = true;
        w.addr_cache_limit = 32768;
        Ok(w)
    }

    /// Stop appending to a private Agent index and leave one self-contained,
    /// read-only database. This never seals or modifies the raw recording.
    #[cfg(unix)]
    pub fn finish_external(self, frames: u64) -> Result<()> {
        if !self.external
            || frames == 0
            || current_ceiling(&self.db)? != i64::try_from(frames)? - 1
            || !has_format(&self.db, "agent-segments-v1")?
        {
            return Err("incorrect external index extent".into());
        }
        // Populate bounded selectivity statistics (`sqlite_stat1`) before
        // checkpointing so persisted Agent projections have planner stats.
        let _ = self.db.exec("PRAGMA analysis_limit=1000;");
        let _ = self.db.exec("ANALYZE;");
        let _ = self.db.exec("PRAGMA analysis_limit=0;");
        // The Agent serializes this with its own readers. Never publish a
        // file with a pending WAL, even if an unrelated reader prevents a switch.
        self.db
            .exec("PRAGMA synchronous=FULL; PRAGMA wal_checkpoint(TRUNCATE)")?;
        let mut mode = self.db.prepare("PRAGMA journal_mode=DELETE")?;
        if mode
            .next()?
            .ok_or("missing journal mode")?
            .text_or_none(0)?
            .as_deref()
            != Some("delete")
        {
            return Err("external snapshot is still busy".into());
        }
        Ok(())
    }

    pub fn create(directory: &Path, format: &str, live: bool) -> Result<Self> {
        create_private_directory(directory)?;
        Self::initialize(
            directory,
            format,
            if live {
                WriteKind::Live
            } else {
                WriteKind::Import
            },
            None,
        )
    }

    pub fn create_located(
        directory: &Path,
        format: &str,
        copy: impl FnOnce() -> Result<Recording>,
    ) -> Result<(Self, Recording)> {
        create_private_directory(directory)?;
        let recording = copy()?;
        let writer = Self::initialize(
            directory,
            format,
            WriteKind::Import,
            Some(recording.identity()),
        )?;
        Ok((writer, recording))
    }

    pub(crate) fn create_located_in_existing(
        directory: &Path,
        format: &str,
        copy: impl FnOnce() -> Result<Recording>,
    ) -> Result<(Self, Recording)> {
        let metadata = std::fs::symlink_metadata(directory)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err("scratch directory must be a regular non-symlink directory".into());
        }
        let recording = copy()?;
        let writer = Self::initialize(
            directory,
            format,
            WriteKind::Import,
            Some(recording.identity()),
        )?;
        Ok((writer, recording))
    }

    pub(crate) fn create_active_located(directory: &Path) -> Result<Self> {
        create_private_directory(directory)?;
        let mut writer = Self::initialize(directory, "pcapng", WriteKind::Live, None)?;
        writer.active_locators = true;
        Ok(writer)
    }

    #[cfg(test)]
    pub(crate) fn set_addr_cache_limit(&mut self, limit: usize) {
        self.addr_cache_limit = limit;
    }

    #[cfg(test)]
    pub(crate) fn addr_cache_len(&self) -> usize {
        self.addr_cache.len()
    }

    fn initialize(
        directory: &Path,
        format: &str,
        kind: WriteKind,
        source: Option<Identity>,
    ) -> Result<Self> {
        let db = Db::open(&directory.join(DATABASE_FILE), true, true)?;
        let live = kind != WriteKind::Import;
        if kind == WriteKind::Window {
            // No commit barrier on a disposable cache. Keep SQL rollback
            // semantics within each bounded batch. Never use this mode for a
            // live capture, a saved projection, or an imported history.
            db.exec("PRAGMA journal_mode=MEMORY; PRAGMA synchronous=OFF; PRAGMA temp_store=FILE;")?;
        } else if live {
            db.exec(
                "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA wal_autocheckpoint=1000; PRAGMA temp_store=FILE;",
            )?;
        } else {
            // Offline 'building' connection: 24 MiB page cache keeps working B-tree
            // pages hot while cutting transient peak footprint vs 64 MiB.
            db.exec(
                "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA wal_autocheckpoint=0; PRAGMA cache_size=-24576; PRAGMA temp_store=FILE;",
            )?;
        }
        if !live {
            postings::prepare_import(&db)?;
        }
        db.transaction(true, || {
            db.exec(SCHEMA_TABLES)?;
            if live {
                // Live captures can be queried concurrently before seal().
                db.exec(SCHEMA_INDEXES)?;
            }
            db.prepare("INSERT INTO source(singleton,format,state) VALUES(1,?,?)")?
                .execute(&[
                    Value::Text(format),
                    Value::Text(if live { "live" } else { "building" }),
                ])?;
            if let Some(source) = source {
                db.prepare("INSERT INTO source_segment VALUES(0,?,?,?,?,?,?,?)")?
                    .execute(&source.values()?)?;
            }
            Ok(())
        })?;
        Ok(Self {
            directory: directory.to_path_buf(),
            db,
            source,
            live,
            external: false,
            active_locators: false,
            next_id: 0,
            next_addr_id: 1,
            addr_cache: HashMap::new(),
            addr_cache_limit: DEFAULT_ADDR_CACHE_LIMIT,
            addr_cache_overflowed: false,
            proto_intern: Vec::new(),
            pending_grid: HashMap::new(),
            batch_grid: HashMap::new(),
            postings_buf: Vec::new(),
        })
    }

    pub fn append(
        &mut self,
        mut next: impl FnMut() -> Result<Option<ObservedFrame>>,
    ) -> Result<usize> {
        self.append_rows(None, || Ok(next()?.map(|frame| (frame, None))))
    }

    pub fn append_located(
        &mut self,
        mut next: impl FnMut() -> Result<Option<(ObservedFrame, u64)>>,
    ) -> Result<usize> {
        let len = self.source.map(Identity::len);
        self.append_rows(len, || {
            Ok(next()?.map(|(frame, offset)| (frame, Some(offset))))
        })
    }

    pub(crate) fn append_active(
        &mut self,
        committed_bytes: u64,
        mut next: impl FnMut() -> Result<Option<(ObservedFrame, u64)>>,
    ) -> Result<usize> {
        if !self.active_locators {
            return Err("history does not accept active frame locators".into());
        }
        self.append_rows(Some(committed_bytes), || {
            Ok(next()?.map(|(frame, offset)| (frame, Some(offset))))
        })
    }

    fn append_rows(
        &mut self,
        source_length: Option<u64>,
        mut next: impl FnMut() -> Result<Option<(ObservedFrame, Option<u64>)>>,
    ) -> Result<usize> {
        let external=self.external;
        let live = self.live;
        let mut id = self.next_id;
        let mut next_addr_id = self.next_addr_id;
        let mut new_addrs: Vec<EndpointAddr> = Vec::new();
        let addr_cache = &mut self.addr_cache;
        let addr_cache_limit = self.addr_cache_limit;
        let mut addr_cache_overflowed = self.addr_cache_overflowed;
        let proto_intern = &mut self.proto_intern;
        let pending_grid = &self.pending_grid;
        let batch_grid = &mut self.batch_grid;
        let postings_buf = &mut self.postings_buf;
        batch_grid.clear();
        postings_buf.clear();
        let mut flushed_pending_grid = false;

        let tx_result = self.db.transaction(true, || {
            let mut state = self
                .db
                .prepare("SELECT state FROM source WHERE singleton=1")?;
            if state
                .next()?
                .ok_or("missing source")?
                .text_or_none(0)?
                .as_deref()
                == Some("sealed")
            {
                return Err("history is sealed".into());
            }
            drop(state);

            let mut frame_stmt = self
                .db
                .prepare("INSERT INTO frames VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
            let mut vlan_stmt = self.db.prepare("INSERT INTO frame_vlan VALUES(?,?)")?;
            let mut create_subject = self.db.prepare("INSERT OR IGNORE INTO subjects(name) VALUES(?)")?;
            let mut find_subject = self.db.prepare("SELECT id FROM subjects WHERE name=?")?;
            let mut create_pair = self.db.prepare("INSERT OR IGNORE INTO peer_pairs(a,b) VALUES(?,?)")?;
            let mut find_pair = self.db.prepare("SELECT id FROM peer_pairs WHERE a=? AND b=?")?;
            let mut pairs = HashMap::<(i64, i64), i64>::new();
            let mut subjects = HashMap::<String, i64>::new();
            let mut text_stmt = self.db.prepare("INSERT INTO frame_text VALUES(?,?)")?;
            let mut extra_stmt = self
                .db
                .prepare("INSERT INTO frame_extra VALUES(?,?,?,?,?,?,?,?)")?;
            let mut addr_stmt = self
                .db
                .prepare("INSERT INTO addresses(addr_id, address) VALUES(?,?)")?;
            let mut addr_lookup_stmt = self
                .db
                .prepare("SELECT addr_id FROM addresses WHERE address=?")?;

            let mut relations=topology_rollup::Pending::default();
            let mut arrival_order = arrival_order::Batch::default();
            let mut written = 0usize;
            while written < INGEST_BATCH {
                let Some((
                    ObservedFrame {
                        observation,
                        direction,
                        attribution,
                    },
                    offset,
                )) = next()?
                else {
                    break;
                };
                if observation.data.len() > MAX_FRAME {
                    return Err("frame exceeds the 16 MiB import limit".into());
                }
                let timestamp_ns = observation.validated_timestamp_ns()?;
                let attribution = if attribution.is_none()
                    && observation.linktype == protocol_analyzer_core::pktap::DLT_PKTAP
                {
                    parse_pktap_attribution(&observation.data)
                } else {
                    attribution
                };
                let extracted = extract_for_ingest(observation.linktype, &observation.data);
                let (ns_i64, ns_overflow) = encode_time(timestamp_ns);
                arrival_order.observe(observation.section, ns_i64, ns_overflow.is_none());
                let count = i64::try_from(observation.data.len())?;

                let (inline_bytes, segment, raw_offset) = match (source_length, offset) {
                    (None,None) if external => (None,Value::Null,Value::Null),
                    (None, None) => (Some(observation.data.as_slice()), Value::Null, Value::Null),
                    (Some(source_length), Some(offset))
                        if offset
                            .checked_add(count as u64)
                            .is_some_and(|end| end <= source_length) =>
                    {
                        (
                            None,
                            Value::Int(CANONICAL_SEGMENT),
                            Value::Int(i64::try_from(offset)?),
                        )
                    }
                    _ => {
                        return Err(
                            "frame locator does not belong to the canonical source segment".into(),
                        )
                    }
                };

                let primary = attribution.as_ref().and_then(|a| a.process.as_ref());
                let effective = attribution
                    .as_ref()
                    .and_then(|a| a.effective_process.as_ref());
                let needs_extra = inline_bytes.is_some()
                    || direction.is_some()
                    || primary.is_some()
                    || effective.is_some()
                    || ns_overflow.is_some();
                if needs_extra {
                    extra_stmt.execute(&[
                        Value::Int(id),
                        optional_blob(inline_bytes),
                        optional_int(direction.map(|value| match value {
                            PacketDirection::Inbound => 1,
                            PacketDirection::Outbound => 2,
                        })),
                        optional_int(primary.and_then(|p| p.pid).map(i64::from)),
                        optional_text(primary.and_then(|p| p.name.as_deref())),
                        optional_int(effective.and_then(|p| p.pid).map(i64::from)),
                        optional_text(effective.and_then(|p| p.name.as_deref())),
                        optional_blob(ns_overflow.as_ref().map(|b| b.as_slice())),
                    ])?;
                }

                let mut src_ip = None;
                let mut dst_ip = None;
                let mut mac_sides = 0;
                let (mut src_wire, mut dst_wire) = (None, None);
                for &(addr, sides) in extracted.endpoints.as_slice() {
                    let addr_id = if let Some(&existing) = addr_cache.get(&addr) {
                        i64::from(existing)
                    } else {
                        let found_in_db = if addr_cache_overflowed {
                            addr_lookup_stmt.bind(&[Value::Blob(addr.as_bytes())])?;
                            if let Some(row) = addr_lookup_stmt.next()? {
                                let existing = row.int(0)?;
                                let _ = addr_lookup_stmt.next()?;
                                Some(existing)
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        if let Some(existing) = found_in_db {
                            existing
                        } else {
                            let assigned = next_addr_id;
                            next_addr_id = next_addr_id
                                .checked_add(1)
                                .ok_or("address dictionary ID overflow")?;
                            addr_stmt
                                .execute(&[Value::Int(assigned), Value::Blob(addr.as_bytes())])?;
                            if addr_cache.len() < addr_cache_limit {
                                if let Ok(compact_id) = u32::try_from(assigned) {
                                    addr_cache.insert(addr, compact_id);
                                    new_addrs.push(addr);
                                } else {
                                    addr_cache_overflowed = true;
                                }
                            } else {
                                addr_cache_overflowed = true;
                            }
                            assigned
                        }
                    };
                    if matches!(addr, EndpointAddr::Mac(_)) {
                        mac_sides |= sides;
                    } else {
                        if sides & 1 != 0 { src_ip.get_or_insert(addr_id); src_wire.get_or_insert(addr); }
                        if sides & 2 != 0 { dst_ip.get_or_insert(addr_id); dst_wire.get_or_insert(addr); }
                    }
                    postings_buf.push(PostingEntry {
                        section: observation.section,
                        addr_id,
                        ns: ns_i64,
                        frame_id: id,
                        sides: sides as u8,
                    });
                }

                // Unknown capture direction has no local peer. Sort its two
                // addresses by wire value, never by an assumed local subnet.
                // 0/1 mean A→B/B→A, 2/3 are confirmed outbound/inbound.
                let orientation = match direction {
                    Some(PacketDirection::Inbound) => 3,
                    Some(PacketDirection::Outbound) => 2,
                    None => i64::from(src_wire.as_ref().map(EndpointAddr::as_bytes) > dst_wire.as_ref().map(EndpointAddr::as_bytes)),
                };
                let (mut node_a, mut node_b) = if orientation & 1 == 0 { (src_ip, dst_ip) } else { (dst_ip, src_ip) };
                // Use negative dictionary IDs for applications; positive IDs
                // always refer to IP addresses. Keep both original endpoints.
                if let Some(name) = [primary, effective].into_iter().flatten()
                    .filter_map(|p| p.name.as_deref()).find(|n| !n.trim().is_empty())
                    .filter(|_| node_a.is_some() && node_b.is_some()) {
                    let subject = if let Some(id) = subjects.get(name) { *id } else {
                        create_subject.execute(&[Value::Text(name)])?;
                        find_subject.bind(&[Value::Text(name)])?;
                        let id = find_subject.next()?.ok_or("subject dictionary mismatch")?.int(0)?;
                        let _ = find_subject.next()?;
                        subjects.insert(name.to_owned(), id);
                        id
                    };
                    // Process information and packet direction are independent
                    // facts. Without direction the right card identifies the
                    // endpoint *pair*, never an invented peer of the process.
                    if direction.is_none() {
                        let key=(node_a.unwrap(),node_b.unwrap());
                        let pair = if let Some(id)=pairs.get(&key) { *id } else {
                            let args = [Value::Int(key.0), Value::Int(key.1)];
                            create_pair.execute(&args)?;
                            find_pair.bind(&args)?;
                            let id=find_pair.next()?.ok_or("address pair dictionary mismatch")?.int(0)?;
                            let _=find_pair.next()?;
                            pairs.insert(key,id);
                            id
                        };
                        node_b=Some(-pair);
                    }
                    node_a = Some(-subject);
                }
                if let Some(tags) = extracted.vlan_slice() {
                    vlan_stmt.execute(&[Value::Int(id), Value::Blob(tags)])?;
                }
                text_stmt.execute(&[Value::Int(id), Value::Text(&extracted.summary_lower)])?;
                frame_stmt.execute(&[
                    Value::Int(id),
                    Value::Int(observation.section.into()),
                    Value::Int(observation.interface_id.into()),
                    Value::Int(ns_i64),
                    optional_int(observation.timestamp_ticks.map(|v| v as i64)),
                    optional_int(observation.ticks_per_second.map(|v| v as i64)),
                    optional_int(observation.timestamp_offset_seconds),
                    Value::Int(observation.linktype.into()),
                    Value::Int(count),
                    Value::Int(observation.original_len.into()),
                    Value::Text(&extracted.protocol),
                    optional_int(extracted.src_port.map(i64::from)),
                    optional_int(extracted.dst_port.map(i64::from)),
                    segment,
                    raw_offset,
                    optional_int(src_ip),
                    optional_int(dst_ip),
                    Value::Int(mac_sides),
                    optional_int(extracted.icmpv4_kind.map(|v| i64::from(v.type_number()))),
                    Value::Int(i64::from(extracted.full_transport)),
                    optional_int(node_a), optional_int(node_b), Value::Int(orientation),
                ])?;

                // Accumulate 100ms & 1s time_grid rollups for normal timed frames.
                // Skip unrepresentable edge buckets whose floored boundary falls below i64::MIN
                // (those edge frames are counted from raw rows during grid queries).
                if ns_i64 != UNTIMED_NS && ns_overflow.is_none() {
                    let proto_idx = intern_protocol(proto_intern, &extracted.protocol)?;
                    relations.push(observation.section,proto_idx,[node_a,node_b],direction.is_none(),id,observation.original_len,count);
                    for quantum in [GRID_100MS, GRID_1S] {
                        if let Some(bucket_ns) = floor_grid_bucket(ns_i64, quantum) {
                            let key = (observation.section, quantum, bucket_ns, proto_idx);
                            let entry = batch_grid.entry(key).or_default();
                            entry.0 += 1;
                            entry.1 += count as u64;
                            entry.2 += u64::from(observation.original_len);
                        }
                    }
                }

                id = id.checked_add(1).ok_or("frame ID overflow")?;
                written += 1;
            }

            arrival_order.commit(&self.db)?;
            relations.flush(&self.db,proto_intern)?;
            postings::append(&self.db, postings_buf, live, next_addr_id)?;

            let should_flush_grid = if live {
                !batch_grid.is_empty()
            } else {
                pending_grid.len() + batch_grid.len() >= MAX_PENDING_GRID_CELLS
            };
            if should_flush_grid {
                let mut grid_stmt = self.db.prepare(
                    "INSERT INTO time_grid VALUES(?,?,?,?,?,?,?)
                     ON CONFLICT(section, quantum, bucket_ns, protocol) DO UPDATE SET
                     frames = frames + excluded.frames,
                     captured_bytes = captured_bytes + excluded.captured_bytes,
                     wire_bytes = wire_bytes + excluded.wire_bytes",
                )?;
                let mut rows: Vec<(GridKey, (u64, u64, u64))> = Vec::with_capacity(if live {
                    batch_grid.len()
                } else {
                    pending_grid.len() + batch_grid.len()
                });
                if !live && !pending_grid.is_empty() {
                    for (&k, &v) in pending_grid.iter() {
                        if let Some(&bv) = batch_grid.get(&k) {
                            rows.push((k, (v.0 + bv.0, v.1 + bv.1,v.2 + bv.2)));
                        } else {
                            rows.push((k, v));
                        }
                    }
                    for (&k, &bv) in batch_grid.iter() {
                        if !pending_grid.contains_key(&k) {
                            rows.push((k, bv));
                        }
                    }
                    flushed_pending_grid = true;
                } else {
                    rows.extend(batch_grid.iter().map(|(&k, &v)| (k, v)));
                    if !live {
                        flushed_pending_grid = true;
                    }
                }
                rows.sort_unstable_by(|a, b| {
                    (
                        a.0 .0,
                        a.0 .1,
                        a.0 .2,
                        proto_intern[a.0 .3 as usize].as_str(),
                    )
                        .cmp(&(
                            b.0 .0,
                            b.0 .1,
                            b.0 .2,
                            proto_intern[b.0 .3 as usize].as_str(),
                        ))
                });
                for ((section, quantum, bucket_ns, proto_idx), (frames, bytes,wire)) in rows {
                    grid_stmt.execute(&[
                        Value::Int(section.into()),
                        Value::Int(quantum),
                        Value::Int(bucket_ns),
                        Value::Text(&proto_intern[proto_idx as usize]),
                        Value::Int(i64::try_from(frames)?),
                        Value::Int(i64::try_from(bytes)?),
                        Value::Int(i64::try_from(wire)?),
                    ])?;
                }
            }

            Ok(written)
        });

        match tx_result {
            Ok(written) => {
                self.next_id = id;
                self.next_addr_id = next_addr_id;
                self.addr_cache_overflowed = addr_cache_overflowed;
                if !live {
                    if flushed_pending_grid {
                        self.pending_grid.clear();
                    } else {
                        for (k, (frames, bytes,wire)) in self.batch_grid.drain() {
                            let entry = self.pending_grid.entry(k).or_default();
                            entry.0 += frames;
                            entry.1 += bytes;
                            entry.2 += wire;
                        }
                    }
                }
                self.batch_grid.clear();
                Ok(written)
            }
            Err(err) => {
                // Roll back in-memory caches on aborted transaction.
                for addr in new_addrs {
                    self.addr_cache.remove(&addr);
                }
                self.batch_grid.clear();
                Err(err)
            }
        }
    }

    /// Consume the writer so it cannot subsequently seal or publish this index.
    pub(crate) fn abandon_private_import(mut self) {
        if self.source.is_some() && !self.live && !self.active_locators && !self.external {
            self.db.discard_on_close();
        }
    }

    pub fn seal(&mut self, metadata: &FileStreamMetadata) -> Result<()> {
        self.seal_with_progress(metadata, &ImportControl::default())
    }

    pub(crate) fn seal_with_progress(
        &mut self,
        metadata: &FileStreamMetadata,
        progress: &ImportControl,
    ) -> Result<()> {
        progress.check()?;
        let (stop, failure) = match &metadata.stop_reason {
            Some(StopReason::Completed) => (Some("completed"), None),
            Some(StopReason::UserStopped) => (Some("user_stopped"), None),
            Some(StopReason::Failed(message)) => (Some("failed"), Some(message.as_str())),
            None => (None, None),
        };
        let source = metadata.source.as_ref();
        let origin = match metadata.metadata_origin {
            Some(MetadataOrigin::LiveBackend) => Some("live backend"),
            Some(MetadataOrigin::RecordedInFile) => Some("recorded in file"),
            None => None,
        };

        // 1. Flush offline in-memory time_grid rollup, release all Rust ingest
        //    buffers, and build deferred secondary indexes with bounded sorter RAM.
        if !self.live {
            if !self.pending_grid.is_empty() {
                let mut rows: Vec<(GridKey, (u64, u64, u64))> =
                    self.pending_grid.iter().map(|(&k, &v)| (k, v)).collect();
                rows.sort_unstable_by(|a, b| {
                    (
                        a.0 .0,
                        a.0 .1,
                        a.0 .2,
                        self.proto_intern[a.0 .3 as usize].as_str(),
                    )
                        .cmp(&(
                            b.0 .0,
                            b.0 .1,
                            b.0 .2,
                            self.proto_intern[b.0 .3 as usize].as_str(),
                        ))
                });
                self.db.transaction(true, || {
                    let mut grid_stmt = self.db.prepare(
                        "INSERT INTO time_grid VALUES(?,?,?,?,?,?,?)
                         ON CONFLICT(section, quantum, bucket_ns, protocol) DO UPDATE SET
                         frames = frames + excluded.frames,
                         captured_bytes = captured_bytes + excluded.captured_bytes,
                     wire_bytes = wire_bytes + excluded.wire_bytes",
                    )?;
                    for ((section, quantum, bucket_ns, proto_idx), (frames, bytes,wire)) in &rows {
                        grid_stmt.execute(&[
                            Value::Int((*section).into()),
                            Value::Int(*quantum),
                            Value::Int(*bucket_ns),
                            Value::Text(&self.proto_intern[*proto_idx as usize]),
                            Value::Int(i64::try_from(*frames)?),
                            Value::Int(i64::try_from(*bytes)?),
                        Value::Int(i64::try_from(*wire)?),
                        ])?;
                    }
                    Ok(())
                })?;
                self.pending_grid.clear();
            }
            // Free Rust ingest maps BEFORE CREATE INDEX so SQLite's index-build
            // sorter memory never overlaps with our ingest hash tables or sort buffer.
            self.pending_grid.clear();
            self.pending_grid.shrink_to_fit();
            self.batch_grid.clear();
            self.batch_grid.shrink_to_fit();
            self.addr_cache.clear();
            self.addr_cache.shrink_to_fit();
            self.postings_buf.clear();
            self.postings_buf.shrink_to_fit();
            self.proto_intern.clear();
            self.proto_intern.shrink_to_fit();

            // Evict cached ingest pages and cap SQLite's index-build/post-seal cache to 2 MiB
            // to keep steady paged footprint ultra-lean.
            let _ = self.db.exec("PRAGMA shrink_memory;");
            self.db.exec("PRAGMA cache_size=-2048; PRAGMA main.cache_spill=256;")?;
            postings::flush(&self.db, progress)?;
            progress.run(&self.db, ImportPhase::Addresses, || self.db.exec(
                "CREATE INDEX IF NOT EXISTS endpoint_postings_time ON endpoint_postings(section, ns, id, addr_id);",
            ))?;
            let _ = self.db.exec("PRAGMA shrink_memory;");
            progress.run(&self.db, ImportPhase::Time, || self.db.exec(
                "CREATE INDEX IF NOT EXISTS frame_time ON frames(section, ns, id, protocol, caplen, original_len);",
            ))?;
            let _ = self.db.exec("PRAGMA shrink_memory;");
            progress.run(&self.db, ImportPhase::Protocol, || self.db.exec(
                "CREATE INDEX IF NOT EXISTS frame_protocol ON frames(section, protocol, ns, id, caplen, original_len);",
            ))?;
            let _ = self.db.exec("PRAGMA shrink_memory;");
            progress.update(ImportPhase::Verifying)?;
        }

        // Populate bounded selectivity statistics (`sqlite_stat1`) before sealing so
        // read-only query planners choose optimal indexes across frames and postings.
        let _ = self.db.exec("PRAGMA analysis_limit=1000;");
        let _ = self.db.exec("ANALYZE;");
        let _ = self.db.exec("PRAGMA analysis_limit=0;");

        // 2. Sync the WAL through the sealed commit for both live and imported
        // histories, even if an active reader prevents truncation below.
        self.db.exec("PRAGMA synchronous=FULL;")?;
        self.db.transaction(true, || {
            self.db
                .prepare(
                    "UPDATE source SET format=?,state='sealed',backend=?,interface=?,clock=?,metadata_origin=?,
                            stop=?,failure=?,truncated=?,kernel_dropped=?,application_dropped=?,filtered=?
                     WHERE singleton=1 AND state!='sealed'",
                )?
                .execute(&[
                    Value::Text(metadata.format),
                    optional_text(source.map(|s| s.backend.as_str())),
                    optional_text(source.and_then(|s| s.interface.as_deref())),
                    optional_text(source.and_then(|s| s.clock.as_deref())),
                    optional_text(origin),
                    optional_text(stop),
                    optional_text(failure),
                    Value::Int(metadata.quality.truncated as i64),
                    knowledge(&metadata.quality.dropped),
                    knowledge(&metadata.quality.application_dropped),
                    knowledge(&metadata.quality.filtered),
                ])
        })?;

        // 3. Release any remaining live-ingest maps, checkpoint and truncate WAL,
        //    and return SQLite's scratch/page cache memory to the OS.
        self.pending_grid.clear();
        self.pending_grid.shrink_to_fit();
        self.batch_grid.clear();
        self.batch_grid.shrink_to_fit();
        self.addr_cache.clear();
        self.addr_cache.shrink_to_fit();
        self.postings_buf.clear();
        self.postings_buf.shrink_to_fit();
        self.proto_intern.clear();
        self.proto_intern.shrink_to_fit();
        let _ = self.db.exec("PRAGMA wal_checkpoint(TRUNCATE);");
        if !self.live {
            // Switch sealed offline databases out of WAL so read-only
            // directories never need to create a `-shm` sidecar on open.
            let switched = self
                .db
                .prepare("PRAGMA journal_mode=DELETE;")
                .ok()
                .and_then(|mut stmt| {
                    stmt.next()
                        .ok()
                        .flatten()
                        .and_then(|row| row.text_or_none(0).ok().flatten())
                })
                .as_deref()
                == Some("delete");
            if switched {
                // Apple's system SQLite can retain an orphaned `-shm` file even
                // after switching cleanly to DELETE mode and removing `-wal`.
                let wal = self.directory.join("history.sqlite3-wal");
                let shm = self.directory.join("history.sqlite3-shm");
                if matches!(
                    std::fs::symlink_metadata(&wal),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound
                ) {
                    if let Ok(meta) = std::fs::symlink_metadata(&shm) {
                        if meta.is_file() && !meta.file_type().is_symlink() {
                            let _ = std::fs::remove_file(&shm);
                        }
                    }
                }
            }
        }
        let _ = self.db.exec("PRAGMA shrink_memory;");
        Ok(())
    }
}

fn knowledge(value: &Knowledge<u64>) -> Value<'static> {
    match value {
        Knowledge::Unknown => Value::Null,
        Knowledge::Known(value) => Value::Int(*value as i64),
    }
}

impl History {
    pub fn open(directory: &Path) -> Result<Self> {
        let lease_path = directory.join(crate::cache::SLOT_LEASE_FILE);
        let lease = if lease_path.exists() {
            let meta = std::fs::symlink_metadata(&lease_path)?;
            if !meta.is_file() || meta.file_type().is_symlink() {
                return Err("slot lease lock must be a regular nonsymlink file".into());
            }
            let file = File::open(&lease_path)?;
            if !platform::try_lock_shared(&file)? {
                return Err("cache slot is exclusively locked".into());
            }
            Some(ReaderLease::new(file))
        } else {
            None
        };
        Self::open_inner(directory, lease)
    }

    pub(crate) fn open_with_lease(directory: &Path, lease: ReaderLease) -> Result<Self> {
        Self::open_inner(directory, Some(lease))
    }

    fn open_inner(directory: &Path, lease: Option<ReaderLease>) -> Result<Self> {
        let db = Db::open(&directory.join(DATABASE_FILE), false, false)?;
        let mut header = db.prepare(
            "SELECT (SELECT application_id FROM pragma_application_id),
                    (SELECT user_version FROM pragma_user_version),
                    (SELECT state FROM source WHERE singleton=1)",
        )?;
        let row = header.next()?.ok_or("missing database header")?;
        let schema = row.int(1)?;
        if row.int(0)? != APPLICATION_ID || schema != SCHEMA_VERSION {
            return Err("unsupported history database".into());
        }
        if !matches!(row.text_or_none(2)?.as_deref(), Some("sealed" | "live")) {
            return Err("history import is incomplete".into());
        }
        drop(header);
        let recording = {
            let mut query = db.prepare(
                "SELECT dev,inode,size,mtime_sec,mtime_ns,ctime_sec,ctime_ns
                 FROM source_segment WHERE segment=0",
            )?;
            query
                .next()?
                .map(|row| Recording::open(directory, Identity::read(&row)?))
                .transpose()?
        };
        Ok(Self {
            db,
            schema,
            recording,
            external:None,
            _lease: lease,
        })
    }

    pub fn schema_version(&self) -> i64 {
        self.schema
    }

    pub fn is_sealed(&self) -> Result<bool> {
        self.snapshot(|snapshot| Ok(snapshot.inventory()?.state == "sealed"))
    }

    /// Save the exact container from the validated canonical segment.
    pub fn copy_original(&self, output: &mut impl std::io::Write) -> Result<()> {
        use std::io::Read;
        let recording = self
            .recording
            .as_ref()
            .ok_or("missing canonical recording")?;
        self.snapshot(|snapshot| {
            let inventory = snapshot.inventory()?;
            if inventory.state != "sealed"
                || !matches!(inventory.format.as_str(), "pcap" | "pcapng")
            {
                return Err("source is not a sealed original PCAP or PCAPNG container".into());
            }
            let length = recording.identity().len();
            let mut input = recording.stream_handle()?.take(length);
            if std::io::copy(&mut input, output)? != length {
                return Err("canonical capture changed during the save".into());
            }
            Ok(())
        })
    }

    pub fn is_canonical(&self) -> bool {
        self.recording.is_some()
    }

    pub(crate) fn bind_external(&mut self, frames: u64, reader: Box<FrameReader>) -> Result<()> {
        self.bind_source(frames, reader, "agent-segments-v1")
    }
    #[cfg(unix)]
    pub(crate) fn bind_window(&mut self, end: u64, reader: Box<FrameReader>) -> Result<()> {
        self.bind_source(end, reader, "agent-window-v1")
    }
    fn bind_source(&mut self, frames: u64, reader: Box<FrameReader>, format: &str) -> Result<()> {
        if self.recording.is_some() || !has_format(&self.db, format)? {
            return Err("not an agent index".into());
        }
        self.external = Some((frames, reader));
        Ok(())
    }
    pub fn interruptible<T>(
        &self,
        cancelled: &std::sync::atomic::AtomicBool,
        run: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.db.interruptible(cancelled, run)
    }

    pub fn snapshot<T>(&self, op: impl FnOnce(&Snapshot<'_>) -> Result<T>) -> Result<T> {
        if let Some(recording) = &self.recording {
            recording.validate()?;
        }
        let value = self.db.transaction(false, || {
            let db_ceiling = current_ceiling(&self.db)?;
            let ceiling=match &self.external{
                Some((frames,_))=>i64::try_from(*frames)?-1,
                None=>db_ceiling,
            };
            if ceiling>db_ceiling{return Err("index has not reached the requested snapshot".into())}
            op(&Snapshot {
                db: &self.db,
                external:self.external.as_ref().map(|(_,f)|f.as_ref()),
                ceiling,
                db_ceiling,
                grid_guard_ns: Cell::new(None),
                recording: self.recording.as_ref(),
                active_recording: None,
            })
        })?;
        if let Some(recording) = &self.recording {
            recording.validate()?;
        }
        Ok(value)
    }

    pub(crate) fn active_snapshot<T>(
        &self,
        file: &File,
        frames: u64,
        bytes: u64,
        op: impl FnOnce(&Snapshot<'_>) -> Result<T>,
    ) -> Result<T> {
        let ceiling = i64::try_from(frames)? - 1;
        if self.recording.is_some() || file.metadata()?.len() < bytes {
            return Err("active capture is shorter than the published prefix".into());
        }
        self.db.transaction(false, || {
            let db_ceiling = current_ceiling(&self.db)?;
            if ceiling > db_ceiling {
                return Err("frame index is shorter than the published prefix".into());
            }
            let value = op(&Snapshot {
                external:None,
                db: &self.db,
                ceiling,
                db_ceiling,
                grid_guard_ns: Cell::new(None),
                recording: None,
                active_recording: Some((file, bytes)),
            })?;
            if file.metadata()?.len() < bytes {
                return Err("active capture was truncated during the query".into());
            }
            Ok(value)
        })
    }
}

/// Owned SQL bind parameter for flexible compiled queries.
#[derive(Clone, Debug)]
enum OwnedValue {
    Int(i64),
    Text(String),
    Blob(Vec<u8>),
}

impl OwnedValue {
    fn as_value(&self) -> Value<'_> {
        match self {
            Self::Int(v) => Value::Int(*v),
            Self::Text(s) => Value::Text(s),
            Self::Blob(b) => Value::Blob(b),
        }
    }
}

#[derive(Clone, Copy)]
enum TimeConstraint {
    Untimed,
    Timed { from: i128, to: i128 },
}

fn push_time_predicate(
    col: &str,
    id_col: &str,
    time: TimeConstraint,
    clause: &mut String,
    values: &mut Vec<OwnedValue>,
) {
    match time {
        TimeConstraint::Untimed => {
            clause.push_str(&format!(" AND {col}=?"));
            values.push(OwnedValue::Int(UNTIMED_NS));
        }
        TimeConstraint::Timed { from, to } => {
            if from > i128::from(TIMED_MIN_NS) && to < i128::from(TIMED_MAX_NS) {
                clause.push_str(&format!(" AND {col}>=? AND {col}<?"));
                values.push(OwnedValue::Int(from as i64));
                values.push(OwnedValue::Int(to as i64));
            } else {
                // Boundary-exact comparison supporting full i128 overflow timestamps
                // at both TIMED_MIN_NS and TIMED_MAX_NS sentinels.
                if from <= i128::from(TIMED_MIN_NS) {
                    clause.push_str(&format!(
                        " AND {col}>=? \
                         AND ({col}!=? OR COALESCE((SELECT fx.ns_overflow FROM frame_extra fx WHERE fx.id={id_col}),?)>=?)"
                    ));
                    values.push(OwnedValue::Int(TIMED_MIN_NS));
                    values.push(OwnedValue::Int(TIMED_MIN_NS));
                    values.push(OwnedValue::Blob(
                        encode_i128_be(i128::from(TIMED_MIN_NS)).to_vec(),
                    ));
                    values.push(OwnedValue::Blob(encode_i128_be(from).to_vec()));
                } else if from > i128::from(TIMED_MAX_NS) {
                    clause.push_str(&format!(
                        " AND {col}>=? \
                         AND ({col}!=? OR COALESCE((SELECT fx.ns_overflow FROM frame_extra fx WHERE fx.id={id_col}),?)>=?)"
                    ));
                    values.push(OwnedValue::Int(TIMED_MAX_NS));
                    values.push(OwnedValue::Int(TIMED_MAX_NS));
                    values.push(OwnedValue::Blob(
                        encode_i128_be(i128::from(TIMED_MAX_NS)).to_vec(),
                    ));
                    values.push(OwnedValue::Blob(encode_i128_be(from).to_vec()));
                } else {
                    clause.push_str(&format!(" AND {col}>=?"));
                    values.push(OwnedValue::Int(from as i64));
                }

                if to <= i128::from(TIMED_MIN_NS) {
                    clause.push_str(&format!(
                        " AND {col}<=? \
                         AND ({col}!=? OR COALESCE((SELECT fx.ns_overflow FROM frame_extra fx WHERE fx.id={id_col}),?)<?)"
                    ));
                    values.push(OwnedValue::Int(TIMED_MIN_NS));
                    values.push(OwnedValue::Int(TIMED_MIN_NS));
                    values.push(OwnedValue::Blob(
                        encode_i128_be(i128::from(TIMED_MIN_NS)).to_vec(),
                    ));
                    values.push(OwnedValue::Blob(encode_i128_be(to).to_vec()));
                } else if to > i128::from(TIMED_MAX_NS) {
                    clause.push_str(&format!(
                        " AND {col}<=? \
                         AND ({col}!=? OR COALESCE((SELECT fx.ns_overflow FROM frame_extra fx WHERE fx.id={id_col}),?)<?)"
                    ));
                    values.push(OwnedValue::Int(TIMED_MAX_NS));
                    values.push(OwnedValue::Int(TIMED_MAX_NS));
                    values.push(OwnedValue::Blob(
                        encode_i128_be(i128::from(TIMED_MAX_NS)).to_vec(),
                    ));
                    values.push(OwnedValue::Blob(encode_i128_be(to).to_vec()));
                } else {
                    clause.push_str(&format!(" AND {col}<?"));
                    values.push(OwnedValue::Int(to as i64));
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum TimeIdCmp {
    Gt,
    Lt,
    Le,
}

fn push_exact_time_id_cmp(
    clause: &mut String,
    values: &mut Vec<OwnedValue>,
    time: Option<i128>,
    id: i64,
    cmp: TimeIdCmp,
) {
    let (t_i64, _) = encode_time(time);
    let (strict_op, tuple_op) = match cmp {
        TimeIdCmp::Gt => (">", ">"),
        TimeIdCmp::Lt => ("<", "<"),
        TimeIdCmp::Le => ("<", "<="),
    };
    if let Some(exact_time) = time.filter(|_| t_i64 == TIMED_MIN_NS || t_i64 == TIMED_MAX_NS) {
        let fallback_be = encode_i128_be(i128::from(t_i64)).to_vec();
        let target_be = encode_i128_be(exact_time).to_vec();
        clause.push_str(&format!(
            " AND (frames.ns {strict_op} ? OR (frames.ns = ? AND \
             (COALESCE((SELECT fx.ns_overflow FROM frame_extra fx WHERE fx.id=frames.id), ?), frames.id) {tuple_op} (?, ?)))"
        ));
        values.push(OwnedValue::Int(t_i64));
        values.push(OwnedValue::Int(t_i64));
        values.push(OwnedValue::Blob(fallback_be));
        values.push(OwnedValue::Blob(target_be));
        values.push(OwnedValue::Int(id));
    } else {
        clause.push_str(&format!(" AND (frames.ns, frames.id) {tuple_op} (?, ?)"));
        values.push(OwnedValue::Int(t_i64));
        values.push(OwnedValue::Int(id));
    }
}

fn push_exact_time_cmp(clause: &mut String, values: &mut Vec<OwnedValue>, time: i128, ge: bool) {
    let (t_i64, _) = encode_time(Some(time));
    let (strict_op, cmp_op) = if ge { (">", ">=") } else { ("<", "<=") };
    if t_i64 == TIMED_MIN_NS || t_i64 == TIMED_MAX_NS {
        let fallback_be = encode_i128_be(i128::from(t_i64)).to_vec();
        let target_be = encode_i128_be(time).to_vec();
        clause.push_str(&format!(
            " AND (frames.ns {strict_op} ? OR (frames.ns = ? AND \
             COALESCE((SELECT fx.ns_overflow FROM frame_extra fx WHERE fx.id=frames.id), ?) {cmp_op} ?))"
        ));
        values.push(OwnedValue::Int(t_i64));
        values.push(OwnedValue::Int(t_i64));
        values.push(OwnedValue::Blob(fallback_be));
        values.push(OwnedValue::Blob(target_be));
    } else {
        clause.push_str(&format!(" AND frames.ns {cmp_op} ?"));
        values.push(OwnedValue::Int(t_i64));
    }
}

fn exact_time_order_sql(desc: bool, limit: usize) -> String {
    let dir = if desc { "DESC" } else { "ASC" };
    let min_hex = encode_i128_hex(i128::from(TIMED_MIN_NS));
    let max_hex = encode_i128_hex(i128::from(TIMED_MAX_NS));
    format!(
        "ORDER BY frames.ns {dir}, \
         CASE \
             WHEN frames.ns = {TIMED_MIN_NS} THEN COALESCE((SELECT fx.ns_overflow FROM frame_extra fx WHERE fx.id=frames.id), X'{min_hex}') \
             WHEN frames.ns = {TIMED_MAX_NS} THEN COALESCE((SELECT fx.ns_overflow FROM frame_extra fx WHERE fx.id=frames.id), X'{max_hex}') \
             ELSE NULL \
         END {dir}, \
         frames.id {dir} LIMIT {limit}"
    )
}

struct Criteria {
    table: String,
    clause: String,
    values: Vec<OwnedValue>,
    empty_short_circuit: bool,
}

fn lookup_addr_id(db: &Db, address: &[u8]) -> Result<Option<i64>> {
    let mut stmt = db.prepare("SELECT addr_id FROM addresses WHERE address=?")?;
    stmt.bind(&[Value::Blob(address)])?;
    Ok(stmt.next()?.map(|r| r.int(0)).transpose()?)
}

fn lookup_addr_range_ids(
    db: &Db,
    low: &[u8],
    high: &[u8],
    limit: usize,
) -> Result<Option<Vec<i64>>> {
    let mut stmt = db.prepare(
        "SELECT addr_id FROM addresses WHERE address>=? AND address<=? AND length(address)=? LIMIT ?",
    )?;
    stmt.bind(&[
        Value::Blob(low),
        Value::Blob(high),
        Value::Int(low.len() as i64),
        Value::Int((limit + 1) as i64),
    ])?;
    let mut ids = Vec::new();
    while let Some(row) = stmt.next()? {
        ids.push(row.int(0)?);
        if ids.len() > limit {
            return Ok(None);
        }
    }
    Ok(Some(ids))
}

impl Criteria {
    fn empty() -> Self {
        Self {
            table: String::from("frames"),
            clause: String::from("0"),
            values: Vec::new(),
            empty_short_circuit: true,
        }
    }

    fn basic(
        db: &Db,
        filter: Filter<'_>,
        section: u32,
        ceiling: i64,
        time: TimeConstraint,
    ) -> Result<Self> {
        let mut values = Vec::new();
        if let Some((address, side)) = filter.endpoint {
            let Some(addr_id) = lookup_addr_id(db, address)? else {
                return Ok(Self::empty());
            };
            let mut clause =
                String::from("e.section=? AND e.addr_id=? AND e.id<=? AND (e.sides & ?) != 0");
            values.push(OwnedValue::Int(section.into()));
            values.push(OwnedValue::Int(addr_id));
            values.push(OwnedValue::Int(ceiling));
            values.push(OwnedValue::Int(side as i64));
            push_time_predicate("e.ns", "e.id", time, &mut clause, &mut values);
            if let Some(protocol) = filter.protocol {
                let norm = normalize_protocol_filter(protocol)?;
                clause.push_str(" AND frames.protocol=?");
                values.push(OwnedValue::Text(norm));
            }
            return Ok(Self {
                table: String::from("endpoint_postings AS e INNER JOIN frames ON frames.id=e.id"),
                clause,
                values,
                empty_short_circuit: false,
            });
        }

        let mut clause = String::from("frames.section=? AND frames.id<=?");
        values.push(OwnedValue::Int(section.into()));
        values.push(OwnedValue::Int(ceiling));
        push_time_predicate("frames.ns", "frames.id", time, &mut clause, &mut values);
        let table = if let Some(protocol) = filter.protocol {
            let norm = normalize_protocol_filter(protocol)?;
            clause.push_str(" AND frames.protocol=?");
            values.push(OwnedValue::Text(norm));
            "frames INDEXED BY frame_protocol"
        } else {
            "frames INDEXED BY frame_time"
        };
        Ok(Self {
            table: table.into(),
            clause,
            values,
            empty_short_circuit: false,
        })
    }

    fn expression(
        db: &Db,
        expression: &QueryExpr,
        section: u32,
        ceiling: i64,
        time: TimeConstraint,
    ) -> Result<Self> {
        // Validate the entire expression up front even if we short-circuit.
        let mut dry_values = Vec::new();
        let _ = compile_query_expr(expression, &mut dry_values, 0, None)?;

        // Check for a positive Address anchor (inside top-level or All).
        if let Some((address, side, anchor_ptr)) = required_address(expression) {
            let Some(addr_id) = lookup_addr_id(db, address)? else {
                return Ok(Self::empty());
            };
            let mut values = Vec::new();
            let mut clause =
                String::from("e.section=? AND e.addr_id=? AND e.id<=? AND (e.sides & ?) != 0");
            values.push(OwnedValue::Int(section.into()));
            values.push(OwnedValue::Int(addr_id));
            values.push(OwnedValue::Int(ceiling));
            values.push(OwnedValue::Int(*side as i64));
            push_time_predicate("e.ns", "e.id", time, &mut clause, &mut values);
            clause.push_str(" AND ");
            clause.push_str(&compile_query_expr(
                expression,
                &mut values,
                0,
                Some(anchor_ptr),
            )?);
            return Ok(Self {
                table: String::from("endpoint_postings AS e INNER JOIN frames ON frames.id=e.id"),
                clause,
                values,
                empty_short_circuit: false,
            });
        }

        // Check for a positive AddressRange anchor with a small matching set in `addresses`.
        if let Some((low, high, side, anchor_ptr)) = required_address_range(expression) {
            if let Some(addr_ids) = lookup_addr_range_ids(db, low, high, 32)? {
                if addr_ids.is_empty() {
                    return Ok(Self::empty());
                }
                if addr_ids.len() == 1 {
                    let mut values = Vec::new();
                    let mut clause = String::from(
                        "e.section=? AND e.addr_id=? AND e.id<=? AND (e.sides & ?) != 0",
                    );
                    values.push(OwnedValue::Int(section.into()));
                    values.push(OwnedValue::Int(addr_ids[0]));
                    values.push(OwnedValue::Int(ceiling));
                    values.push(OwnedValue::Int(*side as i64));
                    push_time_predicate("e.ns", "e.id", time, &mut clause, &mut values);
                    clause.push_str(" AND ");
                    clause.push_str(&compile_query_expr(
                        expression,
                        &mut values,
                        0,
                        Some(anchor_ptr),
                    )?);
                    return Ok(Self {
                        table: String::from(
                            "endpoint_postings AS e INNER JOIN frames ON frames.id=e.id",
                        ),
                        clause,
                        values,
                        empty_short_circuit: false,
                    });
                }
            }
        }

        let mut values = Vec::new();
        let mut clause = String::from("frames.section=? AND frames.id<=?");
        values.push(OwnedValue::Int(section.into()));
        values.push(OwnedValue::Int(ceiling));
        push_time_predicate("frames.ns", "frames.id", time, &mut clause, &mut values);
        clause.push_str(" AND ");
        clause.push_str(&compile_query_expr(expression, &mut values, 0, None)?);

        Ok(Self {
            table: String::from("frames"),
            clause,
            values,
            empty_short_circuit: false,
        })
    }

    fn query(
        db: &Db,
        filter: QueryFilter<'_>,
        section: u32,
        ceiling: i64,
        time: TimeConstraint,
    ) -> Result<Self> {
        match filter {
            QueryFilter::Basic(filter) => Self::basic(db, filter, section, ceiling, time),
            QueryFilter::Expression(expression) => {
                Self::expression(db, expression, section, ceiling, time)
            }
        }
    }

    fn prepare<'a>(&self, db: &'a Db, columns: &str, suffix: &str) -> Result<Query<'a>> {
        db.prepare(&format!(
            "SELECT {columns} FROM {} WHERE {} {suffix}",
            self.table, self.clause
        ))
    }

    fn bind_values(&self) -> Vec<Value<'_>> {
        self.values.iter().map(OwnedValue::as_value).collect()
    }
}

fn required_address(expression: &QueryExpr) -> Option<(&[u8], &Side, *const QueryExpr)> {
    required_address_at(expression, 0)
}

fn required_address_at(
    expression: &QueryExpr,
    depth: usize,
) -> Option<(&[u8], &Side, *const QueryExpr)> {
    if depth > 16 {
        return None;
    }
    match expression {
        QueryExpr::Address { address, side } => Some((address, side, expression as *const _)),
        QueryExpr::All(terms) => terms
            .iter()
            .find_map(|term| required_address_at(term, depth + 1)),
        _ => None,
    }
}

fn required_address_range(
    expression: &QueryExpr,
) -> Option<(&[u8], &[u8], &Side, *const QueryExpr)> {
    required_address_range_at(expression, 0)
}

fn required_address_range_at(
    expression: &QueryExpr,
    depth: usize,
) -> Option<(&[u8], &[u8], &Side, *const QueryExpr)> {
    if depth > 16 {
        return None;
    }
    match expression {
        QueryExpr::AddressRange { low, high, side } => {
            Some((low, high, side, expression as *const _))
        }
        QueryExpr::All(terms) => terms
            .iter()
            .find_map(|term| required_address_range_at(term, depth + 1)),
        _ => None,
    }
}

impl QueryExpr {
    /// Evaluate the ordinary SQL predicate over a dictionary of labels. This
    /// preserves NOCASE, the ICMPv4 alias, missing fields and negation. Callers
    /// must use the full history for conditions involving other facts.
    pub fn protocol_catalog(&self, labels: &[String]) -> Result<Option<Vec<bool>>> {
        fn only_protocol(term: &QueryExpr, depth: usize) -> bool {
            if depth > 16 {
                return false;
            }
            match term {
                QueryExpr::Protocol(_) | QueryExpr::Missing(Fact::Protocol) => true,
                QueryExpr::All(xs) | QueryExpr::Any(xs) => {
                    xs.iter().all(|x| only_protocol(x, depth + 1))
                }
                QueryExpr::Not(x) | QueryExpr::IsNot(x) => only_protocol(x, depth + 1),
                _ => false,
            }
        }
        if !only_protocol(self, 0) {
            return Ok(None);
        }
        let mut params = Vec::new();
        let sql = compile_query_expr(self, &mut params, 0, None)?;
        if labels.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let db = Db::open(Path::new(":memory:"), true, true)?;
        let mut statement = db.prepare(&format!(
            "WITH frames(protocol) AS (SELECT ? COLLATE NOCASE) SELECT {sql} FROM frames"
        ))?;
        let mut output = Vec::with_capacity(labels.len());
        for label in labels {
            let mut args = Vec::with_capacity(1 + params.len());
            args.push(Value::Text(label));
            args.extend(params.iter().map(OwnedValue::as_value));
            statement.bind(&args)?;
            output.push(statement.next()?.ok_or("empty protocol result")?.int(0)? != 0);
        }
        Ok(Some(output))
    }
}

/// If `expression` is a pure single `Protocol(p)` (or nested single-element `All`),
/// return `Some(p)` so `time_grid` fast paths can accelerate it.
fn single_protocol_expr(expression: &QueryExpr) -> Option<&str> {
    match expression {
        QueryExpr::Protocol(p) => Some(p.as_str()),
        QueryExpr::All(terms) if terms.len() == 1 => single_protocol_expr(&terms[0]),
        _ => None,
    }
}

fn compile_query_expr(
    expression: &QueryExpr,
    values: &mut Vec<OwnedValue>,
    depth: usize,
    already_applied: Option<*const QueryExpr>,
) -> Result<String> {
    if already_applied.is_some_and(|ptr| ptr == (expression as *const QueryExpr)) {
        return Ok("1".into());
    }
    if depth > 16 {
        return Err("filter expression exceeds maximum nesting depth".into());
    }
    match expression {
        QueryExpr::Through { time_ns, packet_id } => {
            let id = packet_id.checked_sub(1).ok_or("a replay position requires a nonzero frame number")?;
            let mut clause = String::from("1");
            push_exact_time_id_cmp(&mut clause, values, Some(*time_ns), i64::try_from(id)?, TimeIdCmp::Le);
            Ok(format!("({clause})"))
        }
        QueryExpr::All(terms) | QueryExpr::Any(terms) => {
            if terms.is_empty() || terms.len() > 128 {
                return Err("filter expression groups must contain 1–128 terms".into());
            }
            let join = if matches!(expression, QueryExpr::All(_)) {
                " AND "
            } else {
                " OR "
            };
            let mut compiled = Vec::with_capacity(terms.len());
            for term in terms {
                compiled.push(compile_query_expr(
                    term,
                    values,
                    depth + 1,
                    already_applied,
                )?);
            }
            Ok(format!("({})", compiled.join(join)))
        }
        QueryExpr::Not(inner) => {
            let compiled = compile_query_expr(inner, values, depth + 1, None)?;
            Ok(format!("(NOT ({compiled}))"))
        }
        QueryExpr::IsNot(inner) => {
            let compiled = compile_query_expr(inner, values, depth + 1, None)?;
            let known = fact_sql::known_predicate(inner, values);
            Ok(format!("(NOT ({compiled}) AND ({known}))"))
        }
        QueryExpr::Missing(field) => Ok(format!("(NOT ({}))", fact_sql::known(*field))),
        QueryExpr::IcmpV4(number) => {
            values.push(OwnedValue::Int(i64::from(*number)));
            Ok("(frames.icmp_v4 IS NOT NULL AND frames.icmp_v4=?)".into())
        }
        QueryExpr::Application { effective, identity } =>
            fact_sql::application(*effective, identity.as_ref(), values),
        QueryExpr::DisplayProcess(name) => fact_sql::display_process(name.as_deref(), values),
        QueryExpr::DisplayHost(address) => fact_sql::display_host(address, values),
        QueryExpr::Group(group) => group.predicate(values).map(|v|format!("COALESCE(({v}),0)")),
        QueryExpr::Flow(key) => fact_sql::flow(key, values),
        QueryExpr::Text(needle) => {
            if needle.len() > 4096 || needle.contains('\0') { return Err("invalid search term".into()); }
            values.push(OwnedValue::Text(needle.to_lowercase()));
            Ok("EXISTS(SELECT 1 FROM frame_text ft WHERE ft.id=frames.id AND instr(lower(frames.protocol) || ' if ' || frames.interface || ' link ' || frames.linktype || ' ' || ft.info, ?) > 0)".into())
        }
        QueryExpr::Protocol(protocol) => {
            let norm = normalize_protocol_filter(protocol)?;
            if is_unrecognized_protocol_label(&norm) {
                Ok("0".into())
            } else {
                values.push(OwnedValue::Text(norm));
                Ok("(frames.protocol=?)".into())
            }
        }
        QueryExpr::ProcessId(pid) => {
            values.push(OwnedValue::Int(i64::from(*pid)));
            Ok(
                "EXISTS(SELECT 1 FROM frame_extra AS fx WHERE fx.id=frames.id AND fx.process_pid=?)"
                    .into(),
            )
        }
        QueryExpr::ProcessName(name) => {
            if name.is_empty() || name.len() > 256 {
                return Err("invalid process name in filter expression".into());
            }
            values.push(OwnedValue::Text(name.clone()));
            Ok(
                "EXISTS(SELECT 1 FROM frame_extra AS fx WHERE fx.id=frames.id AND fx.process_name=?)"
                    .into(),
            )
        }
        QueryExpr::Direction(direction) => {
            values.push(OwnedValue::Int(match direction {
                PacketDirection::Inbound => 1,
                PacketDirection::Outbound => 2,
            }));
            Ok(
                "EXISTS(SELECT 1 FROM frame_extra AS fx WHERE fx.id=frames.id AND fx.direction=?)"
                    .into(),
            )
        }
        QueryExpr::Address { address, side } => {
            if !matches!(address.len(), 4 | 6 | 16) {
                return Err("filter address must be IPv4, IPv6, or MAC".into());
            }
            values.push(OwnedValue::Blob(address.clone()));
            values.push(OwnedValue::Int(*side as i64));
            Ok(
                "EXISTS(SELECT 1 FROM addresses AS a INNER JOIN endpoint_postings AS ep ON ep.addr_id=a.addr_id \
                 WHERE a.address=? AND ep.section=frames.section AND ep.ns=frames.ns AND ep.id=frames.id AND (ep.sides & ?) != 0)"
                    .into(),
            )
        }
        QueryExpr::AddressRange { low, high, side } => {
            if !matches!(low.len(), 4 | 6 | 16) || low.len() != high.len() || low > high {
                return Err("invalid address range in filter expression".into());
            }
            values.push(OwnedValue::Blob(low.clone()));
            values.push(OwnedValue::Blob(high.clone()));
            values.push(OwnedValue::Int(low.len() as i64));
            values.push(OwnedValue::Int(*side as i64));
            Ok(
                "EXISTS(SELECT 1 FROM addresses AS a INNER JOIN endpoint_postings AS ep ON ep.addr_id=a.addr_id \
                 WHERE a.address>=? AND a.address<=? AND length(a.address)=? \
                 AND ep.section=frames.section AND ep.ns=frames.ns AND ep.id=frames.id AND (ep.sides & ?) != 0)"
                    .into(),
            )
        }
        QueryExpr::Port {
            port_start,
            port_end,
            side,
        } => {
            if port_start > port_end {
                return Err("port range start exceeds end".into());
            }
            let s = i64::from(*port_start);
            let e = i64::from(*port_end);
            match side {
                Side::Source => {
                    values.push(OwnedValue::Int(s));
                    values.push(OwnedValue::Int(e));
                    Ok("(frames.src_port IS NOT NULL AND frames.src_port>=? AND frames.src_port<=?)".into())
                }
                Side::Destination => {
                    values.push(OwnedValue::Int(s));
                    values.push(OwnedValue::Int(e));
                    Ok("(frames.dst_port IS NOT NULL AND frames.dst_port>=? AND frames.dst_port<=?)".into())
                }
                Side::Either => {
                    values.push(OwnedValue::Int(s));
                    values.push(OwnedValue::Int(e));
                    values.push(OwnedValue::Int(s));
                    values.push(OwnedValue::Int(e));
                    Ok("((frames.src_port IS NOT NULL AND frames.src_port>=? AND frames.src_port<=?) OR (frames.dst_port IS NOT NULL AND frames.dst_port>=? AND frames.dst_port<=?))".into())
                }
            }
        }
        QueryExpr::CapturedLen { min, max } => {
            if min > max {
                return Err("captured length min exceeds max".into());
            }
            values.push(OwnedValue::Int(i64::from(*min)));
            values.push(OwnedValue::Int(i64::from(*max)));
            Ok("(frames.caplen>=? AND frames.caplen<=?)".into())
        }
        QueryExpr::LinkType(lt) => {
            values.push(OwnedValue::Int(i64::from(*lt)));
            Ok("(frames.linktype=?)".into())
        }
        QueryExpr::Interface(iface) => {
            values.push(OwnedValue::Int(i64::from(*iface)));
            Ok("(frames.interface=?)".into())
        }
        QueryExpr::Truncated(truncated) => {
            if *truncated {
                Ok("(frames.caplen < frames.original_len)".into())
            } else {
                Ok("(frames.caplen >= frames.original_len)".into())
            }
        }
    }
}

#[path="selection.rs"]
pub mod selection;
#[path="lanes.rs"]
pub mod lanes;
#[path="membership.rs"]
pub mod membership;
#[path="review.rs"]
pub mod review;
#[path = "arrival_order.rs"]
mod arrival_order;
#[path = "postings.rs"]
mod postings;
#[path="topology_rollup.rs"]
mod topology_rollup;
#[path="comparison.rs"]
pub mod comparison;
#[path="topology.rs"]
pub mod topology;
#[path="fact_sql.rs"]
mod fact_sql;

impl Snapshot<'_> {
    pub fn interruptible<T>(
        &self,
        cancelled: &std::sync::atomic::AtomicBool,
        run: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        self.db.interruptible(cancelled, run)
    }

    pub fn through_id(&self) -> Option<i64> {
        (self.ceiling >= 0).then_some(self.ceiling)
    }

    pub fn validate_source(&self) -> Result<()> {
        if let Some(recording) = self.recording {
            recording.validate()?;
        }
        Ok(())
    }

    /// A whole cell ending at or before the earliest excluded timestamp cannot
    /// include a later arrival, even when the recording clock goes backwards.
    fn safe_grid_end(&self, to: i64, quantum: i64) -> Result<Option<i64>> {
        if self.ceiling == self.db_ceiling {
            return Ok(floor_grid_bucket(to, quantum));
        }
        let guard = if let Some(ns) = self.grid_guard_ns.get() {
            ns
        } else {
            // Seek by INTEGER PRIMARY KEY. Untimed frames never enter time_grid.
            // With no timed suffix, MAX lies beyond every eligible query end.
            let mut stmt = self.db.prepare(
                "SELECT MIN(ns) FROM frames NOT INDEXED WHERE id > ?1 AND ns != ?2",
            )?;
            stmt.bind(&[Value::Int(self.ceiling), Value::Int(UNTIMED_NS)])?;
            let ns = stmt
                .next()?
                .ok_or("missing timestamp aggregate")?
                .int_or_none(0)
                .unwrap_or(TIMED_MAX_NS);
            self.grid_guard_ns.set(Some(ns));
            ns
        };
        Ok(floor_grid_bucket(to.min(guard), quantum))
    }

    fn fixed_grid(&self, from: i128, to: i128, width: i128) -> Result<Option<FixedGrid>> {
        if !grid_time_range(from, to) || width > i128::from(i64::MAX) {
            return Ok(None);
        }
        let (from, to, width) = (from as i64, to as i64, width as i64);
        let quantum = if width >= 8 * GRID_1S
            || (from.rem_euclid(GRID_1S) == 0 && width.rem_euclid(GRID_1S) == 0)
        {
            GRID_1S
        } else if width >= GRID_100MS {
            GRID_100MS
        } else {
            return Ok(None);
        };
        // Preserve the existing bin-edge queries for the latest snapshot,
        // including a viewport shorter than a single cell.
        if self.ceiling == self.db_ceiling {
            return Ok(Some(FixedGrid { quantum, end: to }));
        }
        Ok(self
            .safe_grid_end(to, quantum)?
            .filter(|&end| from < end)
            .map(|end| FixedGrid { quantum, end }))
    }

    pub fn inventory(&self) -> Result<Inventory> {
        let mut statement = self.db.prepare(
            "SELECT state,format,backend,interface,clock,metadata_origin,stop,failure,truncated,
                    kernel_dropped,application_dropped,filtered FROM source WHERE singleton=1",
        )?;
        let row = statement.next()?.ok_or("missing source")?;
        let source = row
            .text_or_none(2)?
            .map(|backend| -> Result<SourceMetadata> {
                Ok(SourceMetadata {
                    backend,
                    interface: row.text_or_none(3)?,
                    clock: row.text_or_none(4)?,
                })
            })
            .transpose()?;
        let count = |index| {
            row.int_or_none(index)
                .map_or(Knowledge::Unknown, |v| Knowledge::Known(v as u64))
        };
        Ok(Inventory {
            state: row.text_or_none(0)?.ok_or("missing history state")?,
            format: row.text_or_none(1)?.ok_or("missing history format")?,
            frames: (self.ceiling + 1) as u64,
            source,
            metadata_origin: row.text_or_none(5)?,
            stop: row.text_or_none(6)?,
            failure: row.text_or_none(7)?,
            quality: row.int_or_none(8).map(|truncated| Quality {
                truncated: truncated as u64,
                dropped: count(9),
                application_dropped: count(10),
                filtered: count(11),
            }),
        })
    }

    fn resolve_bound_overflow(&self, section: u32, sentinel: i64, want_min: bool) -> Result<i128> {
        let order = if want_min { "ASC" } else { "DESC" };
        let sentinel_be = encode_i128_be(i128::from(sentinel));
        let mut stmt = self.db.prepare(&format!(
            "SELECT COALESCE(fx.ns_overflow, ?) AS exact_ns FROM frames f
             LEFT JOIN frame_extra fx ON fx.id=f.id
             WHERE f.section=? AND f.id<=? AND f.ns=?
             ORDER BY exact_ns {order} LIMIT 1"
        ))?;
        stmt.bind(&[
            Value::Blob(&sentinel_be),
            Value::Int(section.into()),
            Value::Int(self.ceiling),
            Value::Int(sentinel),
        ])?;
        if let Some(row) = stmt.next()? {
            Ok(decode_i128_be(&row.blob(0)?)?)
        } else {
            Ok(i128::from(sentinel))
        }
    }

    fn has_sentinel_timestamps(&self, section: u32) -> Result<bool> {
        let mut stmt = self.db.prepare(
            "SELECT 1 FROM frames INDEXED BY frame_time WHERE section=? AND ns=? AND id<=? LIMIT 1",
        )?;
        for sentinel in [TIMED_MIN_NS, TIMED_MAX_NS] {
            stmt.bind(&[
                Value::Int(section.into()),
                Value::Int(sentinel),
                Value::Int(self.ceiling),
            ])?;
            if stmt.next()?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn sections(&self) -> Result<Vec<(u32, u64, Option<i128>, Option<i128>)>> {
        let mut statement = self.db.prepare(
            "SELECT section,COUNT(*),MIN(ns),MAX(ns) FROM frames INDEXED BY frame_time
             WHERE id<=? GROUP BY section ORDER BY section",
        )?;
        statement.bind(&[Value::Int(self.ceiling)])?;
        let mut raw_sections = Vec::new();
        while let Some(row) = statement.next()? {
            raw_sections.push((
                u32::try_from(row.int(0)?)?,
                u64::try_from(row.int(1)?)?,
                row.int(2)?,
                row.int(3)?,
            ));
        }
        drop(statement);

        let mut sections = Vec::with_capacity(raw_sections.len());
        for (section, count, min_ns, max_ns) in raw_sections {
            let first = if min_ns == UNTIMED_NS {
                None
            } else if min_ns == TIMED_MIN_NS || min_ns == TIMED_MAX_NS {
                Some(self.resolve_bound_overflow(section, min_ns, true)?)
            } else {
                Some(i128::from(min_ns))
            };
            let last = if max_ns == UNTIMED_NS {
                None
            } else if max_ns == TIMED_MIN_NS || max_ns == TIMED_MAX_NS {
                Some(self.resolve_bound_overflow(section, max_ns, false)?)
            } else {
                Some(i128::from(max_ns))
            };
            sections.push((section, count, first, last));
        }
        Ok(sections)
    }

    pub fn has_process_or_direction(&self) -> Result<bool> {
        let mut statement = self.db.prepare(
            "SELECT 1 FROM frame_extra WHERE id<=? AND (direction IS NOT NULL
             OR process_pid IS NOT NULL OR process_name IS NOT NULL
             OR effective_pid IS NOT NULL OR effective_name IS NOT NULL) LIMIT 1",
        )?;
        statement.bind(&[Value::Int(self.ceiling)])?;
        Ok(statement.next()?.is_some())
    }

    pub fn time_bounds(&self, section: u32) -> Result<Option<(i128, i128)>> {
        let mut statement = self.db.prepare(
            "SELECT ns FROM frames INDEXED BY frame_time WHERE section=? AND id<=? AND ns>?
             ORDER BY ns ASC LIMIT 1",
        )?;
        statement.bind(&[
            Value::Int(section.into()),
            Value::Int(self.ceiling),
            Value::Int(UNTIMED_NS),
        ])?;
        let Some(row) = statement.next()? else {
            return Ok(None);
        };
        let min_ns = row.int(0)?;
        drop(statement);

        let mut statement = self.db.prepare(
            "SELECT ns FROM frames INDEXED BY frame_time WHERE section=? AND id<=? AND ns>?
             ORDER BY ns DESC LIMIT 1",
        )?;
        statement.bind(&[
            Value::Int(section.into()),
            Value::Int(self.ceiling),
            Value::Int(UNTIMED_NS),
        ])?;
        let max_ns = statement
            .next()?
            .ok_or("missing upper time bound")?
            .int(0)?;
        drop(statement);

        let from = if min_ns == TIMED_MIN_NS || min_ns == TIMED_MAX_NS {
            self.resolve_bound_overflow(section, min_ns, true)?
        } else {
            i128::from(min_ns)
        };
        let to = if max_ns == TIMED_MIN_NS || max_ns == TIMED_MAX_NS {
            self.resolve_bound_overflow(section, max_ns, false)?
        } else {
            i128::from(max_ns)
        };
        Ok(Some((from, to)))
    }

    pub fn aggregate(&self, scope: Scope, filter: Filter<'_>, width: usize) -> Result<Vec<Bucket>> {
        self.aggregate_with_filter(QueryFilter::Basic(filter), scope, width)
    }

    pub fn aggregate_expression(
        &self,
        scope: Scope,
        expression: &QueryExpr,
        width: usize,
    ) -> Result<Vec<Bucket>> {
        self.aggregate_with_filter(QueryFilter::Expression(expression), scope, width)
    }

    fn aggregate_with_filter(
        &self,
        filter: QueryFilter<'_>,
        scope: Scope,
        width: usize,
    ) -> Result<Vec<Bucket>> {
        if !(1..=MAX_BUCKETS).contains(&width) {
            return Err("bucket count must be between 1 and 256".into());
        }
        let mut result = Vec::with_capacity(width);
        match scope {
            Scope::Untimed { section } if width == 1 => {
                result.push(self.count_bucket(Criteria::query(
                    self.db,
                    filter,
                    section,
                    self.ceiling,
                    TimeConstraint::Untimed,
                )?)?);
            }
            Scope::Untimed { .. } => return Err("untimed queries use one bucket".into()),
            Scope::Timed { section, from, to } => {
                let span = to
                    .checked_sub(from)
                    .filter(|span| *span > 0)
                    .ok_or("invalid half-open range")?;
                let n = width as i128;
                let boundary = |i| from + (span / n) * i + ((span % n) * i) / n;
                let grid_proto = self.extract_grid_protocol(filter)?;
                let mut from_bucket = from;
                for index in 1..=n {
                    let to_bucket = boundary(index);
                    let mut bucket = if from_bucket == to_bucket {
                        Bucket {
                            frames: 0,
                            captured_bytes: 0,
                            start_ns: None,
                            end_ns: None,
                        }
                    } else if let Some(ref proto_opt) = grid_proto {
                        if grid_time_range(from_bucket, to_bucket) {
                            self.grid_count(
                                section,
                                from_bucket as i64,
                                to_bucket as i64,
                                proto_opt.as_deref(),
                            )?
                        } else {
                            self.count_bucket(Criteria::query(
                                self.db,
                                filter,
                                section,
                                self.ceiling,
                                TimeConstraint::Timed {
                                    from: from_bucket,
                                    to: to_bucket,
                                },
                            )?)?
                        }
                    } else {
                        self.count_bucket(Criteria::query(
                            self.db,
                            filter,
                            section,
                            self.ceiling,
                            TimeConstraint::Timed {
                                from: from_bucket,
                                to: to_bucket,
                            },
                        )?)?
                    };
                    bucket.start_ns = Some(from_bucket);
                    bucket.end_ns = Some(to_bucket);
                    result.push(bucket);
                    from_bucket = to_bucket;
                }
            }
        }
        Ok(result)
    }

    /// Returns `Ok(Some(None))` for unfiltered, `Ok(Some(Some(norm_proto)))` for
    /// single-protocol queries eligible for `time_grid`, or `Ok(None)` otherwise.
    fn extract_grid_protocol(&self, filter: QueryFilter<'_>) -> Result<Option<Option<String>>> {
        match filter {
            QueryFilter::Basic(Filter {
                protocol: None,
                endpoint: None,
            }) => Ok(Some(None)),
            QueryFilter::Basic(Filter {
                protocol: Some(p),
                endpoint: None,
            }) => Ok(Some(Some(normalize_protocol_filter(p)?))),
            QueryFilter::Expression(expr) => {
                if let Some(p) = single_protocol_expr(expr) {
                    let norm = normalize_protocol_filter(p)?;
                    if is_unrecognized_protocol_label(&norm) {
                        Ok(None)
                    } else {
                        Ok(Some(Some(norm)))
                    }
                } else {
                    Ok(None)
                }
            }
            _ => Ok(None),
        }
    }

    fn grid_count(
        &self,
        section: u32,
        from: i64,
        to: i64,
        protocol: Option<&str>,
    ) -> Result<Bucket> {
        let span = i128::from(to) - i128::from(from);
        if span <= 0 {
            return Ok(Bucket {
                frames: 0,
                captured_bytes: 0,
                start_ns: None,
                end_ns: None,
            });
        }
        let quantum = if span >= 2 * i128::from(GRID_1S) {
            GRID_1S
        } else {
            GRID_100MS
        };
        let full_from = ceil_grid_bucket(from, quantum);
        let full_to = self.safe_grid_end(to, quantum)?;
        let (Some(full_from), Some(full_to)) = (full_from, full_to) else {
            return self.raw_count_bucket(section, from, to, protocol);
        };
        if full_from >= full_to {
            return self.raw_count_bucket(section, from, to, protocol);
        }
        let mut result = if let Some(proto) = protocol {
            let mut stmt = self.db.prepare(
                "SELECT COALESCE(SUM(frames),0), COALESCE(SUM(captured_bytes),0)
                 FROM time_grid
                 WHERE section=? AND quantum=? AND bucket_ns>=? AND bucket_ns<? AND protocol=?",
            )?;
            stmt.bind(&[
                Value::Int(section.into()),
                Value::Int(quantum),
                Value::Int(full_from),
                Value::Int(full_to),
                Value::Text(proto),
            ])?;
            let row = stmt.next()?.ok_or("grid aggregate returned no row")?;
            Bucket {
                frames: u64::try_from(row.int(0)?)?,
                captured_bytes: u64::try_from(row.int(1)?)?,
                start_ns: None,
                end_ns: None,
            }
        } else {
            let mut stmt = self.db.prepare(
                "SELECT COALESCE(SUM(frames),0), COALESCE(SUM(captured_bytes),0)
                 FROM time_grid
                 WHERE section=? AND quantum=? AND bucket_ns>=? AND bucket_ns<?",
            )?;
            stmt.bind(&[
                Value::Int(section.into()),
                Value::Int(quantum),
                Value::Int(full_from),
                Value::Int(full_to),
            ])?;
            let row = stmt.next()?.ok_or("grid aggregate returned no row")?;
            Bucket {
                frames: u64::try_from(row.int(0)?)?,
                captured_bytes: u64::try_from(row.int(1)?)?,
                start_ns: None,
                end_ns: None,
            }
        };
        if from < full_from {
            let edge = self.raw_count_bucket(section, from, full_from, protocol)?;
            result = add_buckets(result, edge)?;
        }
        if full_to < to {
            let edge = self.raw_count_bucket(section, full_to, to, protocol)?;
            result = add_buckets(result, edge)?;
        }
        Ok(result)
    }

    fn raw_count_bucket(
        &self,
        section: u32,
        from: i64,
        to: i64,
        protocol: Option<&str>,
    ) -> Result<Bucket> {
        let mut stmt = if protocol.is_some() {
            self.db.prepare(
                "SELECT COUNT(*), COALESCE(SUM(caplen),0) FROM frames INDEXED BY frame_protocol
                 WHERE section=? AND protocol=? AND ns>=? AND ns<? AND id<=?",
            )?
        } else {
            self.db.prepare(
                "SELECT COUNT(*), COALESCE(SUM(caplen),0) FROM frames INDEXED BY frame_time
                 WHERE section=? AND ns>=? AND ns<? AND id<=?",
            )?
        };
        if let Some(proto) = protocol {
            stmt.bind(&[
                Value::Int(section.into()),
                Value::Text(proto),
                Value::Int(from),
                Value::Int(to),
                Value::Int(self.ceiling),
            ])?;
        } else {
            stmt.bind(&[
                Value::Int(section.into()),
                Value::Int(from),
                Value::Int(to),
                Value::Int(self.ceiling),
            ])?;
        }
        let row = stmt.next()?.ok_or("aggregate returned no row")?;
        Ok(Bucket {
            frames: u64::try_from(row.int(0)?)?,
            captured_bytes: u64::try_from(row.int(1)?)?,
            start_ns: None,
            end_ns: None,
        })
    }

    pub fn fixed_protocol_buckets(
        &self,
        section: u32,
        from: i128,
        to: i128,
        width: i128,
        protocol: Option<&str>,
        cancelled: impl Fn() -> bool,
    ) -> Result<Vec<crate::workbench::ProtocolBin>> {
        let span = to
            .checked_sub(from)
            .filter(|n| *n > 0)
            .ok_or("invalid half-open range")?;
        if width <= 0 || (span - 1) / width >= 256 {
            return Err("fixed bucket width exceeds the viewport budget".into());
        }
        let norm_proto = protocol.map(normalize_protocol_filter).transpose()?;
        if cancelled() {
            return Err("视窗查询已取消".into());
        }

        let num_bins = (((span - 1) / width) + 1) as usize;

        if let Some(grid) = self.fixed_grid(from, to, width)? {
            return self.fixed_protocol_buckets_grid(
                section,
                from as i64,
                to as i64,
                width as i64,
                num_bins,
                grid,
                norm_proto.as_deref(),
                &cancelled,
            );
        }

        // Single-SQL fallback on `frames` (zero 256-iteration prepare/execute loops!).
        if from > i128::from(TIMED_MIN_NS)
            && to < i128::from(TIMED_MAX_NS)
            && i64::try_from(span).is_ok()
            && i64::try_from(width).is_ok()
        {
            return self.fixed_protocol_buckets_single_sql_basic(
                section,
                from as i64,
                to as i64,
                width as i64,
                num_bins,
                norm_proto.as_deref(),
                &cancelled,
            );
        }

        // Extreme i128 range fallback.
        let mut result = Vec::new();
        let mut start = from;
        while start < to {
            if cancelled() {
                return Err("视窗查询已取消".into());
            }
            let end = start.saturating_add(width).min(to);
            let criteria = Criteria::basic(
                self.db,
                Filter {
                    protocol: norm_proto.as_deref(),
                    endpoint: None,
                },
                section,
                self.ceiling,
                TimeConstraint::Timed {
                    from: start,
                    to: end,
                },
            )?;
            let mut query = criteria.prepare(
                self.db,
                "frames.protocol, COUNT(*), SUM(frames.original_len)",
                "GROUP BY frames.protocol LIMIT 65",
            )?;
            let binds = criteria.bind_values();
            query.bind(&binds)?;
            let mut counts = BTreeMap::new();
            let mut wire_bytes=BTreeMap::new();
            while let Some(row) = query.next()? {
                let p = row.text_or_none(0)?.ok_or("protocol is unknown")?;
                wire_bytes.insert(p.clone(),u64::try_from(row.int(2)?)?);
                counts.insert(p, u64::try_from(row.int(1)?)?);
            }
            if counts.len() > 64 {
                return Err("too many decoded protocols for the viewport".into());
            }
            if !counts.is_empty() {
                result.push(crate::workbench::ProtocolBin {
                    wire_bytes,
                    start_ns: start,
                    counts,
                });
            }
            start = end;
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn fixed_protocol_buckets_grid(
        &self,
        section: u32,
        from: i64,
        to: i64,
        width: i64,
        num_bins: usize,
        grid: FixedGrid,
        protocol: Option<&str>,
        cancelled: &impl Fn() -> bool,
    ) -> Result<Vec<crate::workbench::ProtocolBin>> {
        let mut bins = vec![(BTreeMap::<String, u64>::new(), BTreeMap::<String, u64>::new()); num_bins];

        // Only whole, prefix-safe cells. Each bin's remainder is read by ID below.
        let FixedGrid { quantum, end } = grid;
        let mut grid_stmt = if protocol.is_some() {
            self.db.prepare(
                "SELECT bucket_ns, protocol, frames, wire_bytes FROM time_grid
                 WHERE section=? AND quantum=? AND bucket_ns>=? AND bucket_ns<? AND protocol=?",
            )?
        } else {
            self.db.prepare(
                "SELECT bucket_ns, protocol, frames, wire_bytes FROM time_grid
                 WHERE section=? AND quantum=? AND bucket_ns>=? AND bucket_ns<?",
            )?
        };
        if let Some(proto) = protocol {
            grid_stmt.bind(&[
                Value::Int(section.into()),
                Value::Int(quantum),
                Value::Int(from),
                Value::Int(end),
                Value::Text(proto),
            ])?;
        } else {
            grid_stmt.bind(&[
                Value::Int(section.into()),
                Value::Int(quantum),
                Value::Int(from),
                Value::Int(end),
            ])?;
        }
        while let Some(row) = grid_stmt.next()? {
            let bucket_ns = row.int(0)?;
            let idx = ((i128::from(bucket_ns) - i128::from(from)) / i128::from(width)) as usize;
            if idx >= num_bins {
                continue;
            }
            let bin_start = i128::from(from) + (idx as i128) * i128::from(width);
            let bin_end = (bin_start + i128::from(width)).min(i128::from(to));
            // Only accept grid cells strictly contained within this bin.
            if i128::from(bucket_ns) >= bin_start
                && i128::from(bucket_ns) + i128::from(quantum) <= bin_end
            {
                let proto_name = row.text_or_none(1)?.ok_or("protocol is unknown")?;
                let count = u64::try_from(row.int(2)?)?;
                if count > 0 {
                    *bins[idx].1.entry(proto_name.clone()).or_default() +=
                        u64::try_from(row.int(3)?)?;
                    *bins[idx].0.entry(proto_name).or_default() += count;
                }
            }
        }
        drop(grid_stmt);

        // Reuse one statement for bin edges and any tail beyond the safe grid.
        let mut edge_stmt = if protocol.is_some() {
            self.db.prepare(
                "SELECT protocol, COUNT(*), SUM(frames.original_len) FROM frames INDEXED BY frame_protocol
                 WHERE section=? AND protocol=? AND ns>=? AND ns<? AND id<=?
                 GROUP BY protocol",
            )?
        } else {
            self.db.prepare(
                "SELECT protocol, COUNT(*), SUM(frames.original_len) FROM frames INDEXED BY frame_time
                 WHERE section=? AND ns>=? AND ns<? AND id<=?
                 GROUP BY protocol",
            )?
        };

        let mut query_edge = |bin_idx: usize, edge_start: i64, edge_end: i64| -> Result<()> {
            if edge_start >= edge_end {
                return Ok(());
            }
            if let Some(proto) = protocol {
                edge_stmt.bind(&[
                    Value::Int(section.into()),
                    Value::Text(proto),
                    Value::Int(edge_start),
                    Value::Int(edge_end),
                    Value::Int(self.ceiling),
                ])?;
            } else {
                edge_stmt.bind(&[
                    Value::Int(section.into()),
                    Value::Int(edge_start),
                    Value::Int(edge_end),
                    Value::Int(self.ceiling),
                ])?;
            }
            while let Some(row) = edge_stmt.next()? {
                let p = row.text_or_none(0)?.ok_or("protocol is unknown")?;
                let c = u64::try_from(row.int(1)?)?;
                if c > 0 {
                    *bins[bin_idx].1.entry(p.clone()).or_default() += u64::try_from(row.int(2)?)?;
                    *bins[bin_idx].0.entry(p).or_default() += c;
                }
            }
            Ok(())
        };

        for idx in 0..num_bins {
            if cancelled() {
                return Err("视窗查询已取消".into());
            }
            let bin_start = (i128::from(from) + (idx as i128) * i128::from(width)) as i64;
            let bin_end = (i128::from(bin_start) + i128::from(width)).min(i128::from(to)) as i64;
            let full_from = ceil_grid_bucket(bin_start, quantum);
            let full_to = floor_grid_bucket(bin_end.min(end), quantum);
            match (full_from, full_to) {
                (Some(ff), Some(ft)) if ff < ft => {
                    query_edge(idx, bin_start, ff)?;
                    query_edge(idx, ft, bin_end)?;
                }
                _ => {
                    query_edge(idx, bin_start, bin_end)?;
                }
            }
        }

        let mut result = Vec::new();
        for (idx, (counts,wire_bytes)) in bins.into_iter().enumerate() {
            if counts.len() > 64 {
                return Err("too many decoded protocols for the viewport".into());
            }
            if !counts.is_empty() {
                result.push(crate::workbench::ProtocolBin {
                    wire_bytes,
                    start_ns: i128::from(from) + (idx as i128) * i128::from(width),
                    counts,
                });
            }
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn fixed_protocol_buckets_single_sql_basic(
        &self,
        section: u32,
        from: i64,
        to: i64,
        width: i64,
        num_bins: usize,
        protocol: Option<&str>,
        cancelled: &impl Fn() -> bool,
    ) -> Result<Vec<crate::workbench::ProtocolBin>> {
        let mut stmt = if protocol.is_some() {
            self.db.prepare(
                "SELECT ((ns - ?) / ?) AS bin_idx, protocol, COUNT(*), SUM(frames.original_len)
                 FROM frames INDEXED BY frame_protocol
                 WHERE section=? AND protocol=? AND ns>=? AND ns<? AND id<=?
                 GROUP BY bin_idx, protocol
                 ORDER BY bin_idx",
            )?
        } else {
            // `frame_time(section, ns, id, protocol, caplen, original_len)` is a
            // covering time-ordered index for unfiltered zoomed windows.
            self.db.prepare(
                "SELECT ((ns - ?) / ?) AS bin_idx, protocol, COUNT(*), SUM(frames.original_len)
                 FROM frames INDEXED BY frame_time
                 WHERE section=? AND ns>=? AND ns<? AND id<=?
                 GROUP BY bin_idx, protocol
                 ORDER BY bin_idx",
            )?
        };
        if let Some(proto) = protocol {
            stmt.bind(&[
                Value::Int(from),
                Value::Int(width),
                Value::Int(section.into()),
                Value::Text(proto),
                Value::Int(from),
                Value::Int(to),
                Value::Int(self.ceiling),
            ])?;
        } else {
            stmt.bind(&[
                Value::Int(from),
                Value::Int(width),
                Value::Int(section.into()),
                Value::Int(from),
                Value::Int(to),
                Value::Int(self.ceiling),
            ])?;
        }
        collect_grouped_protocol_bins(
            stmt,
            i128::from(from),
            i128::from(width),
            num_bins,
            cancelled,
        )
    }

    pub(crate) fn fixed_protocol_buckets_expression(
        &self,
        section: u32,
        from: i128,
        to: i128,
        width: i128,
        expression: &QueryExpr,
        cancelled: impl Fn() -> bool,
    ) -> Result<Vec<crate::workbench::ProtocolBin>> {
        let span = to
            .checked_sub(from)
            .filter(|n| *n > 0)
            .ok_or("invalid half-open range")?;
        if width <= 0 || (span - 1) / width >= 256 {
            return Err("fixed bucket width exceeds the viewport budget".into());
        }
        if cancelled() {
            return Err("视窗查询已取消".into());
        }

        // Fast path: pure single-protocol expression uses `time_grid`!
        if let Some(p) = single_protocol_expr(expression) {
            let norm = normalize_protocol_filter(p)?;
            if is_unrecognized_protocol_label(&norm) {
                return Ok(Vec::new());
            }
            return self.fixed_protocol_buckets(section, from, to, width, Some(&norm), cancelled);
        }

        let num_bins = (((span - 1) / width) + 1) as usize;

        // Single-SQL GROUP BY query for arbitrary QueryExpr!
        if from > i128::from(TIMED_MIN_NS)
            && to < i128::from(TIMED_MAX_NS)
            && i64::try_from(span).is_ok()
            && i64::try_from(width).is_ok()
        {
            let criteria = Criteria::expression(
                self.db,
                expression,
                section,
                self.ceiling,
                TimeConstraint::Timed { from, to },
            )?;
            if criteria.empty_short_circuit {
                return Ok(Vec::new());
            }
            let sql = format!(
                "SELECT ((frames.ns - ?) / ?) AS bin_idx, frames.protocol, COUNT(*), SUM(frames.original_len) \
                 FROM {} WHERE {} GROUP BY bin_idx, frames.protocol ORDER BY bin_idx",
                criteria.table, criteria.clause
            );
            let mut stmt = self.db.prepare(&sql)?;
            let mut binds = Vec::with_capacity(criteria.values.len() + 2);
            binds.push(Value::Int(from as i64));
            binds.push(Value::Int(width as i64));
            binds.extend(criteria.bind_values());
            stmt.bind(&binds)?;
            return collect_grouped_protocol_bins(stmt, from, width, num_bins, &cancelled);
        }

        // Extreme i128 fallback.
        let mut result = Vec::new();
        let mut start = from;
        while start < to {
            if cancelled() {
                return Err("视窗查询已取消".into());
            }
            let end = start.saturating_add(width).min(to);
            let criteria = Criteria::expression(
                self.db,
                expression,
                section,
                self.ceiling,
                TimeConstraint::Timed {
                    from: start,
                    to: end,
                },
            )?;
            if !criteria.empty_short_circuit {
                let mut query = criteria.prepare(
                    self.db,
                    "frames.protocol, COUNT(*), SUM(frames.original_len)",
                    "GROUP BY frames.protocol LIMIT 65",
                )?;
                let binds = criteria.bind_values();
                query.bind(&binds)?;
                let mut counts = BTreeMap::new();
            let mut wire_bytes=BTreeMap::new();
                while let Some(row) = query.next()? {
                    let protocol = row.text_or_none(0)?.ok_or("protocol is unknown")?;
                    wire_bytes.insert(protocol.clone(),u64::try_from(row.int(2)?)?);
                counts.insert(protocol, u64::try_from(row.int(1)?)?);
                }
                if counts.len() > 64 {
                    return Err("too many decoded protocols for the viewport".into());
                }
                if !counts.is_empty() {
                    result.push(crate::workbench::ProtocolBin {
                    wire_bytes,
                        start_ns: start,
                        counts,
                    });
                }
            }
            start = end;
        }
        Ok(result)
    }

    pub(crate) fn protocol_facets(
        &self,
        section: u32,
        from: i128,
        to: i128,
        filter: QueryFilter<'_>,
    ) -> Result<Vec<(String, u64, u64)>> {
        if from >= to {
            return Err("invalid half-open range".into());
        }
        // Fast path via `time_grid` for unfiltered / single-protocol queries!
        if let Some(proto_opt) = self.extract_grid_protocol(filter)? {
            if grid_time_range(from, to) {
                return self.protocol_facets_grid(
                    section,
                    from as i64,
                    to as i64,
                    proto_opt.as_deref(),
                );
            }
        }

        let criteria = Criteria::query(
            self.db,
            filter,
            section,
            self.ceiling,
            TimeConstraint::Timed { from, to },
        )?;
        if criteria.empty_short_circuit {
            return Ok(Vec::new());
        }
        let mut stmt = criteria.prepare(
            self.db,
            "frames.protocol, COUNT(*), COALESCE(SUM(frames.caplen),0)",
            "GROUP BY frames.protocol",
        )?;
        let binds = criteria.bind_values();
        stmt.bind(&binds)?;
        let mut facets = Vec::new();
        while let Some(row) = stmt.next()? {
            let protocol = row.text_or_none(0)?.ok_or("protocol is unknown")?;
            let count = u64::try_from(row.int(1)?)?;
            let bytes = u64::try_from(row.int(2)?)?;
            facets.push((protocol, count, bytes));
        }
        facets.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        Ok(facets)
    }

    fn protocol_facets_grid(
        &self,
        section: u32,
        from: i64,
        to: i64,
        protocol: Option<&str>,
    ) -> Result<Vec<(String, u64, u64)>> {
        let span = i128::from(to) - i128::from(from);
        let quantum = if span >= 2 * i128::from(GRID_1S) {
            GRID_1S
        } else {
            GRID_100MS
        };
        let full_from = ceil_grid_bucket(from, quantum);
        let full_to = self.safe_grid_end(to, quantum)?;
        let mut map: BTreeMap<String, (u64, u64)> = BTreeMap::new();

        let add_edge = |map: &mut BTreeMap<String, (u64, u64)>,
                        edge_start: i64,
                        edge_end: i64|
         -> Result<()> {
            if edge_start >= edge_end {
                return Ok(());
            }
            let mut stmt = if protocol.is_some() {
                self.db.prepare(
                    "SELECT protocol, COUNT(*), COALESCE(SUM(caplen),0)
                         FROM frames INDEXED BY frame_protocol
                         WHERE section=? AND protocol=? AND ns>=? AND ns<? AND id<=?
                         GROUP BY protocol",
                )?
            } else {
                self.db.prepare(
                    "SELECT protocol, COUNT(*), COALESCE(SUM(caplen),0)
                         FROM frames INDEXED BY frame_time
                         WHERE section=? AND ns>=? AND ns<? AND id<=?
                         GROUP BY protocol",
                )?
            };
            if let Some(proto) = protocol {
                stmt.bind(&[
                    Value::Int(section.into()),
                    Value::Text(proto),
                    Value::Int(edge_start),
                    Value::Int(edge_end),
                    Value::Int(self.ceiling),
                ])?;
            } else {
                stmt.bind(&[
                    Value::Int(section.into()),
                    Value::Int(edge_start),
                    Value::Int(edge_end),
                    Value::Int(self.ceiling),
                ])?;
            }
            while let Some(row) = stmt.next()? {
                let p = row.text_or_none(0)?.ok_or("protocol is unknown")?;
                let c = u64::try_from(row.int(1)?)?;
                let b = u64::try_from(row.int(2)?)?;
                let entry = map.entry(p).or_insert((0, 0));
                entry.0 += c;
                entry.1 += b;
            }
            Ok(())
        };

        match (full_from, full_to) {
            (Some(ff), Some(ft)) if ff < ft => {
                let mut stmt = if protocol.is_some() {
                    self.db.prepare(
                        "SELECT protocol, SUM(frames), SUM(captured_bytes)
                         FROM time_grid
                         WHERE section=? AND quantum=? AND bucket_ns>=? AND bucket_ns<? AND protocol=?
                         GROUP BY protocol",
                    )?
                } else {
                    self.db.prepare(
                        "SELECT protocol, SUM(frames), SUM(captured_bytes)
                         FROM time_grid
                         WHERE section=? AND quantum=? AND bucket_ns>=? AND bucket_ns<?
                         GROUP BY protocol",
                    )?
                };
                if let Some(proto) = protocol {
                    stmt.bind(&[
                        Value::Int(section.into()),
                        Value::Int(quantum),
                        Value::Int(ff),
                        Value::Int(ft),
                        Value::Text(proto),
                    ])?;
                } else {
                    stmt.bind(&[
                        Value::Int(section.into()),
                        Value::Int(quantum),
                        Value::Int(ff),
                        Value::Int(ft),
                    ])?;
                }
                while let Some(row) = stmt.next()? {
                    let p = row.text_or_none(0)?.ok_or("protocol is unknown")?;
                    let c = u64::try_from(row.int(1)?)?;
                    let b = u64::try_from(row.int(2)?)?;
                    let entry = map.entry(p).or_insert((0, 0));
                    entry.0 += c;
                    entry.1 += b;
                }
                drop(stmt);
                add_edge(&mut map, from, ff)?;
                add_edge(&mut map, ft, to)?;
            }
            _ => {
                add_edge(&mut map, from, to)?;
            }
        }

        let mut facets: Vec<_> = map.into_iter().map(|(p, (c, b))| (p, c, b)).collect();
        facets.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        Ok(facets)
    }

    pub(crate) fn count_range(
        &self,
        section: u32,
        start: i128,
        end: i128,
        filter: QueryFilter<'_>,
        through: Option<(i128, i64)>,
    ) -> Result<u64> {
        if start >= end {
            return Err("invalid half-open range".into());
        }
        // Fast path via `time_grid` when `through` is absent and filter is eligible!
        if through.is_none() {
            if let Some(proto_opt) = self.extract_grid_protocol(filter)? {
                if grid_time_range(start, end) {
                    return Ok(self
                        .grid_count(section, start as i64, end as i64, proto_opt.as_deref())?
                        .frames);
                }
            }
        }

        let mut criteria = Criteria::query(
            self.db,
            filter,
            section,
            self.ceiling,
            TimeConstraint::Timed {
                from: start,
                to: end,
            },
        )?;
        if criteria.empty_short_circuit {
            return Ok(0);
        }
        if let Some((through_time, id)) = through {
            push_exact_time_id_cmp(
                &mut criteria.clause,
                &mut criteria.values,
                Some(through_time),
                id,
                TimeIdCmp::Le,
            );
        }
        let mut query = criteria.prepare(self.db, "COUNT(*)", "")?;
        let binds = criteria.bind_values();
        query.bind(&binds)?;
        Ok(u64::try_from(
            query.next()?.ok_or("range count returned no row")?.int(0)?,
        )?)
    }

    fn count_bucket(&self, criteria: Criteria) -> Result<Bucket> {
        if criteria.empty_short_circuit {
            return Ok(Bucket {
                frames: 0,
                captured_bytes: 0,
                start_ns: None,
                end_ns: None,
            });
        }
        let mut statement =
            criteria.prepare(self.db, "COUNT(*), COALESCE(SUM(frames.caplen),0)", "")?;
        let binds = criteria.bind_values();
        statement.bind(&binds)?;
        let row = statement.next()?.ok_or("aggregate returned no row")?;
        Ok(Bucket {
            frames: u64::try_from(row.int(0)?)?,
            captured_bytes: u64::try_from(row.int(1)?)?,
            start_ns: None,
            end_ns: None,
        })
    }

    pub fn page(
        &self,
        scope: Scope,
        filter: Filter<'_>,
        order: Order,
        cursor: Option<Cursor>,
    ) -> Result<Page> {
        self.page_with_filter(scope, QueryFilter::Basic(filter), order, cursor)
    }

    pub fn page_expression(
        &self,
        scope: Scope,
        expression: &QueryExpr,
        order: Order,
        cursor: Option<Cursor>,
    ) -> Result<Page> {
        self.page_with_filter(scope, QueryFilter::Expression(expression), order, cursor)
    }

    pub(crate) fn page_with_filter(
        &self,
        scope: Scope,
        filter: QueryFilter<'_>,
        order: Order,
        cursor: Option<Cursor>,
    ) -> Result<Page> {
        let (section, time_constraint) = match scope {
            Scope::Untimed { section } => (section, TimeConstraint::Untimed),
            Scope::Timed { section, from, to } if from < to => {
                (section, TimeConstraint::Timed { from, to })
            }
            _ => return Err("invalid half-open range".into()),
        };

        let mut criteria =
            Criteria::query(self.db, filter, section, self.ceiling, time_constraint)?;
        if criteria.empty_short_circuit {
            return Ok(Page {
                rows: Vec::new(),
                next: None,
            });
        }

        if let Some(cursor) = cursor {
            match order {
                Order::Time => {
                    push_exact_time_id_cmp(
                        &mut criteria.clause,
                        &mut criteria.values,
                        cursor.time,
                        cursor.id,
                        TimeIdCmp::Gt,
                    );
                }
                Order::LatestTime => {
                    push_exact_time_id_cmp(
                        &mut criteria.clause,
                        &mut criteria.values,
                        cursor.time,
                        cursor.id,
                        TimeIdCmp::Lt,
                    );
                }
                Order::Arrival => {
                    criteria.clause.push_str(" AND frames.id>?");
                    criteria.values.push(OwnedValue::Int(cursor.id));
                }
                Order::Newest => {
                    criteria.clause.push_str(" AND frames.id<?");
                    criteria.values.push(OwnedValue::Int(cursor.id));
                }
            }
        }

        // A stable clock lets the existing (section, [protocol,] ns, id)
        // index seek directly to an old window. Never infer this from just the
        // first/last frame. Keep the original cursor by ID even for tied times.
        let order = if matches!(scope, Scope::Timed { .. })
            && matches!(order, Order::Arrival | Order::Newest)
            && criteria.table.starts_with("frames")
            && arrival_order::ordered(self.db, section)?
        {
            let newest = matches!(order, Order::Newest);
            if let Some(cursor) = cursor {
                if let Some(ns) = arrival_order::cursor_time(self.db, section, cursor.id)? {
                    criteria.clause.push_str(if newest { " AND frames.ns<=?" } else { " AND frames.ns>=?" });
                    criteria.values.push(OwnedValue::Int(ns));
                }
            }
            if newest { Order::LatestTime } else { Order::Time }
        } else {
            order
        };

        let needs_exact_time_order = matches!(order, Order::Time | Order::LatestTime)
            && matches!(
                scope,
                Scope::Timed { from, to, .. }
                    if from <= i128::from(TIMED_MIN_NS) || to >= i128::from(TIMED_MAX_NS)
            )
            && self.has_sentinel_timestamps(section)?;

        let exact_order_sql;
        let order_sql = match order {
            Order::Time if needs_exact_time_order => {
                exact_order_sql = exact_time_order_sql(false, PAGE_ROWS + 1);
                exact_order_sql.as_str()
            }
            Order::LatestTime if needs_exact_time_order => {
                exact_order_sql = exact_time_order_sql(true, PAGE_ROWS + 1);
                exact_order_sql.as_str()
            }
            Order::Time => "ORDER BY frames.ns ASC, frames.id ASC LIMIT 65",
            Order::LatestTime => "ORDER BY frames.ns DESC, frames.id DESC LIMIT 65",
            Order::Arrival => "ORDER BY frames.id ASC LIMIT 65",
            Order::Newest => "ORDER BY frames.id DESC LIMIT 65",
        };

        // The protocol/time index cannot stream ORDER BY id. Sorting millions
        // of rows just to obtain 64 results also happens for a one-tag expression.
        // Probe a bounded, contiguous slice of the *arrival* keyspace instead.
        // If it is sparse, query only the disjoint remainder through the original
        // plan. A missing 65th match is never treated as EOF based on the probe.
        // In particular this does not assume timestamps are monotone, or that
        // the selected section is the only one in the file.
        const PROBE_IDS: i64 = 4096;
        let mut raw_rows = Vec::with_capacity(PAGE_ROWS);
        let mut load = |criteria: &Criteria| -> Result<bool> {
            let mut statement = criteria.prepare(self.db, RawFrameMeta::COLUMNS, order_sql)?;
            statement.bind(&criteria.bind_values())?;
            while let Some(row) = statement.next()? {
                if raw_rows.len() == PAGE_ROWS {
                    return Ok(true);
                }
                raw_rows.push(RawFrameMeta::from_row(&row)?);
            }
            Ok(false)
        };
        let probe = match order {
            Order::Newest if criteria.table.starts_with("frames") => {
                let high = cursor.map_or(self.ceiling,|c|self.ceiling.min(c.id.saturating_sub(1)));
                let lo = high.saturating_sub(PROBE_IDS-1).max(0);
                Some((" AND frames.id>=?", " AND frames.id<?", lo, lo>0))
            }
            Order::Arrival if criteria.table.starts_with("frames") => {
                let low = cursor.map_or(0,|c|c.id.saturating_add(1).max(0));
                let hi = low.saturating_add(PROBE_IDS-1).min(self.ceiling);
                Some((" AND frames.id<=?", " AND frames.id>?", hi, hi<self.ceiling))
            }
            _=>None,
        };
        let has_more = if let Some((head,tail,bound,has_tail))=probe {
            let table = std::mem::replace(&mut criteria.table,"frames NOT INDEXED".into());
            let base=criteria.clause.len();
            criteria.values.push(OwnedValue::Int(bound));
            criteria.clause.push_str(head);
            if load(&criteria)? { true }
            else if has_tail {
                criteria.table=table;
                criteria.clause.truncate(base);
                criteria.clause.push_str(tail);
                load(&criteria)?
            } else {false}
        } else {load(&criteria)?};
        let rows = self.build_list_rows(&raw_rows)?;
        let next = if has_more {
            rows.last().map(|last| Cursor {
                time: last.timestamp_ns,
                id: last.id,
            })
        } else {
            None
        };
        Ok(Page { rows, next })
    }

    fn build_list_rows(&self, raw_rows: &[RawFrameMeta]) -> Result<Vec<ListRow>> {
        let mut inline_bytes_stmt = if self.external.is_none() && self.recording.is_none()
            && self.active_recording.is_none()
            && raw_rows
                .iter()
                .any(|item| item.segment.is_none() && item.raw_offset.is_none())
        {
            Some(
                self.db
                    .prepare("SELECT bytes FROM frame_extra WHERE id=?")?,
            )
        } else {
            None
        };
        let mut ns_overflow_stmt = if raw_rows
            .iter()
            .any(|item| item.ns == TIMED_MIN_NS || item.ns == TIMED_MAX_NS)
        {
            Some(
                self.db
                    .prepare("SELECT ns_overflow FROM frame_extra WHERE id=?")?,
            )
        } else {
            None
        };

        let mut rows = Vec::with_capacity(raw_rows.len());
        for item in raw_rows {
            rows.push(self.build_list_row(
                item,
                inline_bytes_stmt.as_mut(),
                ns_overflow_stmt.as_mut(),
            )?);
        }
        Ok(rows)
    }

    fn build_list_row(
        &self,
        item: &RawFrameMeta,
        inline_bytes_stmt: Option<&mut Query<'_>>,
        ns_overflow_stmt: Option<&mut Query<'_>>,
    ) -> Result<ListRow> {
        let (bytes, _) = match (item.segment, item.raw_offset, inline_bytes_stmt) {
            (None, None, Some(stmt))
                if self.recording.is_none() && self.active_recording.is_none() =>
            {
                stmt.bind(&[Value::Int(item.id)])?;
                let bytes = {
                    let row = stmt
                        .next()?
                        .ok_or("missing inline packet bytes for a published frame")?;
                    row.blob(0)?
                };
                if bytes.len() != item.caplen {
                    return Err("stored frame has incorrect length".into());
                }
                (bytes, None)
            }
            _ => self.read_frame_bytes(item.id, item.caplen, item.segment, item.raw_offset)?,
        };
        let overflow = if item.ns == TIMED_MIN_NS || item.ns == TIMED_MAX_NS {
            if let Some(stmt) = ns_overflow_stmt {
                stmt.bind(&[Value::Int(item.id)])?;
                match stmt.next()? {
                    Some(row) => row.blob_or_none(0)?,
                    None => None,
                }
            } else {
                self.read_ns_overflow(item.id)?
            }
        } else {
            None
        };
        let stored_time = decode_time(item.ns, overflow.as_deref())?;
        let obs = Observation {
            timestamp_ticks: item.ticks,
            ticks_per_second: item.frequency,
            timestamp_offset_seconds: item.clock_offset,
            interface_id: item.interface,
            section: item.section,
            linktype: item.linktype,
            original_len: item.original_len,
            data: bytes,
        };
        let row = ListRow::from_observation_with_ports(
            item.id,
            &obs,
            item.source_port,
            item.destination_port,
        )?;
        if row.timestamp_ns != stored_time {
            return Err("page row and decoded observation disagree about time".into());
        }
        Ok(row)
    }

    pub fn step(
        &self,
        scope: Scope,
        filter: Filter<'_>,
        playhead: i128,
        cursor: Option<Cursor>,
        forward: bool,
    ) -> Result<Option<Cursor>> {
        self.step_with_filter(scope, QueryFilter::Basic(filter), playhead, cursor, forward)
    }

    pub(crate) fn step_with_filter(
        &self,
        scope: Scope,
        filter: QueryFilter<'_>,
        playhead: i128,
        cursor: Option<Cursor>,
        forward: bool,
    ) -> Result<Option<Cursor>> {
        let Scope::Timed { section, from, to } = scope else {
            return Err("a replay step requires timed frames".into());
        };
        if from >= to {
            return Err("invalid half-open range".into());
        }
        let mut criteria = Criteria::query(
            self.db,
            filter,
            section,
            self.ceiling,
            TimeConstraint::Timed { from, to },
        )?;
        if criteria.empty_short_circuit {
            return Ok(None);
        }
        let at_time = cursor.and_then(|c| c.time).unwrap_or(playhead);
        match (cursor, forward) {
            (Some(cursor), true) => push_exact_time_id_cmp(
                &mut criteria.clause,
                &mut criteria.values,
                Some(at_time),
                cursor.id,
                TimeIdCmp::Gt,
            ),
            (Some(cursor), false) => push_exact_time_id_cmp(
                &mut criteria.clause,
                &mut criteria.values,
                Some(at_time),
                cursor.id,
                TimeIdCmp::Lt,
            ),
            (None, true) => {
                push_exact_time_cmp(&mut criteria.clause, &mut criteria.values, at_time, true)
            }
            (None, false) => {
                push_exact_time_cmp(&mut criteria.clause, &mut criteria.values, at_time, false)
            }
        }
        let needs_exact_order = (from <= i128::from(TIMED_MIN_NS)
            || to >= i128::from(TIMED_MAX_NS))
            && self.has_sentinel_timestamps(section)?;
        let exact_order_sql;
        let order = if needs_exact_order {
            exact_order_sql = exact_time_order_sql(!forward, 1);
            exact_order_sql.as_str()
        } else if forward {
            "ORDER BY frames.ns ASC, frames.id ASC LIMIT 1"
        } else {
            "ORDER BY frames.ns DESC, frames.id DESC LIMIT 1"
        };
        let mut statement = criteria.prepare(self.db, "frames.id, frames.ns", order)?;
        let binds = criteria.bind_values();
        statement.bind(&binds)?;
        let Some(row) = statement.next()? else {
            return Ok(None);
        };
        let id = row.int(0)?;
        let ns = row.int(1)?;
        drop(statement);
        let overflow = if ns == TIMED_MIN_NS || ns == TIMED_MAX_NS {
            self.read_ns_overflow(id)?
        } else {
            None
        };
        Ok(Some(Cursor {
            id,
            time: decode_time(ns, overflow.as_deref())?,
        }))
    }

    fn read_ns_overflow(&self, id: i64) -> Result<Option<Vec<u8>>> {
        let mut stmt = self
            .db
            .prepare("SELECT ns_overflow FROM frame_extra WHERE id=?")?;
        stmt.bind(&[Value::Int(id)])?;
        match stmt.next()? {
            Some(row) => row.blob_or_none(0),
            None => Ok(None),
        }
    }

    fn read_frame_bytes(
        &self,
        id: i64,
        captured_len: usize,
        segment: Option<i64>,
        raw_offset: Option<u64>,
    ) -> Result<(Vec<u8>, Option<FrameLocator>)> {
        let (bytes, locator) = match (segment, raw_offset) {
            (None,None) if self.external.is_some() => ((self.external.unwrap())(u64::try_from(id)?)?,None),
            (None, None) if self.external.is_none() && self.recording.is_none() && self.active_recording.is_none() => {
                let mut stmt = self
                    .db
                    .prepare("SELECT bytes FROM frame_extra WHERE id=?")?;
                stmt.bind(&[Value::Int(id)])?;
                let row = stmt
                    .next()?
                    .ok_or("missing inline packet bytes for a published frame")?;
                (row.blob(0)?, None)
            }
            (Some(CANONICAL_SEGMENT), Some(offset)) => {
                let locator = FrameLocator {
                    segment: CANONICAL_SEGMENT,
                    offset,
                    captured_len,
                };
                let bytes = if let Some(recording) = self.recording {
                    recording.read_at(locator.offset, locator.captured_len)?
                } else if let Some((file, end)) = self.active_recording {
                    if locator
                        .offset
                        .checked_add(captured_len as u64)
                        .is_none_or(|end_offset| end_offset > end)
                    {
                        return Err("frame falls beyond the published byte prefix".into());
                    }
                    let mut bytes = vec![0; captured_len];
                    platform::read_exact_at(file, &mut bytes, locator.offset)?;
                    bytes
                } else {
                    return Err("frame locator has no opened source".into());
                };
                (bytes, Some(locator))
            }
            _ => return Err("frame locator does not belong to the opened source segment".into()),
        };
        if bytes.len() != captured_len {
            return Err("stored frame has incorrect length".into());
        }
        Ok((bytes, locator))
    }

    pub fn detail(&self, id: i64) -> Result<Option<Detail>> {
        if !(0..=self.ceiling).contains(&id) {
            return Ok(None);
        }
        let mut statement = self.db.prepare(
            "SELECT f.section, f.interface, f.ns, f.ticks, f.frequency, f.clock_offset,
                    f.linktype, f.caplen, f.original_len, f.segment, f.raw_offset,
                    fx.bytes, fx.direction, fx.process_pid, fx.process_name,
                    fx.effective_pid, fx.effective_name, fx.ns_overflow
             FROM frames f
             LEFT JOIN frame_extra fx ON fx.id=f.id
             WHERE f.id=?",
        )?;
        statement.bind(&[Value::Int(id)])?;
        let row = statement
            .next()?
            .ok_or("missing packet data for a published frame")?;
        let caplen_i64 = row.int(7)?;
        if !(0..=MAX_FRAME as i64).contains(&caplen_i64) {
            return Err("invalid stored frame size".into());
        }
        let captured_len = usize::try_from(caplen_i64)?;
        let section = u32::try_from(row.int(0)?)?;
        let interface_id = u32::try_from(row.int(1)?)?;
        let ns_i64 = row.int(2)?;
        let ticks = row.int_or_none(3).map(|v| v as u64);
        let frequency = row.int_or_none(4).map(|v| v as u64);
        let clock_offset = row.int_or_none(5);
        let linktype = u32::try_from(row.int(6)?)?;
        let original_len = u32::try_from(row.int(8)?)?;
        let segment = row.int_or_none(9);
        let raw_offset = row.int_or_none(10).map(u64::try_from).transpose()?;
        let inline_bytes = row.blob_or_none(11)?;
        let direction = match row.int_or_none(12) {
            None => None,
            Some(1) => Some(PacketDirection::Inbound),
            Some(2) => Some(PacketDirection::Outbound),
            _ => return Err("invalid stored direction".into()),
        };
        let process = detail_identity(&row, 13, 14)?;
        let effective_process = detail_identity(&row, 15, 16)?;
        let ns_overflow = row.blob_or_none(17)?;
        drop(statement);

        let (bytes, locator) = match (segment, raw_offset) {
            (None, None) if self.external.is_none() && self.recording.is_none() && self.active_recording.is_none() => (
                inline_bytes.ok_or("missing inline packet bytes for a published frame")?,
                None,
            ),
            _ => self.read_frame_bytes(id, captured_len, segment, raw_offset)?,
        };
        if bytes.len() != captured_len {
            return Err("stored frame has incorrect length".into());
        }

        let (packet, _) = decode_full_packet(
            Observation {
                section,
                interface_id,
                timestamp_ticks: ticks,
                ticks_per_second: frequency,
                timestamp_offset_seconds: clock_offset,
                linktype,
                original_len,
                data: bytes,
            },
            id,
        )?;
        let stored_time = decode_time(ns_i64, ns_overflow.as_deref())?;
        if stored_time != packet.timestamp_ns {
            return Err("stored time projection disagrees with the source clock".into());
        }
        let attribution =
            (process.is_some() || effective_process.is_some()).then_some(ProcessAttribution {
                process,
                effective_process,
            });
        Ok(Some(Detail {
            packet,
            locator,
            direction,
            attribution,
        }))
    }

    pub(crate) fn process_summary(
        &self,
        section: u32,
        from: i128,
        to: i128,
        filter: QueryFilter<'_>,
        limit: usize,
    ) -> Result<Vec<ProcessSummaryRow>> {
        if from >= to {
            return Err("invalid half-open range".into());
        }
        let criteria = Criteria::query(
            self.db,
            filter,
            section,
            self.ceiling,
            TimeConstraint::Timed { from, to },
        )?;
        if criteria.empty_short_circuit || limit == 0 {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT CASE WHEN fe.effective_pid IS NOT NULL OR fe.effective_name IS NOT NULL \
                         THEN fe.effective_pid ELSE fe.process_pid END AS p_pid, \
                    CASE WHEN fe.effective_pid IS NOT NULL OR fe.effective_name IS NOT NULL \
                         THEN fe.effective_name ELSE fe.process_name END AS p_name, \
                    COUNT(*) AS f_cnt, \
                    COALESCE(SUM(frames.caplen), 0) AS b_cnt \
             FROM {} \
             INNER JOIN frame_extra AS fe ON fe.id = frames.id \
             WHERE {} \
               AND (fe.effective_pid IS NOT NULL OR fe.process_pid IS NOT NULL \
                    OR fe.effective_name IS NOT NULL OR fe.process_name IS NOT NULL) \
             GROUP BY p_pid, p_name \
             ORDER BY f_cnt DESC, b_cnt DESC, p_name ASC, p_pid ASC \
             LIMIT ?",
            criteria.table, criteria.clause
        );
        let mut stmt = self.db.prepare(&sql)?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut binds = criteria.bind_values();
        binds.push(Value::Int(limit_i64));
        stmt.bind(&binds)?;
        let mut rows = Vec::new();
        while let Some(row) = stmt.next()? {
            let pid = row.int_or_none(0).map(i32::try_from).transpose()?;
            let name = row.text_or_none(1)?;
            let frames = u64::try_from(row.int(2)?)?;
            let bytes = u64::try_from(row.int(3)?)?;
            rows.push(ProcessSummaryRow {
                pid,
                name,
                frames,
                bytes,
            });
        }
        Ok(rows)
    }

    pub(crate) fn top_endpoints(
        &self,
        section: u32,
        from: i128,
        to: i128,
        filter: QueryFilter<'_>,
        limit: usize,
    ) -> Result<Vec<EndpointSummaryRow>> {
        if from >= to {
            return Err("invalid half-open range".into());
        }
        let criteria = Criteria::query(
            self.db,
            filter,
            section,
            self.ceiling,
            TimeConstraint::Timed { from, to },
        )?;
        if criteria.empty_short_circuit || limit == 0 {
            return Ok(Vec::new());
        }
        let base_table = if criteria.table.starts_with("frames INDEXED BY ") {
            "frames"
        } else {
            criteria.table.as_str()
        };
        let fast_time_bounds = from > i128::from(TIMED_MIN_NS) && to < i128::from(TIMED_MAX_NS);
        let ep_bounds = if fast_time_bounds {
            "AND ep_top.section = ? AND ep_top.id <= ? AND ep_top.ns >= ? AND ep_top.ns < ?"
        } else {
            "AND ep_top.section = ? AND ep_top.id <= ?"
        };
        let sql = format!(
            "SELECT a.address, agg.f_cnt, agg.b_cnt \
             FROM ( \
                 SELECT ep_top.addr_id AS addr_id, \
                        COUNT(*) AS f_cnt, \
                        COALESCE(SUM(frames.caplen), 0) AS b_cnt \
                 FROM {base_table} \
                 INNER JOIN endpoint_postings AS ep_top \
                     ON ep_top.section = frames.section \
                    AND ep_top.ns = frames.ns \
                    AND ep_top.id = frames.id \
                 WHERE {} {ep_bounds} \
                 GROUP BY ep_top.addr_id \
                 ORDER BY b_cnt DESC, f_cnt DESC, ep_top.addr_id ASC \
                 LIMIT ? \
             ) AS agg \
             INNER JOIN addresses AS a ON a.addr_id = agg.addr_id \
             ORDER BY agg.b_cnt DESC, agg.f_cnt DESC, a.address ASC",
            criteria.clause
        );
        let mut stmt = self.db.prepare(&sql)?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut binds = criteria.bind_values();
        binds.push(Value::Int(section.into()));
        binds.push(Value::Int(self.ceiling));
        if fast_time_bounds {
            binds.push(Value::Int(from as i64));
            binds.push(Value::Int(to as i64));
        }
        binds.push(Value::Int(limit_i64));
        stmt.bind(&binds)?;
        let mut rows = Vec::new();
        while let Some(row) = stmt.next()? {
            let raw_addr = row.blob(0)?;
            let address = EndpointAddr::from_bytes(&raw_addr)
                .ok_or("invalid stored endpoint address length")?
                .format_display();
            let frames = u64::try_from(row.int(1)?)?;
            let bytes = u64::try_from(row.int(2)?)?;
            rows.push(EndpointSummaryRow {
                address,
                frames,
                bytes,
            });
        }
        Ok(rows)
    }

    pub(crate) fn top_ports(
        &self,
        section: u32,
        from: i128,
        to: i128,
        filter: QueryFilter<'_>,
        limit: usize,
    ) -> Result<Vec<PortSummaryRow>> {
        if from >= to {
            return Err("invalid half-open range".into());
        }
        let criteria = Criteria::query(
            self.db,
            filter,
            section,
            self.ceiling,
            TimeConstraint::Timed { from, to },
        )?;
        if criteria.empty_short_circuit || limit == 0 {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT CASE port_sides.side WHEN 0 THEN frames.src_port ELSE frames.dst_port END AS port, \
                    COUNT(*) AS f_cnt, \
                    COALESCE(SUM(frames.caplen), 0) AS b_cnt \
             FROM {} \
             CROSS JOIN (SELECT 0 AS side UNION ALL SELECT 1 AS side) AS port_sides \
             WHERE ({}) \
               AND ((port_sides.side = 0 AND frames.src_port IS NOT NULL) \
                    OR (port_sides.side = 1 AND frames.dst_port IS NOT NULL \
                        AND (frames.src_port IS NULL OR frames.dst_port != frames.src_port))) \
             GROUP BY port \
             ORDER BY f_cnt DESC, b_cnt DESC, port ASC \
             LIMIT ?",
            criteria.table, criteria.clause
        );
        let mut stmt = self.db.prepare(&sql)?;
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut binds = criteria.bind_values();
        binds.push(Value::Int(limit_i64));
        stmt.bind(&binds)?;
        let mut rows = Vec::new();
        while let Some(row) = stmt.next()? {
            let port = u16::try_from(row.int(0)?)?;
            let frames = u64::try_from(row.int(1)?)?;
            let bytes = u64::try_from(row.int(2)?)?;
            rows.push(PortSummaryRow {
                port,
                frames,
                bytes,
            });
        }
        Ok(rows)
    }

    pub(crate) fn bandwidth_buckets(
        &self,
        section: u32,
        from: i128,
        to: i128,
        width_ns: i128,
        filter: QueryFilter<'_>,
        cancelled: impl Fn() -> bool,
    ) -> Result<Vec<BandwidthBin>> {
        let span = to
            .checked_sub(from)
            .filter(|n| *n > 0)
            .ok_or("invalid half-open range")?;
        if width_ns <= 0 || (span - 1) / width_ns >= MAX_BUCKETS as i128 {
            return Err("fixed bucket width exceeds the viewport budget".into());
        }
        if cancelled() {
            return Err("视窗查询已取消".into());
        }
        let num_bins = (((span - 1) / width_ns) + 1) as usize;

        // Fast path via `time_grid` for unfiltered & single-protocol queries.
        if let Some(proto_opt) = self.extract_grid_protocol(filter)? {
            if let Some(grid) = self.fixed_grid(from, to, width_ns)? {
                return self.bandwidth_buckets_grid(
                    section,
                    from as i64,
                    to as i64,
                    width_ns as i64,
                    num_bins,
                    grid,
                    proto_opt.as_deref(),
                    &cancelled,
                );
            }
        }

        // Single-SQL GROUP BY fallback on `frames` (works for both Basic and QueryExpr).
        if from > i128::from(TIMED_MIN_NS)
            && to < i128::from(TIMED_MAX_NS)
            && i64::try_from(span).is_ok()
            && i64::try_from(width_ns).is_ok()
        {
            let criteria = Criteria::query(
                self.db,
                filter,
                section,
                self.ceiling,
                TimeConstraint::Timed { from, to },
            )?;
            if criteria.empty_short_circuit {
                return Ok(Vec::new());
            }
            let sql = format!(
                "SELECT ((frames.ns - ?) / ?) AS bin_idx, COUNT(*), COALESCE(SUM(frames.caplen), 0) \
                 FROM {} WHERE {} GROUP BY bin_idx ORDER BY bin_idx",
                criteria.table, criteria.clause
            );
            let mut stmt = self.db.prepare(&sql)?;
            let mut binds = Vec::with_capacity(criteria.values.len() + 2);
            binds.push(Value::Int(from as i64));
            binds.push(Value::Int(width_ns as i64));
            binds.extend(criteria.bind_values());
            stmt.bind(&binds)?;
            let mut result = Vec::new();
            let mut seen_rows = 0usize;
            while let Some(row) = stmt.next()? {
                seen_rows += 1;
                if seen_rows % 64 == 0 && cancelled() {
                    return Err("视窗查询已取消".into());
                }
                let bin_idx = usize::try_from(row.int(0)?)?;
                if bin_idx >= num_bins {
                    continue;
                }
                let frames = u64::try_from(row.int(1)?)?;
                let bytes = u64::try_from(row.int(2)?)?;
                if frames > 0 {
                    result.push(BandwidthBin {
                        start_ns: from + (bin_idx as i128) * width_ns,
                        frames,
                        bytes,
                    });
                }
            }
            return Ok(result);
        }

        // Extreme i128 range fallback.
        let mut result = Vec::new();
        let mut start = from;
        while start < to {
            if cancelled() {
                return Err("视窗查询已取消".into());
            }
            let end = start.saturating_add(width_ns).min(to);
            let criteria = Criteria::query(
                self.db,
                filter,
                section,
                self.ceiling,
                TimeConstraint::Timed {
                    from: start,
                    to: end,
                },
            )?;
            let bucket = self.count_bucket(criteria)?;
            if bucket.frames > 0 {
                result.push(BandwidthBin {
                    start_ns: start,
                    frames: bucket.frames,
                    bytes: bucket.captured_bytes,
                });
            }
            start = end;
        }
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    fn bandwidth_buckets_grid(
        &self,
        section: u32,
        from: i64,
        to: i64,
        width: i64,
        num_bins: usize,
        grid: FixedGrid,
        protocol: Option<&str>,
        cancelled: &impl Fn() -> bool,
    ) -> Result<Vec<BandwidthBin>> {
        let FixedGrid { quantum, end } = grid;
        let mut bins: Vec<(u64, u64)> = vec![(0, 0); num_bins];

        let mut grid_stmt = if protocol.is_some() {
            self.db.prepare(
                "SELECT bucket_ns, SUM(frames), SUM(captured_bytes) FROM time_grid
                 WHERE section=? AND quantum=? AND bucket_ns>=? AND bucket_ns<? AND protocol=?
                 GROUP BY bucket_ns",
            )?
        } else {
            self.db.prepare(
                "SELECT bucket_ns, SUM(frames), SUM(captured_bytes) FROM time_grid
                 WHERE section=? AND quantum=? AND bucket_ns>=? AND bucket_ns<?
                 GROUP BY bucket_ns",
            )?
        };
        if let Some(proto) = protocol {
            grid_stmt.bind(&[
                Value::Int(section.into()),
                Value::Int(quantum),
                Value::Int(from),
                Value::Int(end),
                Value::Text(proto),
            ])?;
        } else {
            grid_stmt.bind(&[
                Value::Int(section.into()),
                Value::Int(quantum),
                Value::Int(from),
                Value::Int(end),
            ])?;
        }
        let mut seen = 0usize;
        while let Some(row) = grid_stmt.next()? {
            seen += 1;
            if seen % 64 == 0 && cancelled() {
                return Err("视窗查询已取消".into());
            }
            let bucket_ns = row.int(0)?;
            let idx = ((i128::from(bucket_ns) - i128::from(from)) / i128::from(width)) as usize;
            if idx >= num_bins {
                continue;
            }
            let bin_start = i128::from(from) + (idx as i128) * i128::from(width);
            let bin_end = (bin_start + i128::from(width)).min(i128::from(to));
            if i128::from(bucket_ns) >= bin_start
                && i128::from(bucket_ns) + i128::from(quantum) <= bin_end
            {
                let frames = u64::try_from(row.int(1)?)?;
                let bytes = u64::try_from(row.int(2)?)?;
                bins[idx].0 = bins[idx]
                    .0
                    .checked_add(frames)
                    .ok_or("frame count overflow")?;
                bins[idx].1 = bins[idx]
                    .1
                    .checked_add(bytes)
                    .ok_or("captured byte count overflow")?;
            }
        }
        drop(grid_stmt);

        let mut edge_stmt = if protocol.is_some() {
            self.db.prepare(
                "SELECT COUNT(*), COALESCE(SUM(caplen), 0) FROM frames INDEXED BY frame_protocol
                 WHERE section=? AND protocol=? AND ns>=? AND ns<? AND id<=?",
            )?
        } else {
            self.db.prepare(
                "SELECT COUNT(*), COALESCE(SUM(caplen), 0) FROM frames INDEXED BY frame_time
                 WHERE section=? AND ns>=? AND ns<? AND id<=?",
            )?
        };

        let mut query_edge = |bin_idx: usize, edge_start: i64, edge_end: i64| -> Result<()> {
            if edge_start >= edge_end {
                return Ok(());
            }
            if let Some(proto) = protocol {
                edge_stmt.bind(&[
                    Value::Int(section.into()),
                    Value::Text(proto),
                    Value::Int(edge_start),
                    Value::Int(edge_end),
                    Value::Int(self.ceiling),
                ])?;
            } else {
                edge_stmt.bind(&[
                    Value::Int(section.into()),
                    Value::Int(edge_start),
                    Value::Int(edge_end),
                    Value::Int(self.ceiling),
                ])?;
            }
            if let Some(row) = edge_stmt.next()? {
                let frames = u64::try_from(row.int(0)?)?;
                let bytes = u64::try_from(row.int(1)?)?;
                bins[bin_idx].0 = bins[bin_idx]
                    .0
                    .checked_add(frames)
                    .ok_or("frame count overflow")?;
                bins[bin_idx].1 = bins[bin_idx]
                    .1
                    .checked_add(bytes)
                    .ok_or("captured byte count overflow")?;
            }
            Ok(())
        };

        for idx in 0..num_bins {
            if cancelled() {
                return Err("视窗查询已取消".into());
            }
            let bin_start = (i128::from(from) + (idx as i128) * i128::from(width)) as i64;
            let bin_end = (i128::from(bin_start) + i128::from(width)).min(i128::from(to)) as i64;
            let full_from = ceil_grid_bucket(bin_start, quantum);
            let full_to = floor_grid_bucket(bin_end.min(end), quantum);
            match (full_from, full_to) {
                (Some(ff), Some(ft)) if ff < ft => {
                    query_edge(idx, bin_start, ff)?;
                    query_edge(idx, ft, bin_end)?;
                }
                _ => {
                    query_edge(idx, bin_start, bin_end)?;
                }
            }
        }

        let mut result = Vec::new();
        for (idx, (frames, bytes)) in bins.into_iter().enumerate() {
            if frames > 0 {
                result.push(BandwidthBin {
                    start_ns: i128::from(from) + (idx as i128) * i128::from(width),
                    frames,
                    bytes,
                });
            }
        }
        Ok(result)
    }

    pub(crate) fn diagnostics_summary(
        &self,
        section: u32,
        from: i128,
        to: i128,
        filter: QueryFilter<'_>,
        sample_limit: usize,
    ) -> Result<PagedDiagnostics> {
        if from >= to {
            return Err("invalid half-open range".into());
        }
        let criteria = Criteria::query(
            self.db,
            filter,
            section,
            self.ceiling,
            TimeConstraint::Timed { from, to },
        )?;
        if criteria.empty_short_circuit {
            return Ok(PagedDiagnostics::default());
        }

        let mut counts_stmt = criteria.prepare(
            self.db,
            "COALESCE(SUM(CASE WHEN frames.caplen < frames.original_len THEN 1 ELSE 0 END), 0), \
             COALESCE(SUM(CASE WHEN frames.protocol LIKE 'Malformed%' THEN 1 ELSE 0 END), 0)",
            "",
        )?;
        let binds = criteria.bind_values();
        counts_stmt.bind(&binds)?;
        let counts_row = counts_stmt
            .next()?
            .ok_or("diagnostics count query returned no row")?;
        let truncated_frames = u64::try_from(counts_row.int(0)?)?;
        let malformed_frames = u64::try_from(counts_row.int(1)?)?;
        drop(counts_stmt);

        let sample_order = if arrival_order::ordered(self.db, section)? {
            if criteria.table.starts_with("endpoint_postings AS e ") {
                "e.ns ASC, e.id ASC"
            } else {
                "frames.ns ASC, frames.id ASC"
            }
        } else {
            "frames.id ASC"
        };

        let mut sample_truncated_ids = Vec::new();
        if truncated_frames > 0 {
            let sql = format!(
                "SELECT frames.id FROM {} WHERE {} AND frames.caplen < frames.original_len \
                 ORDER BY {sample_order} LIMIT ?",
                criteria.table, criteria.clause
            );
            let mut stmt = self.db.prepare(&sql)?;
            let mut binds = criteria.bind_values();
            binds.push(Value::Int(DIAGNOSTIC_SAMPLE_ID_CAP as i64));
            stmt.bind(&binds)?;
            while let Some(row) = stmt.next()? {
                sample_truncated_ids.push(u64::try_from(row.int(0)?)? + 1);
            }
        }

        let mut sample_malformed_ids = Vec::new();
        if malformed_frames > 0 {
            let sql = format!(
                "SELECT frames.id FROM {} WHERE {} AND frames.protocol LIKE 'Malformed%' \
                 ORDER BY {sample_order} LIMIT ?",
                criteria.table, criteria.clause
            );
            let mut stmt = self.db.prepare(&sql)?;
            let mut binds = criteria.bind_values();
            binds.push(Value::Int(DIAGNOSTIC_SAMPLE_ID_CAP as i64));
            stmt.bind(&binds)?;
            while let Some(row) = stmt.next()? {
                sample_malformed_ids.push(u64::try_from(row.int(0)?)? + 1);
            }
        }

        let mut bad_checksum_frames = 0u64;
        let mut bad_checksum_sampled = 0u64;
        let mut sample_bad_checksum_ids = Vec::new();
        if sample_limit > 0 {
            let sql = format!(
                "SELECT frames.id, frames.linktype, frames.caplen, frames.segment, \
                        frames.raw_offset, fx_chk.bytes \
                 FROM {} \
                 LEFT JOIN frame_extra AS fx_chk ON fx_chk.id = frames.id \
                 WHERE {} \
                 ORDER BY {sample_order} LIMIT ?",
                criteria.table, criteria.clause
            );
            let mut stmt = self.db.prepare(&sql)?;
            let limit_i64 = i64::try_from(sample_limit).unwrap_or(i64::MAX);
            let mut binds = criteria.bind_values();
            binds.push(Value::Int(limit_i64));
            stmt.bind(&binds)?;
            while let Some(row) = stmt.next()? {
                let id = row.int(0)?;
                let linktype = u32::try_from(row.int(1)?)?;
                let caplen_i64 = row.int(2)?;
                if !(0..=MAX_FRAME as i64).contains(&caplen_i64) {
                    return Err("invalid stored frame size".into());
                }
                let caplen = usize::try_from(caplen_i64)?;
                let segment = row.int_or_none(3);
                let raw_offset = row.int_or_none(4).map(u64::try_from).transpose()?;
                let inline_bytes = row.blob_or_none(5)?;
                let raw = self.load_frame_bytes(id, caplen, segment, raw_offset, inline_bytes)?;
                bad_checksum_sampled += 1;
                if verify_frame_checksums(linktype, &raw).has_invalid() {
                    bad_checksum_frames += 1;
                    if sample_bad_checksum_ids.len() < DIAGNOSTIC_SAMPLE_ID_CAP {
                        sample_bad_checksum_ids.push(u64::try_from(id)? + 1);
                    }
                }
            }
        }

        Ok(PagedDiagnostics {
            truncated_frames,
            malformed_frames,
            bad_checksum_frames,
            bad_checksum_sampled,
            sample_truncated_ids,
            sample_malformed_ids,
            sample_bad_checksum_ids,
        })
    }

    fn bounded_endpoint_count(&self, section: u32, addr_id: i64, cap: i64) -> Result<i64> {
        let mut stmt = self.db.prepare(
            "SELECT COUNT(*) FROM (SELECT 1 FROM endpoint_postings WHERE section=? AND addr_id=? LIMIT ?)",
        )?;
        stmt.bind(&[
            Value::Int(section.into()),
            Value::Int(addr_id),
            Value::Int(cap),
        ])?;
        stmt.next()?.ok_or("missing endpoint count row")?.int(0)
    }

    fn prefer_second_endpoint(&self, section: u32, addr_a: i64, addr_b: i64) -> Result<bool> {
        const QUICK_PROBE: i64 = 4096;
        const DEEP_PROBE: i64 = 65_536;
        let count_a = self.bounded_endpoint_count(section, addr_a, QUICK_PROBE)?;
        let count_b = self.bounded_endpoint_count(section, addr_b, count_a.max(1))?;
        if count_b < count_a {
            return Ok(true);
        }
        if count_a < QUICK_PROBE {
            return Ok(false);
        }
        let deep_a = self.bounded_endpoint_count(section, addr_a, DEEP_PROBE)?;
        let deep_b = self.bounded_endpoint_count(section, addr_b, deep_a.max(1))?;
        Ok(deep_b < deep_a)
    }

    pub(crate) fn flow_neighbors(&self, target_id: i64, limit: usize) -> Result<Vec<ListRow>> {
        if !(0..=self.ceiling).contains(&target_id) {
            return Err("frame falls outside the visible recording".into());
        }
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut target_stmt = self.db.prepare(
            "SELECT section, interface, protocol, src_port, dst_port, linktype, caplen, segment, raw_offset, ns \
             FROM frames WHERE id=?",
        )?;
        target_stmt.bind(&[Value::Int(target_id)])?;
        let target_row = target_stmt
            .next()?
            .ok_or("missing packet data for a published frame")?;
        let section = u32::try_from(target_row.int(0)?)?;
        let interface = target_row.int_or_none(1);
        let protocol = target_row
            .text_or_none(2)?
            .ok_or("missing protocol for target frame")?;
        let src_port = target_row.int_or_none(3);
        let dst_port = target_row.int_or_none(4);
        let linktype = u32::try_from(target_row.int(5)?)?;
        let caplen_i64 = target_row.int(6)?;
        if !(0..=MAX_FRAME as i64).contains(&caplen_i64) {
            return Err("invalid stored frame size".into());
        }
        let caplen = usize::try_from(caplen_i64)?;
        let segment = target_row.int_or_none(7);
        let raw_offset = target_row.int_or_none(8).map(u64::try_from).transpose()?;
        let at_ns=target_row.int(9)?;
        drop(target_stmt);

        let (raw, _) = self.read_frame_bytes(target_id, caplen, segment, raw_offset)?;
        let (endpoints, _, _) = extract_endpoints_and_ports(linktype, &raw);
        let mut src_ip: Option<EndpointAddr> = None;
        let mut dst_ip: Option<EndpointAddr> = None;
        for &(addr, sides) in endpoints.as_slice() {
            if matches!(addr, EndpointAddr::V4(_) | EndpointAddr::V6(_)) {
                if sides & 1 != 0 && src_ip.is_none() {
                    src_ip = Some(addr);
                }
                if sides & 2 != 0 && dst_ip.is_none() {
                    dst_ip = Some(addr);
                }
            }
        }
        let (Some(src_ip), Some(dst_ip)) = (src_ip, dst_ip) else {
            return Ok(Vec::new());
        };
        let (Some(addr_a), Some(addr_b)) = (
            lookup_addr_id(self.db, src_ip.as_bytes())?,
            lookup_addr_id(self.db, dst_ip.as_bytes())?,
        ) else {
            return Ok(Vec::new());
        };

        let cols = RawFrameMeta::COLUMNS;
        let domain=protocol_analyzer_core::VlanStack::on_ip_frame(linktype,&raw).unwrap_or_default().to_bytes();
        let same=addr_a==addr_b;
        let (drive,other,pa,pb)=if !same && self.prefer_second_endpoint(section,addr_a,addr_b)?{
            (addr_b,addr_a,dst_port,src_port)
        }else{(addr_a,addr_b,src_port,dst_port)};
        let mut bindings=Vec::with_capacity(15);
        let join=if same {
            ""
        }else{
            bindings.push(Value::Int(other));
            "CROSS JOIN endpoint_postings AS eb ON eb.section=ea.section AND eb.addr_id=? \
             AND (eb.ns,eb.id)=(ea.ns,ea.id)"
        };
        bindings.extend([Value::Int(section.into()),Value::Int(drive),Value::Int(self.ceiling),
            optional_int(interface),Value::Text(&protocol),
            if domain.is_empty(){Value::Null}else{Value::Blob(&domain)}]);
        // Keep port direction tied to address direction, including loopback.
        let ports=match (pa,pb) {
            (Some(a),Some(b))=>{
                bindings.extend([a,b,b,a].map(Value::Int));
                if same {"ea.sides=3 AND ((frames.src_port=? AND frames.dst_port=?) OR (frames.src_port=? AND frames.dst_port=?))"}
                else {"(((ea.sides&1)!=0 AND (eb.sides&2)!=0 AND frames.src_port=? AND frames.dst_port=?) OR \
                        ((ea.sides&2)!=0 AND (eb.sides&1)!=0 AND frames.src_port=? AND frames.dst_port=?))"}
            }
            (None,None) if same=>"ea.sides=3 AND frames.src_port IS NULL AND frames.dst_port IS NULL",
            (None,None)=>"frames.src_port IS NULL AND frames.dst_port IS NULL AND \
                (((ea.sides&1)!=0 AND (eb.sides&2)!=0) OR ((ea.sides&2)!=0 AND (eb.sides&1)!=0))",
            _=>return Ok(Vec::new()),
        };
        let fetch=|prior:bool,cap:usize|->Result<Vec<RawFrameMeta>>{
            if cap==0{return Ok(Vec::new())}
            let (relation,order)=if prior{("<","DESC")}else{(">=","ASC")};
            let mut args=bindings.clone();
            args.extend([Value::Int(at_ns),Value::Int(target_id),Value::Int(i64::try_from(cap).unwrap_or(i64::MAX))]);
            let mut stmt=self.db.prepare(&format!(
                "SELECT {cols} FROM endpoint_postings AS ea {join} CROSS JOIN frames ON frames.id=ea.id \
                 WHERE ea.section=? AND ea.addr_id=? AND ea.id<=? AND frames.interface IS ? AND frames.protocol=? \
                 AND (SELECT vids FROM frame_vlan WHERE id=frames.id) IS ? AND {ports} \
                 AND (ea.ns,ea.id){relation}(?,?) ORDER BY ea.ns {order},ea.id {order} LIMIT ?"
            ))?;
            stmt.bind(&args)?;
            let mut rows=Vec::new();
            while let Some(row)=stmt.next()?{rows.push(RawFrameMeta::from_row(&row)?)}
            Ok(rows)
        };
        // The old LIMIT selected the beginning of a long flow, often
        // excluding the frame the user had opened. Seek on the ordered
        // posting key in both directions and include the anchor exactly once.
        let following=fetch(false,limit)?;
        if following.first().is_none_or(|row|row.id!=target_id){return Ok(Vec::new())}
        let mut raw_rows=fetch(true,(limit/2).max(limit.saturating_sub(following.len())))?;
        raw_rows.reverse();
        raw_rows.extend(following.into_iter().take(limit-raw_rows.len()));
        self.build_list_rows(&raw_rows)
    }

    pub(crate) fn export_matching_pcapng(
        &self,
        section: u32,
        from: i128,
        to: i128,
        filter: QueryFilter<'_>,
        output: &mut impl Write,
    ) -> Result<u64> {
        let mut sink = selection::Stream::new(BufWriter::new(output))?;
        self.visit_export(section,from,to,filter,0,|frame| {
            sink.push(frame)?;
            Ok(true)
        })?;
        sink.finish()
    }

    /// Walk matching evidence in arrival order. Public frame numbers are
    /// one-based, so the next internal id is exactly the supplied cursor.
    fn visit_export(&self,section:u32,from:i128,to:i128,filter:QueryFilter<'_>,after:u64,
        mut accept:impl FnMut(selection::Record)->Result<bool>) ->Result<()> {
        if from >= to {
            return Err("invalid half-open range".into());
        }
        let mut criteria = Criteria::query(
            self.db,
            filter,
            section,
            self.ceiling,
            TimeConstraint::Timed { from, to },
        )?;
        if criteria.empty_short_circuit {
            return Ok(());
        }
        if after!=0 {
            let key=if criteria.table.starts_with("endpoint_postings AS e "){
                " AND e.id>=?"
            }else{" AND frames.id>=?"};
            criteria.clause.push_str(key);
            criteria.values.push(OwnedValue::Int(i64::try_from(after)?));
        }
        // A page in id order must not repeatedly sort a full time index.
        if criteria.table=="frames"||criteria.table.starts_with("frames INDEXED BY ") {
            criteria.table="frames NOT INDEXED".into();
        }
        let sql = format!(
            "SELECT frames.id, frames.interface, frames.ticks, frames.frequency, \
                    frames.clock_offset, frames.linktype, frames.caplen, frames.original_len, \
                    frames.segment, frames.raw_offset, fx_exp.bytes, fx_exp.direction \
             FROM {} \
             LEFT JOIN frame_extra AS fx_exp ON fx_exp.id = frames.id \
             WHERE {} \
             ORDER BY frames.id ASC",
            criteria.table, criteria.clause
        );
        let mut stmt = self.db.prepare(&sql)?;
        let binds = criteria.bind_values();
        stmt.bind(&binds)?;

        while let Some(row) = stmt.next()? {
            let id = row.int(0)?;
            let interface = u32::try_from(row.int(1)?)?;
            let ticks = row.int_or_none(2).map(|v| v as u64);
            let frequency = row.int_or_none(3).map(|v| v as u64);
            let clock_offset = row.int_or_none(4);
            let linktype = u32::try_from(row.int(5)?)?;
            let caplen_i64 = row.int(6)?;
            if !(0..=MAX_FRAME as i64).contains(&caplen_i64) {
                return Err("invalid stored frame size".into());
            }
            let caplen = usize::try_from(caplen_i64)?;
            let original_len = u32::try_from(row.int(7)?)?;
            if caplen > original_len as usize {
                return Err("stored frame length exceeds original length".into());
            }
            let segment = row.int_or_none(8);
            let raw_offset = row.int_or_none(9).map(u64::try_from).transpose()?;
            let inline_bytes = row.blob_or_none(10)?;
            let direction = match row.int_or_none(11) {
                None => None,
                Some(1) => Some(1u32),
                Some(2) => Some(2u32),
                _ => return Err("invalid stored direction".into()),
            };

            let data = self.load_frame_bytes(id, caplen, segment, raw_offset, inline_bytes)?;
            let ticks = ticks.ok_or("timed frame is missing raw timestamp ticks")?;
            if !accept(selection::Record {
                id:u64::try_from(id)?+1,section,interface,linktype,frequency,clock_offset,ticks,
                original_len,direction,data,
            })? {break;}
        }
        Ok(())
    }

    fn load_frame_bytes(
        &self,
        id: i64,
        captured_len: usize,
        segment: Option<i64>,
        raw_offset: Option<u64>,
        inline_bytes: Option<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let bytes = match (segment, raw_offset) {
            (None, None) if self.external.is_none() && self.recording.is_none() && self.active_recording.is_none() => {
                inline_bytes.ok_or("missing inline packet bytes for a published frame")?
            }
            _ => {
                self.read_frame_bytes(id, captured_len, segment, raw_offset)?
                    .0
            }
        };
        if bytes.len() != captured_len {
            return Err("stored frame has incorrect length".into());
        }
        Ok(bytes)
    }
}

fn encode_ts_resolution(frequency: u64) -> Result<u8> {
    (0u8..=19)
        .find(|&e| 10u64.checked_pow(u32::from(e)) == Some(frequency))
        .or_else(|| {
            (0u8..=63)
                .find(|&e| 2u64.checked_pow(u32::from(e)) == Some(frequency))
                .map(|e| 0x80 | e)
        })
        .ok_or_else(|| "timestamp frequency cannot be represented in PCAPNG".into())
}

fn write_pcapng_block(writer: &mut impl Write, block_type: u32, body: &[u8]) -> Result<()> {
    let total_len = u32::try_from(
        body.len()
            .checked_add(12)
            .ok_or("PCAPNG block length overflow")?,
    )?;
    writer.write_all(&block_type.to_le_bytes())?;
    writer.write_all(&total_len.to_le_bytes())?;
    writer.write_all(body)?;
    writer.write_all(&total_len.to_le_bytes())?;
    Ok(())
}

fn write_pcapng_shb(writer: &mut impl Write) -> Result<()> {
    let mut body = [0u8; 16];
    body[0..4].copy_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
    body[4..6].copy_from_slice(&1u16.to_le_bytes());
    body[6..8].copy_from_slice(&0u16.to_le_bytes());
    body[8..16].copy_from_slice(&(-1i64).to_le_bytes());
    write_pcapng_block(writer, 0x0A0D_0D0A, &body)
}

fn write_pcapng_idb(
    writer: &mut impl Write,
    buf: &mut Vec<u8>,
    linktype: u32,
    frequency: Option<u64>,
    clock_offset: Option<i64>,
) -> Result<()> {
    let linktype_u16 =
        u16::try_from(linktype).map_err(|_| "linktype cannot be represented in PCAPNG")?;
    buf.clear();
    buf.extend_from_slice(&linktype_u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes()); // reserved
    buf.extend_from_slice(&0u32.to_le_bytes()); // snaplen = 0 (unlimited)
    let has_tsresol = frequency.is_some();
    let has_tsoffset = clock_offset.is_some_and(|offset| offset != 0);
    if has_tsresol || has_tsoffset {
        if let Some(freq) = frequency {
            let res = encode_ts_resolution(freq)?;
            buf.extend_from_slice(&9u16.to_le_bytes()); // if_tsresol
            buf.extend_from_slice(&1u16.to_le_bytes());
            buf.extend_from_slice(&[res, 0, 0, 0]);
        }
        if let Some(offset) = clock_offset.filter(|&o| o != 0) {
            buf.extend_from_slice(&14u16.to_le_bytes()); // if_tsoffset
            buf.extend_from_slice(&8u16.to_le_bytes());
            buf.extend_from_slice(&offset.to_le_bytes());
        }
        buf.extend_from_slice(&[0u8; 4]); // opt_endofopt
    }
    write_pcapng_block(writer, 0x0000_0001, buf)
}

fn write_pcapng_epb(
    writer: &mut impl Write,
    buf: &mut Vec<u8>,
    interface_id: u32,
    ticks: u64,
    original_len: u32,
    raw: &[u8],
    direction: Option<u32>,
) -> Result<()> {
    let caplen_u32 = u32::try_from(raw.len())?;
    let pad = (4 - (raw.len() % 4)) % 4;
    buf.clear();
    buf.extend_from_slice(&interface_id.to_le_bytes());
    buf.extend_from_slice(&((ticks >> 32) as u32).to_le_bytes());
    buf.extend_from_slice(&(ticks as u32).to_le_bytes());
    buf.extend_from_slice(&caplen_u32.to_le_bytes());
    buf.extend_from_slice(&original_len.to_le_bytes());
    buf.extend_from_slice(raw);
    buf.resize(buf.len() + pad, 0);
    if let Some(dir) = direction {
        buf.extend_from_slice(&2u16.to_le_bytes()); // epb_flags
        buf.extend_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&dir.to_le_bytes());
        buf.extend_from_slice(&[0u8; 4]); // opt_endofopt
    }
    write_pcapng_block(writer, 0x0000_0006, buf)
}

fn collect_grouped_protocol_bins(
    mut stmt: Query<'_>,
    from: i128,
    width: i128,
    num_bins: usize,
    cancelled: &impl Fn() -> bool,
) -> Result<Vec<crate::workbench::ProtocolBin>> {
    let mut bins = vec![(BTreeMap::<String,u64>::new(),BTreeMap::<String,u64>::new());num_bins];
    let mut seen_rows = 0usize;
    while let Some(row) = stmt.next()? {
        seen_rows += 1;
        if seen_rows % 64 == 0 && cancelled() {
            return Err("视窗查询已取消".into());
        }
        let bin_idx = usize::try_from(row.int(0)?)?;
        if bin_idx >= num_bins {
            continue;
        }
        let proto = row.text_or_none(1)?.ok_or("protocol is unknown")?;
        let count = u64::try_from(row.int(2)?)?;
        if count > 0 {
            *bins[bin_idx].1.entry(proto.clone()).or_default() += u64::try_from(row.int(3)?)?;
            *bins[bin_idx].0.entry(proto).or_default() += count;
        }
    }
    let mut result = Vec::new();
    for (idx, (counts,wire_bytes)) in bins.into_iter().enumerate() {
        if counts.len() > 64 {
            return Err("too many decoded protocols for the viewport".into());
        }
        if !counts.is_empty() {
            result.push(crate::workbench::ProtocolBin {
                    wire_bytes,
                start_ns: from + (idx as i128) * width,
                counts,
            });
        }
    }
    Ok(result)
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(prefix: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "{prefix}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[cfg(unix)]
    fn disposable_window_is_never_a_recording_or_reusable_prefix() -> Result<()> {
        fn synchronous(w: &Writer) -> Result<i64> {
            let mut stmt = w.db.prepare("PRAGMA synchronous")?;
            let n = stmt.next()?.expect("sqlite policy").int(0)?;
            Ok(n)
        }
        let prefix = TempDir::new("agent-prefix");
        let scratch = TempDir::new("agent-scratch");
        let live = TempDir::new("local-capture");
        let mut ordinary = Writer::create_active_located(&live.0)?;
        let prefix_writer = Writer::create_external(&prefix.0, 16 << 20)?;
        let scratch_writer = Writer::create_external_window(&scratch.0, 16 << 20, 0)?;
        assert_eq!(synchronous(&ordinary)?, 1);
        ordinary.seal(&completed_metadata())?;
        assert_eq!(synchronous(&ordinary)?, 2);
        assert_eq!(synchronous(&prefix_writer)?, 1);
        assert_eq!(synchronous(&scratch_writer)?, 0);
        assert!(!has_format(&scratch_writer.db, "agent-segments-v1")?);
        assert!(scratch_writer.finish_external(1).is_err());
        drop(prefix_writer);
        assert!(History::open(&prefix.0)?
            .bind_window(1, Box::new(|_| unreachable!()))
            .is_err());
        assert!(History::open(&scratch.0)?
            .bind_external(1, Box::new(|_| unreachable!()))
            .is_err());
        Ok(())
    }

    fn completed_metadata() -> FileStreamMetadata {
        FileStreamMetadata {
            format: "pcapng",
            source: None,
            metadata_origin: None,
            stop_reason: Some(StopReason::Completed),
            quality: Quality {
                truncated: 0,
                dropped: Knowledge::Unknown,
                application_dropped: Knowledge::Unknown,
                filtered: Knowledge::Unknown,
            },
        }
    }

    fn eth_ipv4_tcp_frame(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_ip_len = (20 + 20 + payload.len()) as u16;
        let mut out = Vec::with_capacity(14 + total_ip_len as usize);
        // Ethernet header
        out.extend_from_slice(&[2, 0, 0, 0, 0, 2]);
        out.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
        out.extend_from_slice(&0x0800u16.to_be_bytes());
        // IPv4 header
        out.push(0x45);
        out.push(0);
        out.extend_from_slice(&total_ip_len.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 64, 6, 0, 0]);
        out.extend_from_slice(&src_ip);
        out.extend_from_slice(&dst_ip);
        // TCP header (20 bytes)
        out.extend_from_slice(&src_port.to_be_bytes());
        out.extend_from_slice(&dst_port.to_be_bytes());
        out.extend_from_slice(&1u32.to_be_bytes()); // seq
        out.extend_from_slice(&0u32.to_be_bytes()); // ack
        out.push(0x50); // data offset = 5
        out.push(0x18); // PSH+ACK
        out.extend_from_slice(&65535u16.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]); // checksum + urg
        out.extend_from_slice(payload);
        out
    }

    fn eth_ipv4_udp_frame(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let total_ip_len = 20 + udp_len;
        let mut out = Vec::with_capacity(14 + total_ip_len as usize);
        out.extend_from_slice(&[2, 0, 0, 0, 0, 2]);
        out.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
        out.extend_from_slice(&0x0800u16.to_be_bytes());
        out.push(0x45);
        out.push(0);
        out.extend_from_slice(&total_ip_len.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0]);
        out.extend_from_slice(&src_ip);
        out.extend_from_slice(&dst_ip);
        out.extend_from_slice(&src_port.to_be_bytes());
        out.extend_from_slice(&dst_port.to_be_bytes());
        out.extend_from_slice(&udp_len.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(payload);
        out
    }

    fn frame_at(section: u32, interface_id: u32, ns: i128, data: Vec<u8>) -> ObservedFrame {
        let offset_secs = ns.div_euclid(1_000_000_000) as i64;
        let ticks = ns.rem_euclid(1_000_000_000) as u64;
        let len = data.len() as u32;
        let obs = Observation {
            timestamp_ticks: Some(ticks),
            ticks_per_second: Some(1_000_000_000),
            timestamp_offset_seconds: Some(offset_secs),
            interface_id,
            section,
            linktype: 1,
            original_len: len,
            data,
        };
        assert_eq!(obs.validated_timestamp_ns().unwrap(), Some(ns));
        ObservedFrame {
            observation: obs,
            direction: None,
            attribution: None,
        }
    }

    #[test]
    fn grid_guard_ignores_untimed_frames_and_rounds_negative_times_down() -> Result<()> {
        // ActiveIndex requires a known clock. Use a prefix of the external
        // writer to exercise the same Snapshot with an untimed suffix.
        let dir = TempDir::new("pa-grid-guard");
        let mut writer = Writer::create_external(&dir.0, 16 << 20)?;
        let packet = eth_ipv4_tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 0, 65535, b"");
        let frame = |ns| frame_at(0, 0, ns, packet.clone());
        let mut untimed = frame(0);
        untimed.observation.timestamp_ticks = None;
        let mut batch = [frame(-1_500_000_000), frame(-1), frame(0), untimed].into_iter();
        writer.append(|| Ok(batch.next()))?;
        let mut history = History::open(&dir.0)?;
        history.bind_external(3, Box::new(|_| unreachable!()))?;
        let filter = QueryFilter::Basic(Filter::default());
        let (from, to) = (-2_000_000_000, 2_000_000_000);
        let (expected_bins, expected_facets) = history.snapshot(|snap| {
            assert_eq!(snap.count_range(0, from, to, filter, None)?, 3);
            assert_eq!(snap.grid_guard_ns.get(), Some(TIMED_MAX_NS));
            assert_eq!(snap.safe_grid_end(to as i64, GRID_1S)?, Some(to as i64));
            let bins = snap.fixed_protocol_buckets(0, from, to, GRID_1S.into(), None, || false)?;
            assert_eq!(bins.len(), 3);
            assert!(bins.iter().all(|bin| bin.counts["TCP"] == 1));
            let facets = snap.protocol_facets(0, from, to, filter)?;
            assert_eq!(facets, vec![("TCP".into(), 3, 3 * packet.len() as u64)]);
            Ok((bins, facets))
        })?;

        let mut late = [frame(500_000_000), frame(-1)].into_iter();
        writer.append(|| Ok(late.next()))?;
        history.snapshot(|snap| {
            let bins = snap.fixed_protocol_buckets(0, from, to, GRID_1S.into(), None, || false)?;
            assert_eq!(snap.grid_guard_ns.get(), Some(-1));
            assert_eq!(snap.safe_grid_end(to as i64, GRID_100MS)?, Some(-GRID_100MS));
            assert_eq!(snap.safe_grid_end(to as i64, GRID_1S)?, Some(-GRID_1S));
            assert_eq!(bins, expected_bins);
            assert_eq!(snap.protocol_facets(0, from, to, filter)?, expected_facets);
            assert_eq!(snap.count_range(0, from, to, filter, None)?, 3);
            Ok(())
        })
    }

    #[test]
    fn overflow_queries_and_section_bounds_above_i64_max() -> Result<()> {
        let dir = TempDir::new("pa-hist-overflow-bounds");
        let max = i128::from(i64::MAX);
        let min = i128::from(i64::MIN);
        let pkt = eth_ipv4_tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 12345, 443, b"hi");

        // Section 0: all timestamps strictly above i64::MAX
        // Section 1: mixed i64::MAX and > i64::MAX
        // Section 2: all timestamps strictly below i64::MIN
        let mut frames = vec![
            frame_at(0, 0, max + 50, pkt.clone()),
            frame_at(0, 0, max + 100, pkt.clone()),
            frame_at(0, 0, max + 200, pkt.clone()),
            frame_at(0, 0, max + 300, pkt.clone()),
            frame_at(1, 0, max, pkt.clone()),
            frame_at(1, 0, max + 500, pkt.clone()),
            frame_at(2, 0, min - 300, pkt.clone()),
            frame_at(2, 0, min - 100, pkt.clone()),
        ]
        .into_iter();

        let mut writer = Writer::create(&dir.0, "pcapng", false)?;
        writer.append(|| Ok(frames.next()))?;
        writer.seal(&completed_metadata())?;

        let history = History::open(&dir.0)?;
        history.snapshot(|snap| {
            // Section bounds must resolve exact i128 values at BOTH ends (not i64::MAX / i64::MIN+1).
            let sections = snap.sections()?;
            assert_eq!(sections.len(), 3);
            assert_eq!(sections[0], (0, 4, Some(max + 50), Some(max + 300)));
            assert_eq!(sections[1], (1, 2, Some(max), Some(max + 500)));
            assert_eq!(sections[2], (2, 2, Some(min - 300), Some(min - 100)));

            assert_eq!(snap.time_bounds(0)?, Some((max + 50, max + 300)));
            assert_eq!(snap.time_bounds(1)?, Some((max, max + 500)));
            assert_eq!(snap.time_bounds(2)?, Some((min - 300, min - 100)));

            // Query [i64::MAX + 100, i64::MAX + 300) in section 0 must NOT include max + 50 or max + 300!
            let page = snap.page(
                Scope::Timed {
                    section: 0,
                    from: max + 100,
                    to: max + 300,
                },
                Filter::default(),
                Order::Time,
                None,
            )?;
            let ts: Vec<Option<i128>> = page.rows.iter().map(|r| r.timestamp_ns).collect();
            assert_eq!(ts, vec![Some(max + 100), Some(max + 200)]);

            let buckets = snap.aggregate(
                Scope::Timed {
                    section: 0,
                    from: max + 100,
                    to: max + 300,
                },
                Filter::default(),
                1,
            )?;
            assert_eq!(buckets[0].frames, 2);

            // Query [i64::MAX + 100, i64::MAX + 600) in section 1 must exclude exact i64::MAX!
            let page1 = snap.page(
                Scope::Timed {
                    section: 1,
                    from: max + 100,
                    to: max + 600,
                },
                Filter::default(),
                Order::Time,
                None,
            )?;
            let ts1: Vec<Option<i128>> = page1.rows.iter().map(|r| r.timestamp_ns).collect();
            assert_eq!(ts1, vec![Some(max + 500)]);

            // Query entirely below i64::MIN: [min - 250, min - 50) -> only min - 100
            let page2 = snap.page(
                Scope::Timed {
                    section: 2,
                    from: min - 250,
                    to: min - 50,
                },
                Filter::default(),
                Order::Time,
                None,
            )?;
            let ts2: Vec<Option<i128>> = page2.rows.iter().map(|r| r.timestamp_ns).collect();
            assert_eq!(ts2, vec![Some(min - 100)]);

            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn negative_timestamps_near_i64_min_do_not_underflow_time_grid() -> Result<()> {
        let dir = TempDir::new("pa-hist-neg-grid");
        let pkt = eth_ipv4_tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 40000, 80, b"neg");
        let t_min_timed = i128::from(i64::MIN) + 1; // TIMED_MIN_NS
        let t_edge = i128::from(i64::MIN) + 500; // > TIMED_MIN_NS, floored bucket < i64::MIN
        let t_in_grid = -9_223_372_036_000_000_000_i128 + 10_000; // floored 1s bucket fits in i64
        let t_in_grid_2 = -9_223_372_035_000_000_000_i128 + 10_000;

        let mut frames = vec![
            frame_at(0, 0, t_min_timed, pkt.clone()),
            frame_at(0, 0, t_edge, pkt.clone()),
            frame_at(0, 0, t_in_grid, pkt.clone()),
            frame_at(0, 0, t_in_grid_2, pkt.clone()),
        ]
        .into_iter();

        let mut writer = Writer::create(&dir.0, "pcapng", false)?;
        writer.append(|| Ok(frames.next()))?;
        writer.seal(&completed_metadata())?;

        let history = History::open(&dir.0)?;
        history.snapshot(|snap| {
            // Query starting at i64::MIN + 2 falls inside the grid time range with
            // `from` in the unrepresentable negative edge bucket!
            let from = i128::from(i64::MIN) + 2;
            let to = -9_223_372_034_000_000_000_i128;
            let agg = snap.aggregate(
                Scope::Timed {
                    section: 0,
                    from,
                    to,
                },
                Filter::default(),
                1,
            )?;
            assert_eq!(agg[0].frames, 3);

            let bins =
                snap.fixed_protocol_buckets(0, from, to, i128::from(GRID_1S), None, || false)?;
            let total_bin_frames: u64 = bins.iter().flat_map(|b| b.counts.values()).copied().sum();
            assert_eq!(total_bin_frames, 3);

            let bw = snap.bandwidth_buckets(
                0,
                from,
                to,
                i128::from(GRID_1S),
                QueryFilter::Basic(Filter::default()),
                || false,
            )?;
            let total_bw_frames: u64 = bw.iter().map(|b| b.frames).sum();
            assert_eq!(total_bw_frames, 3);

            let facets =
                snap.protocol_facets(0, from, to, QueryFilter::Basic(Filter::default()))?;
            assert_eq!(facets.len(), 1);
            assert_eq!(facets[0].1, 3);

            // Including i64::MIN + 1 counts all 4 frames.
            let full = snap.aggregate(
                Scope::Timed {
                    section: 0,
                    from: t_min_timed,
                    to,
                },
                Filter::default(),
                1,
            )?;
            assert_eq!(full[0].frames, 4);
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn retrying_failed_seal_preserves_pending_grid_rollups() -> Result<()> {
        let dir = TempDir::new("pa-hist-seal-retry");
        let pkt = eth_ipv4_tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 41000, 443, b"retry");
        let mut frames = vec![
            frame_at(0, 0, 1_000_000_000, pkt.clone()),
            frame_at(0, 0, 2_000_000_000, pkt.clone()),
            frame_at(0, 0, 3_000_000_000, pkt.clone()),
        ]
        .into_iter();

        let mut writer = Writer::create(&dir.0, "pcapng", false)?;
        writer.append(|| Ok(frames.next()))?;
        assert!(
            !writer.pending_grid.is_empty(),
            "offline ingest should buffer rollups in pending_grid"
        );

        // Hold an external SQLite write transaction so `writer.seal()` fails at BEGIN IMMEDIATE.
        let blocker = Db::open(&dir.0.join(DATABASE_FILE), true, false)?;
        blocker.exec("BEGIN IMMEDIATE;")?;
        writer.db.exec("PRAGMA busy_timeout=0;")?;

        let meta = completed_metadata();
        assert!(
            writer.seal(&meta).is_err(),
            "seal must fail while another connection holds the write lock"
        );
        assert!(
            !writer.pending_grid.is_empty(),
            "failed seal must preserve pending_grid for retry"
        );

        // Release blocker and retry seal.
        blocker.exec("ROLLBACK;")?;
        drop(blocker);
        writer.db.exec("PRAGMA busy_timeout=2000;")?;
        writer.seal(&meta)?;

        // Verify time_grid actually received all rollups.
        let history = History::open(&dir.0)?;
        history.snapshot(|snap| {
            let mut stmt = snap
                .db
                .prepare("SELECT COALESCE(SUM(frames), 0) FROM time_grid WHERE quantum=?")?;
            stmt.bind(&[Value::Int(GRID_1S)])?;
            let grid_frames = stmt.next()?.unwrap().int(0)?;
            assert_eq!(grid_frames, 3);

            let agg = snap.aggregate(
                Scope::Timed {
                    section: 0,
                    from: 0,
                    to: 5_000_000_000,
                },
                Filter::default(),
                1,
            )?;
            assert_eq!(agg[0].frames, 3);
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn flow_neighbors_isolates_identical_tuples_on_distinct_interfaces() -> Result<()> {
        let dir = TempDir::new("pa-hist-flow-iface");
        let ip_a = [10, 10, 0, 1];
        let ip_b = [10, 10, 0, 2];

        let tcp_fwd = eth_ipv4_tcp_frame(ip_a, ip_b, 50000, 443, b"fwd");
        let tcp_rev = eth_ipv4_tcp_frame(ip_b, ip_a, 443, 50000, b"rev");
        let udp_fwd = eth_ipv4_udp_frame(ip_a, ip_b, 53000, 53, b"q");
        let udp_rev = eth_ipv4_udp_frame(ip_b, ip_a, 53, 53000, b"a");

        // All frames are in section 0, with identical 5-tuples across interface 0 and interface 1!
        let mut frames = vec![
            frame_at(0, 0, 1_000, tcp_fwd.clone()), // id 0: iface 0 TCP fwd
            frame_at(0, 1, 2_000, tcp_fwd.clone()), // id 1: iface 1 TCP fwd
            frame_at(0, 0, 3_000, tcp_rev.clone()), // id 2: iface 0 TCP rev
            frame_at(0, 1, 4_000, tcp_rev.clone()), // id 3: iface 1 TCP rev
            frame_at(0, 0, 5_000, udp_fwd.clone()), // id 4: iface 0 UDP fwd
            frame_at(0, 1, 6_000, udp_fwd.clone()), // id 5: iface 1 UDP fwd
            frame_at(0, 0, 7_000, udp_rev.clone()), // id 6: iface 0 UDP rev
            frame_at(0, 1, 8_000, udp_rev.clone()), // id 7: iface 1 UDP rev
        ]
        .into_iter();

        let mut writer = Writer::create(&dir.0, "pcapng", false)?;
        writer.append(|| Ok(frames.next()))?;
        writer.seal(&completed_metadata())?;

        let history = History::open(&dir.0)?;
        history.snapshot(|snap| {
            let tcp_if0: Vec<i64> = snap.flow_neighbors(0, 32)?.iter().map(|r| r.id).collect();
            let tcp_if1: Vec<i64> = snap.flow_neighbors(1, 32)?.iter().map(|r| r.id).collect();
            assert_eq!(tcp_if0, vec![0, 2]);
            assert_eq!(tcp_if1, vec![1, 3]);

            let udp_if0: Vec<i64> = snap.flow_neighbors(4, 32)?.iter().map(|r| r.id).collect();
            let udp_if1: Vec<i64> = snap.flow_neighbors(5, 32)?.iter().map(|r| r.id).collect();
            assert_eq!(udp_if0, vec![4, 6]);
            assert_eq!(udp_if1, vec![5, 7]);
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn overflow_timestamps_order_and_step_by_exact_i128_time_not_arrival_id() -> Result<()> {
        let dir = TempDir::new("pa-hist-overflow-order");
        let max = i128::from(i64::MAX);
        let min = i128::from(i64::MIN);
        let pkt = eth_ipv4_tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 42000, 443, b"ord");

        // Deliberately insert frames out of timestamp order across BOTH sentinels:
        // id 0: max + 300
        // id 1: max + 100
        // id 2: max (exact TIMED_MAX_NS, no overflow blob!)
        // id 3: max + 200
        // id 4: min + 1 (exact TIMED_MIN_NS, no overflow blob!)
        // id 5: min - 200
        // id 6: min - 100
        // Expected exact time order: id 5 (min-200), id 6 (min-100), id 4 (min+1), id 2 (max), id 1 (max+100), id 3 (max+200), id 0 (max+300)
        let mut frames = vec![
            frame_at(0, 0, max + 300, pkt.clone()),
            frame_at(0, 0, max + 100, pkt.clone()),
            frame_at(0, 0, max, pkt.clone()),
            frame_at(0, 0, max + 200, pkt.clone()),
            frame_at(0, 0, min + 1, pkt.clone()),
            frame_at(0, 0, min - 200, pkt.clone()),
            frame_at(0, 0, min - 100, pkt.clone()),
        ]
        .into_iter();

        let mut writer = Writer::create(&dir.0, "pcapng", false)?;
        writer.append(|| Ok(frames.next()))?;
        writer.seal(&completed_metadata())?;

        let expected_asc: Vec<(i64, i128)> = vec![
            (5, min - 200),
            (6, min - 100),
            (4, min + 1),
            (2, max),
            (1, max + 100),
            (3, max + 200),
            (0, max + 300),
        ];
        let scope = Scope::Timed {
            section: 0,
            from: min - 500,
            to: max + 500,
        };

        let history = History::open(&dir.0)?;
        history.snapshot(|snap| {
            // 1. Order::Time returns exact ascending (exact_ts, id) order.
            let page_asc = snap.page(scope, Filter::default(), Order::Time, None)?;
            let got_asc: Vec<(i64, i128)> = page_asc
                .rows
                .iter()
                .map(|r| (r.id, r.timestamp_ns.unwrap()))
                .collect();
            assert_eq!(got_asc, expected_asc);

            // 2. Order::LatestTime returns exact descending (exact_ts, id) order.
            let page_desc = snap.page(scope, Filter::default(), Order::LatestTime, None)?;
            let got_desc: Vec<(i64, i128)> = page_desc
                .rows
                .iter()
                .map(|r| (r.id, r.timestamp_ns.unwrap()))
                .collect();
            let mut expected_desc = expected_asc.clone();
            expected_desc.reverse();
            assert_eq!(got_desc, expected_desc);

            // 3. Cursor continuation in Order::Time starting after (max, id=2) must return id 1, 3, 0!
            let page_after_max = snap.page(
                scope,
                Filter::default(),
                Order::Time,
                Some(Cursor {
                    time: Some(max),
                    id: 2,
                }),
            )?;
            let ids_after_max: Vec<i64> = page_after_max.rows.iter().map(|r| r.id).collect();
            assert_eq!(ids_after_max, vec![1, 3, 0]);

            // 4. Cursor continuation in Order::LatestTime starting before (max+100, id=1) must return id 2, 4, 6, 5!
            let page_before = snap.page(
                scope,
                Filter::default(),
                Order::LatestTime,
                Some(Cursor {
                    time: Some(max + 100),
                    id: 1,
                }),
            )?;
            let ids_before: Vec<i64> = page_before.rows.iter().map(|r| r.id).collect();
            assert_eq!(ids_before, vec![2, 4, 6, 5]);

            // 5. Stepping forward from playhead = min - 500 visits every single frame in exact ascending order.
            let mut stepped_fwd = Vec::new();
            let mut cur = snap.step(scope, Filter::default(), min - 500, None, true)?;
            while let Some(c) = cur {
                stepped_fwd.push((c.id, c.time.unwrap()));
                cur = snap.step(scope, Filter::default(), min - 500, Some(c), true)?;
            }
            assert_eq!(stepped_fwd, expected_asc);

            // 6. Stepping backward from playhead = max + 500 visits every single frame in exact descending order.
            let mut stepped_bwd = Vec::new();
            let mut cur = snap.step(scope, Filter::default(), max + 500, None, false)?;
            while let Some(c) = cur {
                stepped_bwd.push((c.id, c.time.unwrap()));
                cur = snap.step(scope, Filter::default(), max + 500, Some(c), false)?;
            }
            assert_eq!(stepped_bwd, expected_desc);

            // 7. count_range with `through` at exact sentinel TIMED_MAX_NS and TIMED_MIN_NS!
            let count_through_max = snap.count_range(
                0,
                min - 500,
                max + 500,
                QueryFilter::Basic(Filter::default()),
                Some((max, 2)),
            )?;
            assert_eq!(count_through_max, 4); // ids 5, 6, 4, 2 (excludes id 1, 3, 0!)

            let count_through_min_timed = snap.count_range(
                0,
                min - 500,
                max + 500,
                QueryFilter::Basic(Filter::default()),
                Some((min + 1, 4)),
            )?;
            assert_eq!(count_through_min_timed, 3); // ids 5, 6, 4

            let count_through_max_100 = snap.count_range(
                0,
                min - 500,
                max + 500,
                QueryFilter::Basic(Filter::default()),
                Some((max + 100, 1)),
            )?;
            assert_eq!(count_through_max_100, 5); // ids 5, 6, 4, 2, 1 (excludes id 0 even though 0 < 1!)

            Ok(())
        })?;
        Ok(())
    }

    fn eth_ipv4_icmp_frame(src_ip: [u8; 4], dst_ip: [u8; 4], icmp_type: u8) -> Vec<u8> {
        let mut out = Vec::with_capacity(14 + 20 + 8);
        out.extend_from_slice(&[2, 0, 0, 0, 0, 2]);
        out.extend_from_slice(&[2, 0, 0, 0, 0, 1]);
        out.extend_from_slice(&0x0800u16.to_be_bytes());
        out.push(0x45);
        out.push(0);
        out.extend_from_slice(&28u16.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 64, 1, 0, 0]);
        out.extend_from_slice(&src_ip);
        out.extend_from_slice(&dst_ip);
        out.extend_from_slice(&[icmp_type, 0, 0, 0, 0, 1, 0, 1]);
        out
    }

    #[test]
    fn flow_neighbors_drives_from_low_cardinality_peer_with_skewed_traffic() -> Result<()> {
        let dir = TempDir::new("pa-hist-flow-skewed");
        let busy_local = [10, 0, 0, 1];
        let rare_peer = [198, 51, 100, 42];

        let mut frames = Vec::with_capacity(2100);
        let mut ts = 1_000_000i128;

        // 1,000 unrelated frames before the target flow involving `busy_local`
        for i in 0..1000u32 {
            let other = [172, 16, ((i / 200) + 1) as u8, ((i % 200) + 1) as u8];
            let pkt = eth_ipv4_tcp_frame(busy_local, other, 30000 + (i % 1000) as u16, 443, b"x");
            frames.push(frame_at(0, 0, ts, pkt));
            ts += 1_000;
        }

        // Target TCP bidirectional flow (IDs 1000, 1002, 1005, 1007) plus decoys
        let tcp_fwd_id = frames.len() as i64;
        frames.push(frame_at(
            0,
            0,
            ts,
            eth_ipv4_tcp_frame(busy_local, rare_peer, 51234, 443, b"syn"),
        ));
        ts += 1_000;
        // Decoy: swapped ports on same direction (must NOT match)
        frames.push(frame_at(
            0,
            0,
            ts,
            eth_ipv4_tcp_frame(busy_local, rare_peer, 443, 51234, b"decoy-swap"),
        ));
        ts += 1_000;
        let tcp_rev_id = frames.len() as i64;
        frames.push(frame_at(
            0,
            0,
            ts,
            eth_ipv4_tcp_frame(rare_peer, busy_local, 443, 51234, b"synack"),
        ));
        ts += 1_000;
        // Decoy: UDP same endpoints & ports (must NOT match TCP)
        frames.push(frame_at(
            0,
            0,
            ts,
            eth_ipv4_udp_frame(busy_local, rare_peer, 51234, 443, b"decoy-udp"),
        ));
        ts += 1_000;
        // Portless ICMP bidirectional flow between busy_local and rare_peer
        let icmp_fwd_id = frames.len() as i64;
        frames.push(frame_at(
            0,
            0,
            ts,
            eth_ipv4_icmp_frame(busy_local, rare_peer, 8),
        ));
        ts += 1_000;
        let tcp_fwd2_id = frames.len() as i64;
        frames.push(frame_at(
            0,
            0,
            ts,
            eth_ipv4_tcp_frame(busy_local, rare_peer, 51234, 443, b"get"),
        ));
        ts += 1_000;
        let icmp_rev_id = frames.len() as i64;
        frames.push(frame_at(
            0,
            0,
            ts,
            eth_ipv4_icmp_frame(rare_peer, busy_local, 0),
        ));
        ts += 1_000;
        let tcp_rev2_id = frames.len() as i64;
        frames.push(frame_at(
            0,
            0,
            ts,
            eth_ipv4_tcp_frame(rare_peer, busy_local, 443, 51234, b"ok"),
        ));
        ts += 1_000;

        // 1,000 more unrelated frames after the target flow involving `busy_local`
        for i in 0..1000u32 {
            let other = [172, 17, ((i / 200) + 1) as u8, ((i % 200) + 1) as u8];
            let pkt = eth_ipv4_tcp_frame(other, busy_local, 443, 40000 + (i % 1000) as u16, b"y");
            frames.push(frame_at(0, 0, ts, pkt));
            ts += 1_000;
        }

        let mut iter = frames.into_iter();
        let mut writer = Writer::create(&dir.0, "pcapng", false)?;
        writer.append(|| Ok(iter.next()))?;
        writer.seal(&completed_metadata())?;

        let history = History::open(&dir.0)?;
        history.snapshot(|snap| {
            // Verify cardinality selector prefers `rare_peer` over `busy_local`.
            let id_busy = lookup_addr_id(snap.db, &busy_local)?.unwrap();
            let id_rare = lookup_addr_id(snap.db, &rare_peer)?.unwrap();
            assert!(snap.prefer_second_endpoint(0, id_busy, id_rare)?);
            assert!(!snap.prefer_second_endpoint(0, id_rare, id_busy)?);

            // Both forward (busy -> rare) and reverse (rare -> busy) targets return identical
            // exact bidirectional TCP neighbors.
            let expected_tcp = vec![tcp_fwd_id, tcp_rev_id, tcp_fwd2_id, tcp_rev2_id];
            let from_fwd: Vec<i64> = snap
                .flow_neighbors(tcp_fwd_id, 32)?
                .iter()
                .map(|r| r.id)
                .collect();
            let from_rev: Vec<i64> = snap
                .flow_neighbors(tcp_rev_id, 32)?
                .iter()
                .map(|r| r.id)
                .collect();
            assert_eq!(from_fwd, expected_tcp);
            assert_eq!(from_rev, expected_tcp);

            // Portless ICMP bidirectional neighbors also match from either direction.
            let expected_icmp = vec![icmp_fwd_id, icmp_rev_id];
            let icmp_from_fwd: Vec<i64> = snap
                .flow_neighbors(icmp_fwd_id, 32)?
                .iter()
                .map(|r| r.id)
                .collect();
            let icmp_from_rev: Vec<i64> = snap
                .flow_neighbors(icmp_rev_id, 32)?
                .iter()
                .map(|r| r.id)
                .collect();
            assert_eq!(icmp_from_fwd, expected_icmp);
            assert_eq!(icmp_from_rev, expected_icmp);

            // Verify SQLite query plan has NO temp B-tree sort for ORDER BY.
            let mut plan_stmt = snap.db.prepare(
                "EXPLAIN QUERY PLAN \
                 SELECT frames.id \
                 FROM endpoint_postings AS ea \
                 CROSS JOIN endpoint_postings AS eb \
                     ON eb.section = ea.section AND eb.addr_id = ? \
                    AND eb.ns = ea.ns AND eb.id = ea.id \
                 CROSS JOIN frames ON frames.id = ea.id \
                 WHERE ea.section = 0 AND ea.addr_id = ? AND ea.id <= 99999 \
                   AND frames.protocol = 'TCP' \
                 ORDER BY ea.ns ASC, ea.id ASC \
                 LIMIT 32",
            )?;
            plan_stmt.bind(&[Value::Int(id_busy), Value::Int(id_rare)])?;
            let mut plan_lines = Vec::new();
            while let Some(row) = plan_stmt.next()? {
                if let Some(detail) = row.text_or_none(3)? {
                    plan_lines.push(detail);
                }
            }
            assert!(
                !plan_lines
                    .iter()
                    .any(|line| line.contains("TEMP B-TREE FOR ORDER BY")),
                "flow_neighbors plan must not use a temp B-tree sort: {plan_lines:?}"
            );
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn arrival_order_is_transactional_per_section_and_optional_for_old_indexes() -> Result<()> {
        let dir = TempDir::new("pa-ordered");
        let mut writer = Writer::create(&dir.0, "pcapng", true)?;
        let packet = eth_ipv4_tcp_frame([10,0,0,1], [10,0,0,2], 44044, 443, b"time");
        let mut ids = Vec::new();
        for (section, start, n) in [(0, 200, 130), (1, 0, 4), (0, 265, 130)] {
            let mut it = (0..n).map(|i| frame_at(section, i % 2, start + i128::from(i / 2), packet.clone()));
            let id = writer.next_id;
            let rows = writer.append(|| Ok(it.next()))? as i64;
            if section == 0 {
                ids.extend(id..id + rows);
            }
        }
        assert!(arrival_order::ordered(&writer.db, 0)?);
        assert!(arrival_order::ordered(&writer.db, 1)?);
        let history = History::open(&dir.0)?;
        let verify = |expected: &[i64]| -> Result<()> {
            history.snapshot(|snap| {
                let scope = Scope::Timed { section: 0, from: 0, to: 800 };
                for order in [Order::Arrival, Order::Newest] {
                    let filter = Filter { protocol: Some("TCP"), endpoint: None };
                    let mut actual = Vec::new();
                    let mut cursor = None;
                    loop {
                        let page = snap.page(scope, filter, order, cursor)?;
                        actual.extend(page.rows.iter().map(|row| row.id));
                        assert!(actual.len() <= expected.len());
                        let Some(next) = page.next else { break };
                        cursor = Some(next);
                    }
                    if matches!(order, Order::Newest) {
                        actual.reverse();
                    }
                    assert_eq!(actual, expected);
                }
                Ok(())
            })
        };
        verify(&ids)?;
        // A failed append must roll the order proof back with the packets.
        let mut aborted = Some(frame_at(0, 0, 3, packet.clone()));
        assert!(writer.append(|| aborted.take().map(Some).ok_or_else(|| "abort".into())).is_err());
        assert!(arrival_order::ordered(&writer.db, 0)?);
        verify(&ids)?;
        let mut late = [3, 500].into_iter().map(|ns| frame_at(0, 0, ns, packet.clone()));
        ids.extend(writer.next_id..writer.next_id + 2);
        assert_eq!(writer.append(|| Ok(late.next()))?, 2);
        assert!(!arrival_order::ordered(&writer.db, 0)?);
        assert!(arrival_order::ordered(&writer.db, 1)?);
        verify(&ids)?;
        writer.db.exec("DROP TABLE arrival_order")?;
        assert!(!arrival_order::ordered(&writer.db, 1)?);
        verify(&ids)
    }

    #[test]
    fn sparse_arrival_page_does_not_drop_the_65th_match_across_the_probe_boundary() -> Result<()> {
        let tcp = eth_ipv4_tcp_frame([10,0,0,1],[10,0,0,2],45000,443,b"test");
        let udp = eth_ipv4_udp_frame([10,0,0,1],[10,0,0,2],55000,53,b"test");
        for n in [64,65] {
            let mut selected=(0_i64..32).chain(11968..12000).collect::<Vec<_>>();
            if n == 65 { selected.insert(32,6000); }
            let mut frames=(0_i64..12000).map(|i|{
                let pkt=if selected.binary_search(&i).is_ok(){&tcp}else{&udp};
                frame_at(0,0,1000-i128::from(i%47),pkt.clone())
            });
            let dir=TempDir::new("pa-page-probe");
            let path=dir.0.clone();
            let mut writer=Writer::create(&path,"pcapng",false)?;
            writer.append(|| Ok(frames.next()))?;
            writer.seal(&completed_metadata())?;
            drop(writer);
            let db=History::open(&path)?;
            db.snapshot(|snapshot|{
                let scope=Scope::Timed{section:0,from:0,to:2000};
                let predicate=QueryExpr::All(vec![QueryExpr::Protocol("TCP".into())]);
                for order in [Order::Arrival,Order::Newest] {
                    let mut expected=selected.clone();
                    if matches!(order,Order::Newest){expected.reverse();}
                    let page=snapshot.page_expression(scope,&predicate,order,None)?;
                    assert_eq!(page.rows.iter().map(|r|r.id).collect::<Vec<_>>(),expected[..64]);
                    assert_eq!(page.next.is_some(),n==65);
                    if let Some(cursor)=page.next {
                        let page=snapshot.page_expression(scope,&predicate,order,Some(cursor))?;
                        assert_eq!(page.rows[0].id,expected[64]);
                        assert!(page.next.is_none());
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    #[test]
    fn seal_populates_stat1_and_protocol_expr_and_inline_page_reuse_work() -> Result<()> {
        let dir = TempDir::new("pa-hist-stat1-proto");
        let tcp_pkt = eth_ipv4_tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 45000, 443, b"hi");
        let udp_pkt = eth_ipv4_udp_frame([10, 0, 0, 1], [10, 0, 0, 2], 55000, 53, b"dns");
        let mut frames = Vec::with_capacity(80);
        for i in 0..80i128 {
            let pkt = if i % 2 == 0 {
                tcp_pkt.clone()
            } else {
                udp_pkt.clone()
            };
            frames.push(frame_at(0, 0, (i + 1) * 1_000, pkt));
        }

        let mut iter = frames.into_iter();
        let mut writer = Writer::create(&dir.0, "pcapng", false)?;
        writer.append(|| Ok(iter.next()))?;
        writer.seal(&completed_metadata())?;

        // Check simplified SQL generation for normal vs unrecognized protocol expressions.
        let mut values = Vec::new();
        let tcp_sql = compile_query_expr(&QueryExpr::Protocol("tcp".into()), &mut values, 0, None)?;
        assert_eq!(tcp_sql, "(frames.protocol=?)");
        assert_eq!(values.len(), 1);

        let mut bad_values = Vec::new();
        let malformed_sql = compile_query_expr(
            &QueryExpr::Protocol("Malformed/partial".into()),
            &mut bad_values,
            0,
            None,
        )?;
        assert_eq!(malformed_sql, "0");
        assert!(bad_values.is_empty());

        let mut lt_values = Vec::new();
        let linktype_sql = compile_query_expr(
            &QueryExpr::Protocol("linktype 258".into()),
            &mut lt_values,
            0,
            None,
        )?;
        assert_eq!(linktype_sql, "0");
        assert!(lt_values.is_empty());

        let history = History::open(&dir.0)?;
        history.snapshot(|snap| {
            // Verify sqlite_stat1 was populated during seal().
            let mut stat_stmt = snap.db.prepare("SELECT COUNT(*) FROM sqlite_stat1")?;
            let stat_rows = stat_stmt.next()?.unwrap().int(0)?;
            assert!(
                stat_rows > 0,
                "seal() should populate sqlite_stat1 statistics"
            );

            // Verify inline page retrieval across > PAGE_ROWS (reusing frame_extra statement).
            let scope = Scope::Timed {
                section: 0,
                from: 0,
                to: 1_000_000,
            };
            let page1 = snap.page(scope, Filter::default(), Order::Time, None)?;
            assert_eq!(page1.rows.len(), PAGE_ROWS);
            assert!(page1.next.is_some());
            let page2 = snap.page(scope, Filter::default(), Order::Time, page1.next)?;
            assert_eq!(page2.rows.len(), 80 - PAGE_ROWS);
            assert!(page2.next.is_none());

            // Verify unrecognized Protocol expr matches 0 rows and Not(...) matches all 80.
            let zero = snap.aggregate_expression(
                scope,
                &QueryExpr::Protocol("Malformed/partial".into()),
                1,
            )?;
            assert_eq!(zero[0].frames, 0);
            let all = snap.aggregate_expression(
                scope,
                &QueryExpr::Not(Box::new(QueryExpr::Protocol("LINKTYPE 99".into()))),
                1,
            )?;
            assert_eq!(all[0].frames, 80);

            Ok(())
        })?;
        Ok(())
    }

    fn explain_plan(db: &Db, sql: &str, binds: &[Value<'_>]) -> Result<Vec<String>> {
        let mut stmt = db.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
        stmt.bind(binds)?;
        let mut lines = Vec::new();
        while let Some(row) = stmt.next()? {
            if let Some(detail) = row.text_or_none(3)? {
                lines.push(detail);
            }
        }
        Ok(lines)
    }

    #[test]
    fn query_plans_use_covering_time_indexes_without_full_scans_or_temp_sorts() -> Result<()> {
        let dir = TempDir::new("pa-hist-query-plans");
        let mut frames = Vec::with_capacity(200);
        for i in 0..200u32 {
            let src = [10, 0, (i / 50) as u8, ((i % 50) + 1) as u8];
            let dst = [192, 168, 1, ((i % 10) + 1) as u8];
            let pkt = if i % 3 == 0 {
                eth_ipv4_udp_frame(src, dst, 40000 + i as u16, 53, b"dns")
            } else {
                eth_ipv4_tcp_frame(src, dst, 30000 + i as u16, 443, b"tcp")
            };
            let mut f = frame_at(0, 0, i128::from(i + 1) * 1_000_000, pkt);
            if i % 25 == 0 {
                f.observation.original_len += 16; // truncated
            }
            frames.push(f);
        }

        // Live writer (NO ANALYZE / NO sqlite_stat1) verifies query plans hold even without stats!
        let mut writer = Writer::create(&dir.0, "pcapng", true)?;
        let mut it = frames.into_iter();
        writer.append(|| Ok(it.next()))?;
        let history = History::open(&dir.0)?;
        history.snapshot(|snap| {
            // Confirm sqlite_stat1 does not exist on this un-analyzed live DB.
            assert!(
                snap.db
                    .prepare("SELECT 1 FROM sqlite_master WHERE name='sqlite_stat1'")?
                    .next()?
                    .is_none(),
                "live un-analyzed DB must not have sqlite_stat1"
            );

            // 1. Unfiltered zoomed histogram must use COVERING INDEX frame_time (section=? AND ns>? AND ns<?).
            let hist_plan = explain_plan(
                snap.db,
                "SELECT ((ns - ?) / ?) AS bin_idx, protocol, COUNT(*), SUM(frames.original_len) \
                 FROM frames INDEXED BY frame_time \
                 WHERE section=? AND ns>=? AND ns<? AND id<=? \
                 GROUP BY bin_idx, protocol ORDER BY bin_idx",
                &[
                    Value::Int(10_000_000),
                    Value::Int(1_000_000),
                    Value::Int(0),
                    Value::Int(10_000_000),
                    Value::Int(20_000_000),
                    Value::Int(snap.ceiling),
                ],
            )?;
            assert!(
                hist_plan.iter().any(|l| l.contains("COVERING INDEX frame_time")
                    && l.contains("section=?")
                    && l.contains("ns>")),
                "unfiltered zoomed histogram must use covering frame_time range scan: {hist_plan:?}"
            );
            assert!(
                !hist_plan.iter().any(|l| l.contains("frame_protocol")),
                "unfiltered zoomed histogram must not scan frame_protocol: {hist_plan:?}"
            );

            // Verify actual zoomed histogram results.
            let bins = snap.fixed_protocol_buckets(
                0,
                10_000_000,
                20_000_000,
                2_000_000,
                None,
                || false,
            )?;
            let total: u64 = bins.iter().flat_map(|b| b.counts.values()).copied().sum();
            assert_eq!(total, 10);

            // 2. top_endpoints must use COVERING INDEX endpoint_postings_time (no full-section PK scan).
            let ep_plan = explain_plan(
                snap.db,
                "SELECT a.address, agg.f_cnt, agg.b_cnt \
                 FROM ( \
                     SELECT ep_top.addr_id AS addr_id, COUNT(*) AS f_cnt, COALESCE(SUM(frames.caplen), 0) AS b_cnt \
                     FROM frames \
                     INNER JOIN endpoint_postings AS ep_top \
                         ON ep_top.section = frames.section AND ep_top.ns = frames.ns AND ep_top.id = frames.id \
                     WHERE frames.section=? AND frames.id<=? AND frames.ns>=? AND frames.ns<? \
                       AND ep_top.section=? AND ep_top.id<=? AND ep_top.ns>=? AND ep_top.ns<? \
                     GROUP BY ep_top.addr_id \
                     ORDER BY b_cnt DESC, f_cnt DESC, ep_top.addr_id ASC LIMIT ? \
                 ) AS agg \
                 INNER JOIN addresses AS a ON a.addr_id = agg.addr_id \
                 ORDER BY agg.b_cnt DESC, agg.f_cnt DESC, a.address ASC",
                &[
                    Value::Int(0),
                    Value::Int(snap.ceiling),
                    Value::Int(10_000_000),
                    Value::Int(20_000_000),
                    Value::Int(0),
                    Value::Int(snap.ceiling),
                    Value::Int(10_000_000),
                    Value::Int(20_000_000),
                    Value::Int(64),
                ],
            )?;
            assert!(
                ep_plan
                    .iter()
                    .any(|l| l.contains("COVERING INDEX endpoint_postings_time")),
                "top_endpoints must use covering endpoint_postings_time index: {ep_plan:?}"
            );
            assert!(
                !ep_plan.iter().any(|l| l.contains("PRIMARY KEY (section=?)")),
                "top_endpoints must not scan entire section in endpoint_postings PK: {ep_plan:?}"
            );
            let top = snap.top_endpoints(
                0,
                10_000_000,
                20_000_000,
                QueryFilter::Basic(Filter::default()),
                16,
            )?;
            assert!(!top.is_empty());

            // 3. diagnostics_summary sample queries must not temp-sort when arrival-ordered.
            assert!(arrival_order::ordered(snap.db, 0)?);
            let diag_binds = [
                Value::Int(0),
                Value::Int(snap.ceiling),
                Value::Int(10_000_000),
                Value::Int(100_000_000),
                Value::Int(16),
            ];
            for sql in [
                "SELECT frames.id FROM frames INDEXED BY frame_time \
                 WHERE frames.section=? AND frames.id<=? AND frames.ns>=? AND frames.ns<? \
                   AND frames.caplen < frames.original_len \
                 ORDER BY frames.ns ASC, frames.id ASC LIMIT ?",
                "SELECT frames.id FROM frames INDEXED BY frame_time \
                 WHERE frames.section=? AND frames.id<=? AND frames.ns>=? AND frames.ns<? \
                   AND frames.protocol LIKE 'Malformed%' \
                 ORDER BY frames.ns ASC, frames.id ASC LIMIT ?",
                "SELECT frames.id, frames.linktype, frames.caplen, frames.segment, frames.raw_offset, fx_chk.bytes \
                 FROM frames INDEXED BY frame_time \
                 LEFT JOIN frame_extra AS fx_chk ON fx_chk.id = frames.id \
                 WHERE frames.section=? AND frames.id<=? AND frames.ns>=? AND frames.ns<? \
                 ORDER BY frames.ns ASC, frames.id ASC LIMIT ?",
            ] {
                let plan = explain_plan(snap.db, sql, &diag_binds)?;
                assert!(
                    !plan.iter().any(|l| l.contains("TEMP B-TREE FOR ORDER BY")),
                    "diagnostics_summary plan must not temp-sort when arrival-ordered: {plan:?}"
                );
            }
            let diag = snap.diagnostics_summary(
                0,
                1_000_000,
                201_000_000,
                QueryFilter::Basic(Filter::default()),
                32,
            )?;
            assert_eq!(diag.truncated_frames, 8);
            assert_eq!(diag.sample_truncated_ids, vec![1, 26, 51, 76, 101, 126, 151, 176]);
            assert_eq!(diag.bad_checksum_sampled, 32);
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn sealed_offline_db_uses_delete_journal_mode_and_opens_readonly_dir() -> Result<()> {
        let dir = TempDir::new("pa-hist-sealed-delete");
        let pkt = eth_ipv4_tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 45000, 443, b"ro");
        let mut frames = (0..10i128)
            .map(|i| frame_at(0, 0, (i + 1) * 1_000_000, pkt.clone()))
            .collect::<Vec<_>>()
            .into_iter();
        let mut writer = Writer::create(&dir.0, "pcapng", false)?;
        writer.append(|| Ok(frames.next()))?;
        writer.seal(&completed_metadata())?;
        let mut mode_stmt = writer.db.prepare("PRAGMA journal_mode")?;
        assert_eq!(
            mode_stmt.next()?.unwrap().text_or_none(0)?.as_deref(),
            Some("delete")
        );
        drop(mode_stmt);
        drop(writer);
        assert!(!dir.0.join("history.sqlite3-wal").exists());
        assert!(!dir.0.join("history.sqlite3-shm").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o500))?;
            let read_result = (|| -> Result<()> {
                let history = History::open(&dir.0)?;
                history.snapshot(|snap| {
                    assert_eq!(snap.inventory()?.frames, 10);
                    let top = snap.top_endpoints(
                        0,
                        0,
                        20_000_000,
                        QueryFilter::Basic(Filter::default()),
                        8,
                    )?;
                    assert!(!top.is_empty());
                    Ok(())
                })
            })();
            let _ = fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700));
            read_result?;
            assert!(!dir.0.join("history.sqlite3-shm").exists());
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn finish_external_populates_stat1_and_delete_journal_mode() -> Result<()> {
        let dir = TempDir::new("pa-hist-finish-ext-stat1");
        let pkt = eth_ipv4_tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 45000, 443, b"ext");
        let mut frames = (0..12i128)
            .map(|i| frame_at(0, 0, (i + 1) * 1_000_000, pkt.clone()))
            .collect::<Vec<_>>()
            .into_iter();
        let mut writer = Writer::create_external(&dir.0, 16 << 20)?;
        writer.append(|| Ok(frames.next()))?;
        writer.finish_external(12)?;

        let history = History::open(&dir.0)?;
        history.snapshot(|snap| {
            let mut mode_stmt = snap.db.prepare("PRAGMA journal_mode")?;
            assert_eq!(
                mode_stmt.next()?.unwrap().text_or_none(0)?.as_deref(),
                Some("delete")
            );
            drop(mode_stmt);
            let mut stat_stmt = snap.db.prepare("SELECT COUNT(*) FROM sqlite_stat1")?;
            assert!(
                stat_stmt.next()?.unwrap().int(0)? > 0,
                "finish_external should populate sqlite_stat1"
            );
            Ok(())
        })
    }

    #[test]
    fn process_summary_pairs_effective_and_primary_roles_without_mixing() -> Result<()> {
        let dir = TempDir::new("pa-hist-proc-pair");
        let pkt = eth_ipv4_tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 50000, 443, b"proc");

        let mut f1 = frame_at(0, 0, 1_000, pkt.clone());
        f1.attribution = Some(ProcessAttribution {
            process: Some(ProcessIdentity {
                pid: Some(100),
                name: Some("parent".into()),
            }),
            effective_process: Some(ProcessIdentity {
                pid: Some(200),
                name: None,
            }),
        });
        let mut f2 = frame_at(0, 0, 2_000, pkt.clone());
        f2.attribution = Some(ProcessAttribution {
            process: Some(ProcessIdentity {
                pid: Some(100),
                name: Some("parent".into()),
            }),
            effective_process: Some(ProcessIdentity {
                pid: None,
                name: Some("helper".into()),
            }),
        });
        let mut f3 = frame_at(0, 0, 3_000, pkt.clone());
        f3.attribution = Some(ProcessAttribution {
            process: Some(ProcessIdentity {
                pid: Some(300),
                name: Some("only_primary".into()),
            }),
            effective_process: None,
        });

        let mut frames = vec![f1, f2, f3].into_iter();
        let mut writer = Writer::create(&dir.0, "pcapng", false)?;
        writer.append(|| Ok(frames.next()))?;
        writer.seal(&completed_metadata())?;

        let history = History::open(&dir.0)?;
        history.snapshot(|snap| {
            let rows = snap.process_summary(
                0,
                0,
                10_000,
                QueryFilter::Basic(Filter::default()),
                16,
            )?;
            let pairs: Vec<(Option<i32>, Option<String>)> =
                rows.into_iter().map(|r| (r.pid, r.name)).collect();
            assert!(pairs.contains(&(Some(200), None)), "got {pairs:?}");
            assert!(
                pairs.contains(&(None, Some("helper".into()))),
                "got {pairs:?}"
            );
            assert!(
                pairs.contains(&(Some(300), Some("only_primary".into()))),
                "got {pairs:?}"
            );
            assert!(
                !pairs.contains(&(Some(200), Some("parent".into()))),
                "effective PID must never inherit primary process name: {pairs:?}"
            );
            assert!(
                !pairs.contains(&(Some(100), Some("helper".into()))),
                "effective name must never inherit primary PID: {pairs:?}"
            );
            Ok(())
        })
    }

    #[test]
    fn topology_relationships_resolves_overflow_timestamps_in_pass_two() -> Result<()> {
        let dir = TempDir::new("pa-hist-topo-overflow");
        let max = i128::from(i64::MAX);
        let min = i128::from(i64::MIN);
        let pkt = eth_ipv4_tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 45000, 443, b"topo");
        let mut frames = vec![
            frame_at(0, 0, max + 150, pkt.clone()),
            frame_at(0, 0, max + 350, pkt.clone()),
            frame_at(1, 0, min - 350, pkt.clone()),
            frame_at(1, 0, min - 150, pkt.clone()),
        ]
        .into_iter();
        let mut writer = Writer::create(&dir.0, "pcapng", false)?;
        writer.append(|| Ok(frames.next()))?;
        writer.seal(&completed_metadata())?;

        let history = History::open(&dir.0)?;
        let cancel = std::sync::atomic::AtomicBool::new(false);
        history.snapshot(|snap| {
            let view_hi = topology::View {
                mode: topology::Mode::Ip,
                rank: topology::Rank::Bytes,
                page: 0,
                cards: [8, 8],
                interval: (max + 100, max + 400),
                edges_ns: vec![max + 100, max + 250, max + 400],
                focus: None,
                through: None,
                search: String::new(),
            };
            let q_hi = crate::workbench::Query {
                section: 0,
                from: max + 100,
                to: max + 400,
                filter: crate::workbench::Predicate::Protocol(None),
            };
            let sum_hi = snap.relationships(q_hi, &view_hi, &cancel, 64)?;
            assert_eq!(sum_hi.links.len(), 1);
            assert_eq!(sum_hi.links[0].count.frames, 2);
            assert_eq!(
                sum_hi.sides[0].visible[0].buckets[0]
                    .packets
                    .iter()
                    .sum::<u64>(),
                1
            );
            assert_eq!(
                sum_hi.sides[0].visible[0].buckets[1]
                    .packets
                    .iter()
                    .sum::<u64>(),
                1
            );

            let view_lo = topology::View {
                mode: topology::Mode::Ip,
                rank: topology::Rank::Bytes,
                page: 0,
                cards: [8, 8],
                interval: (min - 400, min - 100),
                edges_ns: vec![min - 400, min - 250, min - 100],
                focus: None,
                through: None,
                search: String::new(),
            };
            let q_lo = crate::workbench::Query {
                section: 1,
                from: min - 400,
                to: min - 100,
                filter: crate::workbench::Predicate::Protocol(None),
            };
            let sum_lo = snap.relationships(q_lo, &view_lo, &cancel, 64)?;
            assert_eq!(sum_lo.links.len(), 1);
            assert_eq!(sum_lo.links[0].count.frames, 2);
            assert_eq!(
                sum_lo.sides[0].visible[0].buckets[0]
                    .packets
                    .iter()
                    .sum::<u64>(),
                1
            );
            assert_eq!(
                sum_lo.sides[0].visible[0].buckets[1]
                    .packets
                    .iter()
                    .sum::<u64>(),
                1
            );
            Ok(())
        })
    }

    #[test]
    fn history_interruptible_respects_cancellation_flag() -> Result<()> {
        let dir = TempDir::new("pa-hist-interruptible");
        let pkt = eth_ipv4_tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 45000, 443, b"cancel");
        let mut frames = vec![frame_at(0, 0, 1_000, pkt)].into_iter();
        let mut writer = Writer::create(&dir.0, "pcapng", false)?;
        writer.append(|| Ok(frames.next()))?;
        writer.seal(&completed_metadata())?;

        let history = History::open(&dir.0)?;
        let cancelled = std::sync::atomic::AtomicBool::new(true);
        assert!(history
            .interruptible(&cancelled, || history.snapshot(|s| s.inventory()))
            .is_err());
        cancelled.store(false, std::sync::atomic::Ordering::Relaxed);
        let inv = history.interruptible(&cancelled, || {
            history.snapshot(|s| s.interruptible(&cancelled, || s.inventory()))
        })?;
        assert_eq!(inv.frames, 1);
        Ok(())
    }
}
