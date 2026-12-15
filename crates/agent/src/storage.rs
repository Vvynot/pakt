//! Bounded, single-writer capture storage. Each segment is an ordinary
//! nanosecond-resolution Ethernet PCAP; `index` contains fixed 32-byte entries.
//! IDs are zero-based index ordinals and remain stable after reopening.
//!
//! The caller must serialize all writers and account for external exports in
//! their destination budget. No files are ever rolled over or deleted here.
use protocol_analyzer_core::PacketDirection;
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
};
#[cfg(any(target_os = "linux", target_os = "windows", test))]
use std::{
    fs::{self, OpenOptions},
    io::{BufReader, Read, Seek, SeekFrom, Write},
};

#[cfg(unix)]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(windows)]
fn read_exact_at(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match file.seek_read(buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            Ok(n) => {
                buf = &mut buf[n..];
                offset = offset.checked_add(n as u64).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "file offset overflow")
                })?;
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

const ENTRY: u64 = 32;
const META_ENTRY: u64 = 32;
const HEADER: u64 = 24;
const MAX_FRAME: usize = 65_535;
#[cfg(all(test, target_os = "linux"))]
pub(crate) static TEST_FAIL_INDEX_SYNC: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
#[cfg(test)]
const MAX_SCAN: u64 = 4096;
#[cfg(test)]
const MAX_PAGE: usize = 256;

#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    #[cfg(any(target_os = "linux", target_os = "windows", test))]
    Quota,
    Invalid(&'static str),
}
impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            #[cfg(any(target_os = "linux", target_os = "windows", test))]
            Self::Quota => write!(f, "capture disk quota reached"),
            Self::Invalid(s) => write!(f, "{s}"),
        }
    }
}
impl std::error::Error for StoreError {}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FrameMeta {
    pub pid: Option<i32>,
    pub process_name: Option<String>,
    pub direction: Option<PacketDirection>,
}

impl FrameMeta {
    pub fn is_empty(&self) -> bool {
        self.pid.is_none()
            && self.process_name.as_deref().is_none_or(str::is_empty)
            && self.direction.is_none()
    }

    #[cfg(any(target_os = "linux", target_os = "windows", test))]
    pub fn encode(&self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[0..4].copy_from_slice(&self.pid.unwrap_or(-1).to_le_bytes());
        bytes[4] = match self.direction {
            None => 0,
            Some(PacketDirection::Inbound) => 1,
            Some(PacketDirection::Outbound) => 2,
        };
        if let Some(name) = self.process_name.as_deref() {
            let mut end = name.len().min(26);
            while end > 0 && !name.is_char_boundary(end) {
                end -= 1;
            }
            bytes[5] = end as u8;
            bytes[6..6 + end].copy_from_slice(&name.as_bytes()[..end]);
        }
        bytes
    }

    pub fn decode(bytes: [u8; 32]) -> Self {
        let raw_pid = i32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let pid = (raw_pid > 0).then_some(raw_pid);
        let direction = match bytes[4] {
            1 => Some(PacketDirection::Inbound),
            2 => Some(PacketDirection::Outbound),
            _ => None,
        };
        let name_len = bytes[5] as usize;
        let process_name = if name_len > 0 && name_len <= 26 {
            std::str::from_utf8(&bytes[6..6 + name_len])
                .ok()
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        } else {
            None
        };
        Self {
            pid,
            process_name,
            direction,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub id: u64,
    pub timestamp_ns: u64,
    pub original_len: u32,
    pub data: Vec<u8>,
    pub meta: Option<FrameMeta>,
}
#[cfg(test)]
#[derive(Debug)]
struct Page {
    pub records: Vec<Record>,
    pub next: Option<u64>,
}
#[cfg(test)]
#[derive(Debug)]
struct Buckets {
    pub counts: Vec<u64>,
    pub next: Option<u64>,
}
#[derive(Clone, Copy)]
struct Entry {
    segment: u64,
    offset: u64,
    timestamp_ns: u64,
    caplen: u32,
    origlen: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct IndexedRecord {
    pub(crate) id: u64,
    pub(crate) timestamp_ns: u64,
    pub(crate) captured_len: u32,
    entry: Entry,
}
#[cfg(unix)]
impl IndexedRecord {
    pub(crate) fn original_len(&self) -> u32 {
        self.entry.origlen
    }
}
const MAX_INDEX_PAGE: usize = 256;

/// Stack-backed raw index page, reusable across an entire range query.
pub(crate) struct IndexPage {
    bytes: [u8; MAX_INDEX_PAGE * ENTRY as usize],
    first: u64,
    len: usize,
    bounds: Option<(u64, u64)>,
}

impl IndexPage {
    pub(crate) fn new() -> Self {
        Self {
            bytes: [0; MAX_INDEX_PAGE * ENTRY as usize],
            first: 0,
            len: 0,
            bounds: None,
        }
    }
    pub(crate) fn len(&self) -> usize {
        self.len
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub(crate) fn bounds(&self) -> Option<(u64, u64)> {
        self.bounds
    }
    pub(crate) fn timestamps(&self) -> impl Iterator<Item = u64> + '_ {
        self.bytes[..self.len * ENTRY as usize]
            .chunks_exact(ENTRY as usize)
            .map(|bytes| u64::from_le_bytes(bytes[16..24].try_into().expect("aligned timestamp")))
    }
    pub(crate) fn iter(&self) -> impl DoubleEndedIterator<Item = IndexedRecord> + '_ {
        self.bytes[..self.len * ENTRY as usize]
            .chunks_exact(ENTRY as usize)
            .enumerate()
            .map(move |(offset, bytes)| {
                let entry = Entry::decode(bytes.try_into().expect("aligned index page"));
                IndexedRecord {
                    id: self.first + offset as u64,
                    timestamp_ns: entry.timestamp_ns,
                    captured_len: entry.caplen,
                    entry,
                }
            })
    }
}
impl Entry {
    fn validate_bounds(self) -> Result<(), StoreError> {
        let entry = self;
        if entry.caplen as usize > MAX_FRAME
            || entry.caplen > entry.origlen
            || entry.offset < HEADER
        {
            return Err(StoreError::Invalid("corrupt index"));
        }
        entry.offset.checked_add(16 + u64::from(entry.caplen))
            .ok_or(StoreError::Invalid("packet offset overflow"))?;
        Ok(())
    }

    fn validate_header(self, packet: &[u8; 16]) -> Result<(), StoreError> {
        let entry = self;
        let sec = u32::from_le_bytes(packet[0..4].try_into().unwrap()) as u64;
        let sub = u32::from_le_bytes(packet[4..8].try_into().unwrap()) as u64;
        let cap = u32::from_le_bytes(packet[8..12].try_into().unwrap());
        let orig = u32::from_le_bytes(packet[12..16].try_into().unwrap());
        if sub >= 1_000_000_000
            || sec * 1_000_000_000 + sub != entry.timestamp_ns
            || cap != entry.caplen
            || orig != entry.origlen
        {
            return Err(StoreError::Invalid("index and packet disagree"));
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "windows", test))]
    fn encode(self) -> [u8; 32] {
        let mut b = [0; 32];
        b[0..8].copy_from_slice(&self.segment.to_le_bytes());
        b[8..16].copy_from_slice(&self.offset.to_le_bytes());
        b[16..24].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        b[24..28].copy_from_slice(&self.caplen.to_le_bytes());
        b[28..32].copy_from_slice(&self.origlen.to_le_bytes());
        b
    }
    fn decode(b: [u8; 32]) -> Self {
        Self {
            segment: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            offset: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            timestamp_ns: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            caplen: u32::from_le_bytes(b[24..28].try_into().unwrap()),
            origlen: u32::from_le_bytes(b[28..32].try_into().unwrap()),
        }
    }
}
#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn directory_bytes(path: &Path) -> Result<u64, StoreError> {
    let mut sum = 0u64;
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if !ty.is_file() {
            return Err(StoreError::Invalid(
                "unexpected non-file in capture directory",
            ));
        }
        sum = sum
            .checked_add(entry.metadata()?.len())
            .ok_or(StoreError::Invalid("size overflow"))?;
    }
    Ok(sum)
}
pub(crate) fn segment_path(dir: &Path, n: u64) -> PathBuf {
    dir.join(format!("segment-{n:016x}.pcap"))
}

// The index is authoritative, but a complete entry is not necessarily a
// valid entry after an interrupted or failed write. Validate every locator
// and packet header without reading packet bodies into memory. Unindexed raw
// tails remain untouched. Segment IDs can skip orphaned segments.
#[cfg(any(target_os = "linux", target_os = "windows", test))]
fn validate_prefix(dir: &Path, index: &File, count: u64, linktype: u32) -> Result<(), StoreError> {
    let mut entries = BufReader::new(index.try_clone()?);
    entries.seek(SeekFrom::Start(0))?;
    let mut current: Option<(u64, File, u64, u64)> = None;
    let expected_header = header(linktype);
    for _ in 0..count {
        let mut bytes = [0; 32];
        entries.read_exact(&mut bytes)?;
        let e = Entry::decode(bytes);
        if e.caplen as usize > MAX_FRAME || e.caplen > e.origlen {
            return Err(StoreError::Invalid("corrupt index length"));
        }
        if current.as_ref().map(|x| x.0) != Some(e.segment) {
            if current.as_ref().is_some_and(|x| e.segment <= x.0) || e.offset != HEADER {
                return Err(StoreError::Invalid("corrupt index segment order"));
            }
            let mut file = File::open(segment_path(dir, e.segment))?;
            let len = file.metadata()?.len();
            let mut h = [0; 24];
            file.read_exact(&mut h)?;
            if h != expected_header {
                return Err(StoreError::Invalid("invalid segment header"));
            }
            current = Some((e.segment, file, len, HEADER));
        }
        let (_, file, len, next) = current.as_mut().unwrap();
        let end = e
            .offset
            .checked_add(16 + u64::from(e.caplen))
            .ok_or(StoreError::Invalid("corrupt index offset"))?;
        if e.offset != *next || end > *len {
            return Err(StoreError::Invalid(
                "index points outside committed packet prefix",
            ));
        }
        file.seek(SeekFrom::Start(e.offset))?;
        let mut p = [0u8; 16];
        file.read_exact(&mut p)?;
        let sec = u32::from_le_bytes(p[0..4].try_into().unwrap()) as u64;
        let sub = u32::from_le_bytes(p[4..8].try_into().unwrap()) as u64;
        let cap = u32::from_le_bytes(p[8..12].try_into().unwrap());
        let orig = u32::from_le_bytes(p[12..16].try_into().unwrap());
        if sub >= 1_000_000_000
            || sec * 1_000_000_000 + sub != e.timestamp_ns
            || cap != e.caplen
            || orig != e.origlen
        {
            return Err(StoreError::Invalid("index and packet disagree"));
        }
        *next = end;
    }
    Ok(())
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn sync_dir(dir: &Path) -> Result<(), StoreError> {
    File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(windows)]
fn sync_dir(_dir: &Path) -> Result<(), StoreError> {
    Ok(())
}

fn header(linktype: u32) -> [u8; 24] {
    let mut h = [0u8; 24];
    h[0..4].copy_from_slice(&[0x4d, 0x3c, 0xb2, 0xa1]);
    h[4..6].copy_from_slice(&2u16.to_le_bytes());
    h[6..8].copy_from_slice(&4u16.to_le_bytes());
    h[16..20].copy_from_slice(&(MAX_FRAME as u32).to_le_bytes());
    h[20..24].copy_from_slice(&linktype.to_le_bytes());
    h
}

#[cfg(any(target_os = "linux", target_os = "windows", test))]
pub struct Store {
    dir: PathBuf,
    linktype: u32,
    index: File,
    meta_file: Option<File>,
    meta_charged_len: u64,
    meta_dirty: bool,
    quota: u64,
    segment_limit: u64,
    count: u64,
    segment: u64,
    active: Option<File>,
    active_len: u64,
    used: u64,
    sealed: u64,
    pending: Vec<Entry>,
    pending_meta: Vec<FrameMeta>,
    #[cfg(test)]
    fault: Option<u8>,
}
#[cfg(any(target_os = "linux", target_os = "windows", test))]
impl Store {
    /// Create an empty session, or reopen an existing one. Segment sizes and quota
    /// include the index and every regular file in this directory. This requires
    /// exclusive application-level ownership of the session directory.
    #[cfg(test)]
    pub fn open(dir: impl AsRef<Path>, quota: u64, segment_limit: u64) -> Result<Self, StoreError> {
        Self::open_with_linktype(dir, quota, segment_limit, 1)
    }

    pub fn open_with_linktype(
        dir: impl AsRef<Path>,
        quota: u64,
        segment_limit: u64,
        linktype: u32,
    ) -> Result<Self, StoreError> {
        let dir = dir.as_ref().to_path_buf();
        let new_dir = !dir.exists();
        fs::create_dir_all(&dir)?;
        if new_dir {
            if let Some(parent) = dir.parent() {
                sync_dir(parent)?;
            }
        }
        if segment_limit < HEADER + 16 || quota < HEADER + ENTRY + 16 {
            return Err(StoreError::Invalid("quota or segment limit too small"));
        }
        let mut used = directory_bytes(&dir)?;
        let index_path = dir.join("index");
        let new_index = !index_path.exists();
        if new_index {
            for entry in fs::read_dir(&dir)? {
                if entry?.file_name().to_string_lossy().starts_with("segment-") {
                    return Err(StoreError::Invalid("segments exist without index"));
                }
            }
        }
        let index = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(index_path)?;
        if new_index {
            index.sync_all()?;
            sync_dir(&dir)?;
        }
        let len = index.metadata()?.len();
        let count = len / ENTRY;
        validate_prefix(&dir, &index, count, linktype)?;
        // A process may die while writing the last fixed-size index entry. Only
        // whole entries are committed. No capture data is discarded on recovery.
        if len % ENTRY != 0 {
            index.set_len(len - len % ENTRY)?;
            index.sync_all()?;
            used -= len % ENTRY;
        }
        let meta_path = dir.join("meta");
        let (meta_file, meta_charged_len) = if meta_path.exists() {
            let file = OpenOptions::new().read(true).write(true).open(&meta_path)?;
            let meta_len = file.metadata()?.len();
            let aligned = (meta_len - meta_len % META_ENTRY).min(count * META_ENTRY);
            if meta_len != aligned {
                file.set_len(aligned)?;
                file.sync_all()?;
                used -= meta_len - aligned;
            }
            (Some(file), aligned)
        } else {
            (None, 0)
        };
        let mut highest = None;
        for item in fs::read_dir(&dir)? {
            let name = item?.file_name();
            let name = name.to_string_lossy();
            if let Some(hex) = name
                .strip_prefix("segment-")
                .and_then(|s| s.strip_suffix(".pcap"))
            {
                if hex.len() == 16 {
                    if let Ok(n) = u64::from_str_radix(hex, 16) {
                        highest = Some(highest.map_or(n, |h: u64| h.max(n)));
                    }
                }
            }
        }
        // Always begin a fresh segment after reopen: unindexed tail bytes from an
        // interrupted write remain intact and charged to the quota.
        let segment = match highest {
            Some(n) => n
                .checked_add(1)
                .ok_or(StoreError::Invalid("segment id overflow"))?,
            None => 0,
        };
        let sealed = if count == 0 {
            0
        } else {
            read_entry(&index, count, count - 1)?
                .segment
                .checked_add(1)
                .ok_or(StoreError::Invalid("segment id overflow"))?
        };
        Ok(Self {
            dir,
            linktype,
            index,
            meta_file,
            meta_charged_len,
            meta_dirty: false,
            quota,
            segment_limit,
            count,
            segment,
            active: None,
            active_len: 0,
            used,
            sealed,
            pending: Vec::new(),
            pending_meta: Vec::new(),
            #[cfg(test)]
            fault: None,
        })
    }
    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn used_bytes(&self) -> u64 {
        self.used
    }
    pub fn sealed_segments(&self) -> u64 {
        self.sealed
    }

    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    pub fn would_rotate(&self, len: usize) -> bool {
        self.active.is_some()
            && self.active_len.saturating_add(16 + len as u64) > self.segment_limit
    }

    /// Commit raw bytes before publishing any buffered index entries.
    /// On error the caller must stop and never retry on this Store.
    pub fn commit(&mut self) -> Result<(), StoreError> {
        self.commit_buffered(true)
    }

    /// Flush buffered index/meta entries into the OS page cache, optionally
    /// running the durable `sync_data()` barrier on segment, meta, and index files.
    pub fn commit_buffered(&mut self, sync: bool) -> Result<(), StoreError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        if sync {
            #[cfg(test)]
            if self.fault == Some(1) {
                return Err(StoreError::Io(io::Error::other(
                    "injected data sync failure",
                )));
            }
            self.active
                .as_mut()
                .ok_or(StoreError::Invalid("missing active segment"))?
                .sync_data()?;
        } else if self.active.is_none() {
            return Err(StoreError::Invalid("missing active segment"));
        }
        if !self.pending_meta.is_empty() {
            let meta_file = self
                .meta_file
                .as_mut()
                .ok_or(StoreError::Invalid("missing meta sidecar"))?;
            let meta_offset = self
                .count
                .checked_mul(META_ENTRY)
                .ok_or(StoreError::Invalid("meta offset overflow"))?;
            meta_file.seek(SeekFrom::Start(meta_offset))?;
            let mut encoded_meta =
                Vec::with_capacity(self.pending_meta.len() * META_ENTRY as usize);
            for meta in &self.pending_meta {
                encoded_meta.extend_from_slice(&meta.encode());
            }
            meta_file.write_all(&encoded_meta)?;
            if sync {
                meta_file.sync_data()?;
                self.meta_dirty = false;
            } else {
                self.meta_dirty = true;
            }
        } else if sync && self.meta_dirty {
            if let Some(meta_file) = self.meta_file.as_mut() {
                meta_file.sync_data()?;
            }
            self.meta_dirty = false;
        }
        self.index.seek(SeekFrom::Start(self.count * ENTRY))?;
        let mut encoded = Vec::with_capacity(self.pending.len() * ENTRY as usize);
        for entry in &self.pending {
            encoded.extend_from_slice(&entry.encode());
        }
        self.index.write_all(&encoded)?;
        if sync {
            #[cfg(all(test, target_os = "linux"))]
            if TEST_FAIL_INDEX_SYNC.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(StoreError::Io(io::Error::other(
                    "injected index sync failure",
                )));
            }
            #[cfg(test)]
            if self.fault == Some(2) {
                return Err(StoreError::Io(io::Error::other(
                    "injected index sync failure",
                )));
            }
            self.index.sync_data()?;
        }
        self.count += self.pending.len() as u64;
        self.pending.clear();
        self.pending_meta.clear();
        Ok(())
    }

    /// Durably sync previously committed (page-cache visible) active segment,
    /// meta sidecar, and index files even when no new pending records exist.
    pub fn sync_committed(&mut self) -> Result<(), StoreError> {
        #[cfg(test)]
        if self.fault == Some(1) {
            return Err(StoreError::Io(io::Error::other(
                "injected data sync failure",
            )));
        }
        if let Some(active) = self.active.as_mut() {
            active.sync_data()?;
        }
        if let Some(meta_file) = self.meta_file.as_mut() {
            meta_file.sync_data()?;
        }
        self.meta_dirty = false;
        #[cfg(all(test, target_os = "linux"))]
        if TEST_FAIL_INDEX_SYNC.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(StoreError::Io(io::Error::other(
                "injected index sync failure",
            )));
        }
        #[cfg(test)]
        if self.fault == Some(2) {
            return Err(StoreError::Io(io::Error::other(
                "injected index sync failure",
            )));
        }
        self.index.sync_data()?;
        Ok(())
    }

    pub fn seal(&mut self) -> Result<(), StoreError> {
        self.commit()?;
        if let Some(active) = self.active.take() {
            active.sync_data()?;
        }
        if let Some(meta_file) = self.meta_file.as_mut() {
            meta_file.sync_data()?;
        }
        self.meta_dirty = false;
        self.index.sync_data()?;
        self.used = directory_bytes(&self.dir)?;
        if let Some(meta_file) = self.meta_file.as_ref() {
            self.meta_charged_len = meta_file.metadata()?.len();
        }
        if self.count != 0 {
            self.sealed = read_entry(&self.index, self.count, self.count - 1)?
                .segment
                .checked_add(1)
                .ok_or(StoreError::Invalid("segment id overflow"))?;
        }
        Ok(())
    }

    /// On success the packet and its index entry have both been synced. A write
    /// failure must cause the caller to stop capturing and reopen before reuse.
    #[cfg(test)]
    pub fn append(
        &mut self,
        timestamp_ns: u64,
        original_len: u32,
        data: &[u8],
    ) -> Result<u64, StoreError> {
        self.append_buffered(timestamp_ns, original_len, data)?;
        self.commit()?;
        Ok(self.count - 1)
    }

    #[cfg(test)]
    pub fn append_buffered(
        &mut self,
        timestamp_ns: u64,
        original_len: u32,
        data: &[u8],
    ) -> Result<(), StoreError> {
        self.append_buffered_inner(timestamp_ns, original_len, data, None)
    }

    pub fn append_buffered_with_meta(
        &mut self,
        timestamp_ns: u64,
        original_len: u32,
        data: &[u8],
        meta: Option<FrameMeta>,
    ) -> Result<(), StoreError> {
        self.append_buffered_inner(timestamp_ns, original_len, data, Some(meta))
    }

    fn append_buffered_inner(
        &mut self,
        timestamp_ns: u64,
        original_len: u32,
        data: &[u8],
        with_meta: Option<Option<FrameMeta>>,
    ) -> Result<(), StoreError> {
        if data.len() > MAX_FRAME || data.len() > original_len as usize {
            return Err(StoreError::Invalid("invalid captured length"));
        }
        let sec = timestamp_ns / 1_000_000_000;
        if sec > u32::MAX as u64 {
            return Err(StoreError::Invalid("timestamp outside PCAP range"));
        }
        let packet = 16u64 + data.len() as u64;
        if HEADER + packet > self.segment_limit {
            return Err(StoreError::Invalid("packet exceeds segment limit"));
        }
        let new_segment = self.active.is_none() || self.active_len + packet > self.segment_limit;
        if new_segment && !self.pending.is_empty() {
            return Err(StoreError::Invalid(
                "commit pending records before segment rotation",
            ));
        }
        let (meta_extra, next_meta_end) = if with_meta.is_some() {
            let next_end = self
                .count
                .checked_add(self.pending.len() as u64)
                .and_then(|n| n.checked_add(1))
                .and_then(|n| n.checked_mul(META_ENTRY))
                .ok_or(StoreError::Invalid("meta offset overflow"))?;
            let extra = if self.meta_file.is_none() {
                next_end
            } else {
                next_end.saturating_sub(self.meta_charged_len)
            };
            (extra, Some(next_end))
        } else {
            (0, None)
        };
        let extra = packet
            .checked_add(ENTRY)
            .and_then(|n| n.checked_add(if new_segment { HEADER } else { 0 }))
            .and_then(|n| n.checked_add(meta_extra))
            .ok_or(StoreError::Invalid("size overflow"))?;
        if self
            .used
            .checked_add(extra)
            .filter(|n| *n <= self.quota)
            .is_none()
        {
            return Err(StoreError::Quota);
        }
        if new_segment {
            if self.active.is_some() {
                self.segment = self
                    .segment
                    .checked_add(1)
                    .ok_or(StoreError::Invalid("segment id overflow"))?;
                self.sealed = self.segment;
            }
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(segment_path(&self.dir, self.segment))?;
            f.write_all(&header(self.linktype))?;
            f.sync_all()?;
            // Publish the segment's directory entry before an index entry can
            // refer to it. No power-loss guarantee is inferred from this alone.
            sync_dir(&self.dir)?;
            self.active = Some(f);
            self.active_len = HEADER;
        }
        if with_meta.is_some() && self.meta_file.is_none() {
            let mut mf = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .open(self.dir.join("meta"))?;
            if self.count > 0 {
                let pad_bytes = self
                    .count
                    .checked_mul(META_ENTRY)
                    .ok_or(StoreError::Invalid("meta offset overflow"))?;
                let zeros = [0u8; 4096];
                let mut remaining = pad_bytes;
                while remaining > 0 {
                    let chunk = remaining.min(zeros.len() as u64) as usize;
                    mf.write_all(&zeros[..chunk])?;
                    remaining -= chunk as u64;
                }
            }
            mf.sync_all()?;
            sync_dir(&self.dir)?;
            self.meta_file = Some(mf);
        }
        let offset = self.active_len;
        let mut ph = [0u8; 16];
        ph[0..4].copy_from_slice(&(sec as u32).to_le_bytes());
        ph[4..8].copy_from_slice(&((timestamp_ns % 1_000_000_000) as u32).to_le_bytes());
        ph[8..12].copy_from_slice(&(data.len() as u32).to_le_bytes());
        ph[12..16].copy_from_slice(&original_len.to_le_bytes());
        let f = self.active.as_mut().unwrap();
        f.write_all(&ph)?;
        f.write_all(data)?;
        let e = Entry {
            segment: self.segment,
            offset,
            timestamp_ns,
            caplen: data.len() as u32,
            origlen: original_len,
        };
        if let Some(meta) = with_meta {
            while self.pending_meta.len() < self.pending.len() {
                self.pending_meta.push(FrameMeta::default());
            }
            self.pending_meta.push(meta.unwrap_or_default());
            if let Some(next_end) = next_meta_end {
                self.meta_charged_len = self.meta_charged_len.max(next_end);
            }
        }
        self.pending.push(e);
        self.active_len += packet;
        self.used += extra;
        Ok(())
    }
    #[cfg(test)]
    fn entry(&mut self, id: u64) -> Result<Entry, StoreError> {
        read_entry(&self.index, self.count, id)
    }

    #[cfg(test)]
    pub fn packet(&mut self, id: u64) -> Result<Record, StoreError> {
        Reader::open_with_linktype(&self.dir, self.count, self.linktype)?.packet(id)
    }
    /// Bounded scan, half-open time range, caller-supplied filter; use `next`
    /// until None. Filter receives only validated, on-demand packet bytes.
    #[cfg(test)]
    fn page<F: FnMut(&Record) -> bool>(
        &mut self,
        cursor: u64,
        start: u64,
        end: u64,
        limit: usize,
        mut filter: F,
    ) -> Result<Page, StoreError> {
        if start >= end || limit == 0 || limit > MAX_PAGE || cursor > self.count {
            return Err(StoreError::Invalid("invalid page request"));
        }
        let stop = cursor.saturating_add(MAX_SCAN).min(self.count);
        let mut i = cursor;
        let mut records = Vec::new();
        while i < stop && records.len() < limit {
            let e = self.entry(i)?;
            if e.timestamp_ns >= start && e.timestamp_ns < end {
                let r = self.packet(i)?;
                if filter(&r) {
                    records.push(r);
                }
            }
            i += 1;
        }
        Ok(Page {
            records,
            next: (i < self.count).then_some(i),
        })
    }
    /// Count a bounded batch into at most 1024 time buckets. Sum the returned
    /// arrays across continuations; timestamp order need not match arrival order.
    #[cfg(test)]
    fn buckets(
        &mut self,
        cursor: u64,
        start: u64,
        end: u64,
        width: u64,
    ) -> Result<Buckets, StoreError> {
        if start >= end || width == 0 || cursor > self.count {
            return Err(StoreError::Invalid("invalid bucket request"));
        }
        let n = (end - start - 1) / width + 1;
        if n > 1024 {
            return Err(StoreError::Invalid("too many buckets"));
        }
        let mut counts = vec![0; n as usize];
        let stop = cursor.saturating_add(MAX_SCAN).min(self.count);
        for id in cursor..stop {
            let t = self.entry(id)?.timestamp_ns;
            if t >= start && t < end {
                counts[((t - start) / width) as usize] += 1;
            }
        }
        Ok(Buckets {
            counts,
            next: (stop < self.count).then_some(stop),
        })
    }
}

fn read_entry(index: &File, count: u64, id: u64) -> Result<Entry, StoreError> {
    if id >= count {
        return Err(StoreError::Invalid("packet id outside snapshot"));
    }
    let offset = id
        .checked_mul(ENTRY)
        .ok_or(StoreError::Invalid("index offset overflow"))?;
    let mut bytes = [0; 32];
    read_exact_at(index, &mut bytes, offset)?;
    Ok(Entry::decode(bytes))
}

/// Read-only view of a previously published packet prefix. The writer may append
/// more records, but the view never observes beyond its fixed count.
#[path="segment_anchor.rs"]
mod anchor;
pub(crate) use anchor::Segments;

pub struct Reader {
    dir: PathBuf,
    linktype: u32,
    index: File,
    meta: Option<(File, u64)>,
    count: u64,
    active: Option<(u64, File)>,
}

impl Reader {
    pub(crate) fn contains_prefix(index_len:u64, through:u64) -> bool {
        through <= index_len / ENTRY
    }

    #[cfg(test)]
    pub fn open(dir: &Path, count: u64) -> Result<Self, StoreError> {
        Self::open_with_linktype(dir, count, 1)
    }

    pub fn open_with_linktype(dir: &Path, count: u64, linktype: u32) -> Result<Self, StoreError> {
        let index = crate::service::open_readonly_nofollow(&dir.join("index"))?;
        if !Self::contains_prefix(index.metadata()?.len(),count) {
            return Err(StoreError::Invalid(
                "published index is shorter than snapshot",
            ));
        }
        let meta = match crate::service::open_readonly_nofollow(&dir.join("meta")) {
            Ok(file) => {
                let len = file.metadata()?.len();
                Some((file, len))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            linktype,
            index,
            meta,
            count,
            active: None,
        })
    }

    pub fn timestamp(&self, id: u64) -> Result<u64, StoreError> {
        Ok(read_entry(&self.index, self.count, id)?.timestamp_ns)
    }

    /// Read a bounded, ordinal-aligned index page. The on-disk entry format is
    /// unchanged; callers may use returned timestamps to select packet bodies.
    pub(crate) fn index_page(
        &self,
        first: u64,
        limit: usize,
        page: &mut IndexPage,
    ) -> Result<(), StoreError> {
        if limit == 0 || limit > MAX_INDEX_PAGE {
            return Err(StoreError::Invalid("invalid index page size"));
        }
        if first > self.count {
            return Err(StoreError::Invalid("packet id outside snapshot"));
        }
        page.first = first;
        page.len = 0;
        page.bounds = None;
        let count = usize::try_from((self.count - first).min(limit as u64))
            .map_err(|_| StoreError::Invalid("index page length overflow"))?;
        if count == 0 {
            return Ok(());
        }
        let offset = first
            .checked_mul(ENTRY)
            .ok_or(StoreError::Invalid("index offset overflow"))?;
        let byte_len = count
            .checked_mul(ENTRY as usize)
            .ok_or(StoreError::Invalid("index page length overflow"))?;
        read_exact_at(&self.index, &mut page.bytes[..byte_len], offset)?;
        let mut min = u64::MAX;
        let mut max = u64::MIN;
        for bytes in page.bytes[..byte_len].chunks_exact(ENTRY as usize) {
            let timestamp =
                u64::from_le_bytes(bytes[16..24].try_into().expect("aligned timestamp"));
            min = min.min(timestamp);
            max = max.max(timestamp);
        }
        page.len = count;
        page.bounds = Some((min, max));
        Ok(())
    }

    /// Visit validated PCAP data without retaining bodies or reading process
    /// metadata. Adjacent records in the same segment share a bounded read.
    #[cfg(unix)]
    pub(crate) fn visit_bodies(
        &mut self,
        page: &IndexPage,
        buffer: &mut Vec<u8>,
        mut visit: impl FnMut(&[u8]),
    ) -> Result<(), StoreError> {
        const READ_SIZE: usize = 128 * 1024;
        let mut records = page.iter().peekable();
        // No packet can be larger than a block, including its record header.
        const { assert!(MAX_FRAME + 16 <= READ_SIZE) }
        let mut block = [None; MAX_INDEX_PAGE];
        while let Some(row) = records.peek() {
            let first = row.entry;
            let mut length = 0;
            let mut count = 0;
            while let Some(row) = records.peek() {
                if row.id >= self.count {
                    return Err(StoreError::Invalid("packet id outside snapshot"));
                }
                let entry = row.entry;
                entry.validate_bounds()?;
                let size = 16 + entry.caplen as usize;
                if entry.segment != first.segment
                    || first.offset.checked_add(length as u64) != Some(entry.offset)
                    || length + size > READ_SIZE
                {
                    break;
                }
                block[count] = Some(entry);
                count += 1;
                length += size;
                records.next();
            }
            if self.active.as_ref().map(|(segment, _)| *segment) != Some(first.segment) {
                self.active = Some((first.segment, self.open_segment(first.segment)?));
            }
            buffer.resize(length, 0);
            read_exact_at(&self.active.as_ref().unwrap().1, buffer, first.offset)?;
            let mut bytes = buffer.as_slice();
            for entry in block[..count].iter().flatten() {
                entry.validate_header(bytes[..16].try_into().unwrap())?;
                let end = 16 + entry.caplen as usize;
                visit(&bytes[16..end]);
                bytes = &bytes[end..];
            }
        }
        Ok(())
    }

    pub(crate) fn packet_from_index(
        &mut self,
        indexed: IndexedRecord,
    ) -> Result<Record, StoreError> {
        if indexed.id >= self.count {
            return Err(StoreError::Invalid("packet id outside snapshot"));
        }
        self.packet_entry(indexed.id, indexed.entry)
    }

    pub fn packet(&mut self, id: u64) -> Result<Record, StoreError> {
        let entry = read_entry(&self.index, self.count, id)?;
        self.packet_entry(id, entry)
    }

    fn packet_entry(&mut self, id: u64, entry: Entry) -> Result<Record, StoreError> {
        entry.validate_bounds()?;
        if self.active.as_ref().map(|(segment, _)| *segment) != Some(entry.segment) {
            self.active = Some((entry.segment, self.open_segment(entry.segment)?));
        }
        let file = &self.active.as_ref().unwrap().1;
        let mut packet = [0u8; 16];
        read_exact_at(file, &mut packet, entry.offset)?;
        entry.validate_header(&packet)?;
        let cap = entry.caplen;
        let orig = entry.origlen;
        let offset = entry
            .offset
            .checked_add(16)
            .ok_or(StoreError::Invalid("packet offset overflow"))?;
        let mut data = vec![0; cap as usize];
        read_exact_at(file, &mut data, offset)?;
        let meta = if let Some((meta_file, meta_len)) = self.meta.as_ref() {
            let end = id.checked_add(1).and_then(|n| n.checked_mul(META_ENTRY));
            if let Some(end) = end.filter(|end| *end <= *meta_len) {
                let mut bytes = [0u8; META_ENTRY as usize];
                read_exact_at(meta_file, &mut bytes, end - META_ENTRY)?;
                let decoded = FrameMeta::decode(bytes);
                (!decoded.is_empty()).then_some(decoded)
            } else {
                None
            }
        } else {
            None
        };
        Ok(Record {
            id,
            timestamp_ns: entry.timestamp_ns,
            original_len: orig,
            data,
            meta,
        })
    }

    /// Return the exact indexed prefix of a sealed file. Interrupted writes may
    /// have left additional raw bytes on disk. These remain preserved but are not exported.
    pub fn segment(&self, segment: u64) -> Result<(File, u64), StoreError> {
        let mut start = 0;
        let mut end = self.count;
        while start < end {
            let middle = start + (end - start) / 2;
            if read_entry(&self.index, self.count, middle)?.segment <= segment {
                start = middle + 1;
            } else {
                end = middle;
            }
        }
        if start == 0 {
            return Err(StoreError::Invalid("segment contains no indexed data"));
        }
        let last = read_entry(&self.index, self.count, start - 1)?;
        if last.segment != segment || last.caplen as usize > MAX_FRAME || last.caplen > last.origlen
        {
            return Err(StoreError::Invalid(
                "segment contains no valid indexed data",
            ));
        }
        let bytes = last
            .offset
            .checked_add(16 + u64::from(last.caplen))
            .ok_or(StoreError::Invalid("segment length overflow"))?;
        let file = self.open_segment(segment)?;
        if bytes > file.metadata()?.len() {
            return Err(StoreError::Invalid(
                "segment shorter than its committed prefix",
            ));
        }
        // The Windows positional read used to check the PCAP header also
        // moves the handle cursor. Sequential export starts at byte zero.
        #[cfg(windows)]
        (&file).rewind()?;
        Ok((file, bytes))
    }

    fn open_segment(&self, segment: u64) -> Result<File, StoreError> {
        let file = crate::service::open_readonly_nofollow(&segment_path(&self.dir,segment))?;
        let mut bytes = [0u8; HEADER as usize];
        read_exact_at(&file, &mut bytes, 0)?;
        if bytes != header(self.linktype) {
            return Err(StoreError::Invalid("invalid segment header"));
        }
        Ok(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);
    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "pa-storage-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    #[test]
    fn raw_index_page_bounds_order_snapshot_and_short_read() {
        let dir = Temp::new();
        let mut store = Store::open(&dir.0, 100_000, 10_000).unwrap();
        for time in [30, 10, 20, 40] {
            store.append(time, 1, &[time as u8]).unwrap();
        }
        let reader = Reader::open(&dir.0, 3).unwrap();
        let mut page = IndexPage::new();
        reader.index_page(0, 256, &mut page).unwrap();
        assert_eq!(page.bounds(), Some((10, 30)));
        assert_eq!(page.timestamps().collect::<Vec<_>>(), vec![30, 10, 20]);
        assert_eq!(
            page.iter()
                .map(|e| (e.id, e.timestamp_ns))
                .collect::<Vec<_>>(),
            vec![(0, 30), (1, 10), (2, 20)]
        );
        assert_eq!(
            page.iter().rev().map(|e| e.id).collect::<Vec<_>>(),
            vec![2, 1, 0]
        );
        reader.index_page(3, 1, &mut page).unwrap();
        assert!(page.is_empty());
        assert_eq!(page.bounds(), None);
        assert!(reader.index_page(4, 1, &mut page).is_err());
        OpenOptions::new()
            .write(true)
            .open(dir.0.join("index"))
            .unwrap()
            .set_len(32)
            .unwrap();
        assert!(reader.index_page(0, 3, &mut page).is_err());
        assert!(page.is_empty());
    }

    #[test]
    fn segments_quota_and_reopen_preserve_packets() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 300, 48).unwrap();
        for n in 0..3u64 {
            assert_eq!(s.append(1_000_000_000 + n, 8, &[n as u8; 8]).unwrap(), n);
        }
        assert_eq!(s.used_bytes(), 240);
        assert!(matches!(
            s.append(2_000_000_000, 8, &[9; 8]),
            Err(StoreError::Quota)
        ));
        drop(s);
        let mut s = Store::open(&dir.0, 300, 48).unwrap();
        assert_eq!(s.count(), 3);
        assert_eq!(s.packet(1).unwrap().data, vec![1; 8]);
        assert_eq!(s.packet(2).unwrap().timestamp_ns, 1_000_000_002);
        let p = s
            .page(0, 1_000_000_000, 1_000_000_003, 1, |r| r.data[0] > 0)
            .unwrap();
        assert_eq!(p.records[0].id, 1);
        assert_eq!(p.next, Some(2));
        let b = s.buckets(0, 1_000_000_000, 1_000_000_003, 1).unwrap();
        assert_eq!(b.counts, vec![1, 1, 1]);
        assert_eq!(b.next, None);
        let raw = fs::read(segment_path(&dir.0, 0)).unwrap();
        assert_eq!(&raw[..24], &header(1));
        assert_eq!(&raw[40..], &[0; 8]);
    }

    #[test]
    fn interrupted_tail_is_charged_and_partial_index_discarded() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 1000, 200).unwrap();
        s.append(3, 4, &[1, 2, 3, 4]).unwrap();
        drop(s);
        OpenOptions::new()
            .append(true)
            .open(segment_path(&dir.0, 0))
            .unwrap()
            .write_all(&[7; 11])
            .unwrap();
        OpenOptions::new()
            .append(true)
            .open(dir.0.join("index"))
            .unwrap()
            .write_all(&[8; 5])
            .unwrap();
        let mut s = Store::open(&dir.0, 1000, 200).unwrap();
        assert_eq!(s.count(), 1);
        assert_eq!(s.used_bytes(), 87);
        assert_eq!(s.packet(0).unwrap().data, vec![1, 2, 3, 4]);
        assert_eq!(s.append(4, 1, &[9]).unwrap(), 1);
        assert!(segment_path(&dir.0, 1).exists());
    }

    #[test]
    fn buffered_records_are_not_visible_until_commit_and_rotation_is_guarded() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 1000, 68).unwrap();
        s.append_buffered(3, 4, &[1, 2, 3, 4]).unwrap();
        s.append_buffered(4, 4, &[5, 6, 7, 8]).unwrap();
        assert_eq!(s.count(), 0);
        assert_eq!(s.pending_count(), 2);
        assert!(s.would_rotate(4));
        assert!(s.append_buffered(5, 4, &[9; 4]).is_err());
        s.commit().unwrap();
        assert_eq!(s.count(), 2);
        s.append_buffered(5, 4, &[9; 4]).unwrap();
        s.seal().unwrap();
        assert_eq!(s.count(), 3);
        assert_eq!(s.sealed_segments(), 2);
        assert_eq!(s.packet(2).unwrap().data, vec![9; 4]);
        drop(s);
        assert_eq!(Store::open(&dir.0, 1000, 68).unwrap().count(), 3);
    }

    #[test]
    fn failed_index_commit_never_advances_committed_count() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 1000, 200).unwrap();
        s.append(1, 1, &[1]).unwrap();
        s.append_buffered(2, 1, &[2]).unwrap();
        s.index = File::open(dir.0.join("index")).unwrap();
        assert!(s.commit().is_err());
        assert_eq!(s.count(), 1);
        assert_eq!(s.pending_count(), 1);
        let mut reader = Reader::open(&dir.0, 1).unwrap();
        assert_eq!(reader.packet(0).unwrap().data, vec![1]);
        assert!(reader.packet(1).is_err());
    }

    #[test]
    fn interrupted_batch_tail_cannot_extend_checkpoint() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 1000, 200).unwrap();
        s.append(1, 1, &[1]).unwrap();
        s.append_buffered(2, 1, &[2]).unwrap();
        let pending = s.pending[0].encode();
        // Simulate partial index publication after raw data reached the file.
        s.index.seek(SeekFrom::End(0)).unwrap();
        s.index.write_all(&pending[..11]).unwrap();
        drop(s);
        let mut checkpoint = Reader::open(&dir.0, 1).unwrap();
        assert_eq!(checkpoint.packet(0).unwrap().data, vec![1]);
        assert!(checkpoint.packet(1).is_err());
        let (mut segment, len) = checkpoint.segment(0).unwrap();
        assert_eq!(segment.stream_position().unwrap(),0);
        assert_eq!(len, HEADER + 17);
        let mut bytes = Vec::new();
        segment.take(len).read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes.len() as u64, len);
        assert_eq!(&bytes[..HEADER as usize],header(checkpoint.linktype).as_slice());
        assert_eq!(bytes.last(),Some(&1));
        assert!(fs::metadata(segment_path(&dir.0, 0)).unwrap().len() > len);
    }

    #[test]
    fn injected_sync_failures_never_promote_pending_entries() {
        for fault in [1, 2] {
            let dir = Temp::new();
            let mut s = Store::open(&dir.0, 1000, 200).unwrap();
            s.append(1, 1, &[1]).unwrap();
            s.append_buffered(2, 1, &[2]).unwrap();
            s.fault = Some(fault);
            assert!(s.commit().is_err());
            assert_eq!(s.count(), 1);
            assert_eq!(s.pending_count(), 1);
            drop(s);
            let mut reader = Reader::open(&dir.0, 1).unwrap();
            assert_eq!(reader.packet(0).unwrap().data, vec![1]);
            assert!(reader.packet(1).is_err());
        }
    }
    #[test]
    fn corrupt_index_is_not_returned_as_packet() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 1000, 200).unwrap();
        s.append(5, 1, &[1]).unwrap();
        drop(s);
        let mut f = OpenOptions::new()
            .write(true)
            .open(dir.0.join("index"))
            .unwrap();
        f.seek(SeekFrom::Start(24)).unwrap();
        f.write_all(&u32::MAX.to_le_bytes()).unwrap();
        drop(f);
        assert!(matches!(
            Store::open(&dir.0, 1000, 200),
            Err(StoreError::Invalid(_))
        ));
    }

    #[test]
    fn complete_mispointed_index_and_truncated_raw_fail_closed() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 1000, 200).unwrap();
        s.append(5, 2, &[1, 2]).unwrap();
        drop(s);
        // Simulate a full-sized, but not valid, publication after a crash.
        let mut index = OpenOptions::new()
            .append(true)
            .open(dir.0.join("index"))
            .unwrap();
        index
            .write_all(
                &Entry {
                    segment: 0,
                    offset: 999,
                    timestamp_ns: 6,
                    caplen: 1,
                    origlen: 1,
                }
                .encode(),
            )
            .unwrap();
        drop(index);
        assert!(matches!(
            Store::open(&dir.0, 1000, 200),
            Err(StoreError::Invalid(_))
        ));
        // Failed validation must not truncate a complete entry.
        assert_eq!(fs::metadata(dir.0.join("index")).unwrap().len(), 64);
        OpenOptions::new()
            .write(true)
            .open(dir.0.join("index"))
            .unwrap()
            .set_len(32)
            .unwrap();
        OpenOptions::new()
            .write(true)
            .open(segment_path(&dir.0, 0))
            .unwrap()
            .set_len(41)
            .unwrap();
        assert!(matches!(
            Store::open(&dir.0, 1000, 200),
            Err(StoreError::Invalid(_))
        ));
    }

    #[test]
    fn missing_index_never_silently_replaces_existing_capture() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 1000, 200).unwrap();
        s.append(1, 1, &[1]).unwrap();
        drop(s);
        fs::remove_file(dir.0.join("index")).unwrap();
        assert!(matches!(
            Store::open(&dir.0, 1000, 200),
            Err(StoreError::Invalid(_))
        ));
        assert!(!dir.0.join("index").exists());
    }

    #[test]
    fn frame_meta_encode_decode_handles_utf8_truncation_and_corrupt_bytes() {
        let empty = FrameMeta::default();
        assert!(empty.is_empty());
        let encoded_empty = empty.encode();
        assert_eq!(&encoded_empty[0..4], &(-1i32).to_le_bytes());
        assert_eq!(encoded_empty[4], 0);
        assert_eq!(encoded_empty[5], 0);
        assert_eq!(FrameMeta::decode(encoded_empty), empty);
        assert_eq!(FrameMeta::decode([0u8; 32]), empty);

        let full = FrameMeta {
            pid: Some(4242),
            process_name: Some("curl".into()),
            direction: Some(PacketDirection::Outbound),
        };
        assert!(!full.is_empty());
        assert_eq!(FrameMeta::decode(full.encode()), full);

        // 9 * 3 = 27 UTF-8 bytes; must truncate cleanly to 8 chars = 24 bytes.
        let cjk = FrameMeta {
            pid: Some(7),
            process_name: Some("进程名称测试超长九".into()),
            direction: Some(PacketDirection::Inbound),
        };
        let encoded_cjk = cjk.encode();
        assert_eq!(encoded_cjk[5], 24);
        assert_eq!(
            FrameMeta::decode(encoded_cjk),
            FrameMeta {
                pid: Some(7),
                process_name: Some("进程名称测试超长".into()),
                direction: Some(PacketDirection::Inbound),
            }
        );

        // Corrupt length > 26 and invalid UTF-8 are ignored gracefully.
        let mut corrupt_len = full.encode();
        corrupt_len[5] = 99;
        assert_eq!(FrameMeta::decode(corrupt_len).process_name, None);
        assert_eq!(FrameMeta::decode(corrupt_len).pid, Some(4242));

        let mut corrupt_utf8 = full.encode();
        corrupt_utf8[5] = 2;
        corrupt_utf8[6] = 0xff;
        corrupt_utf8[7] = 0xfe;
        assert_eq!(FrameMeta::decode(corrupt_utf8).process_name, None);
        assert_eq!(
            FrameMeta::decode(corrupt_utf8).direction,
            Some(PacketDirection::Outbound)
        );
    }

    #[test]
    fn append_buffered_with_meta_roundtrip_and_backward_compatibility() {
        let dir = Temp::new();
        let mut store = Store::open(&dir.0, 2_000, 500).unwrap();
        // Plain append must not create a meta sidecar and reads back meta: None.
        store.append(10, 4, &[1, 2, 3, 4]).unwrap();
        assert!(!dir.0.join("meta").exists());
        assert_eq!(store.packet(0).unwrap().meta, None);

        // First append_buffered_with_meta lazily creates meta padded for packet 0.
        let meta1 = FrameMeta {
            pid: Some(1234),
            process_name: Some("nginx".into()),
            direction: Some(PacketDirection::Inbound),
        };
        store
            .append_buffered_with_meta(20, 4, &[5, 6, 7, 8], Some(meta1.clone()))
            .unwrap();
        store
            .append_buffered_with_meta(30, 4, &[9, 10, 11, 12], None)
            .unwrap();
        let meta3 = FrameMeta {
            pid: None,
            process_name: None,
            direction: Some(PacketDirection::Outbound),
        };
        store
            .append_buffered_with_meta(40, 4, &[13, 14, 15, 16], Some(meta3.clone()))
            .unwrap();
        store.commit().unwrap();
        assert!(dir.0.join("meta").exists());
        assert_eq!(fs::metadata(dir.0.join("meta")).unwrap().len(), 4 * 32);
        assert_eq!(store.used_bytes(), directory_bytes(&dir.0).unwrap());

        let mut reader = Reader::open(&dir.0, 4).unwrap();
        assert_eq!(reader.packet(0).unwrap().meta, None);
        assert_eq!(reader.packet(1).unwrap().meta, Some(meta1));
        assert_eq!(reader.packet(2).unwrap().meta, None);
        assert_eq!(reader.packet(3).unwrap().meta, Some(meta3));
    }

    #[test]
    fn reopen_truncates_partial_and_uncommitted_meta_and_checks_quota_before_create() {
        // Quota check happens before lazily creating meta.
        let quota_dir = Temp::new();
        // Header (24) + pkt0 (16+4) + index0 (32) = 76; next pkt with meta needs
        // pkt1 (20) + index1 (32) + meta(0..2) (64) = 116 -> total 192.
        let mut s = Store::open(&quota_dir.0, 191, 500).unwrap();
        s.append(1, 4, &[1; 4]).unwrap();
        assert!(matches!(
            s.append_buffered_with_meta(
                2,
                4,
                &[2; 4],
                Some(FrameMeta {
                    pid: Some(99),
                    process_name: Some("ssh".into()),
                    direction: Some(PacketDirection::Outbound),
                }),
            ),
            Err(StoreError::Quota)
        ));
        assert!(!quota_dir.0.join("meta").exists());
        drop(s);

        // Reopen truncates both extra entries beyond count*32 and partial trailing bytes.
        let dir = Temp::new();
        let mut store = Store::open(&dir.0, 2_000, 500).unwrap();
        let meta0 = FrameMeta {
            pid: Some(500),
            process_name: Some("python3".into()),
            direction: Some(PacketDirection::Inbound),
        };
        store
            .append_buffered_with_meta(100, 4, &[1, 2, 3, 4], Some(meta0.clone()))
            .unwrap();
        store.commit().unwrap();
        drop(store);

        // Append one extra uncommitted entry plus 11 partial bytes to meta.
        let mut mf = OpenOptions::new()
            .append(true)
            .open(dir.0.join("meta"))
            .unwrap();
        mf.write_all(&meta0.encode()).unwrap();
        mf.write_all(&[0xaa; 11]).unwrap();
        drop(mf);

        let mut reopened = Store::open(&dir.0, 2_000, 500).unwrap();
        assert_eq!(reopened.count(), 1);
        assert_eq!(fs::metadata(dir.0.join("meta")).unwrap().len(), 32);
        assert_eq!(reopened.used_bytes(), directory_bytes(&dir.0).unwrap());
        assert_eq!(reopened.packet(0).unwrap().meta, Some(meta0));

        // Partial entry shorter than count*32 also truncates cleanly on reopen.
        reopened
            .append_buffered_with_meta(
                200,
                4,
                &[5, 6, 7, 8],
                Some(FrameMeta {
                    pid: Some(600),
                    process_name: Some("curl".into()),
                    direction: Some(PacketDirection::Outbound),
                }),
            )
            .unwrap();
        reopened.seal().unwrap();
        drop(reopened);

        OpenOptions::new()
            .write(true)
            .open(dir.0.join("meta"))
            .unwrap()
            .set_len(50)
            .unwrap();
        let reopened2 = Store::open(&dir.0, 2_000, 500).unwrap();
        assert_eq!(fs::metadata(dir.0.join("meta")).unwrap().len(), 32);
        assert_eq!(reopened2.used_bytes(), directory_bytes(&dir.0).unwrap());
        let mut reader = Reader::open(&dir.0, 2).unwrap();
        assert!(reader.packet(0).unwrap().meta.is_some());
        assert_eq!(reader.packet(1).unwrap().meta, None);
    }

    #[test]
    fn commit_buffered_false_is_immediately_readable_and_sync_committed_persists() {
        let dir = Temp::new();
        let mut store = Store::open(&dir.0, 10_000, 4_000).unwrap();
        let meta = FrameMeta {
            pid: Some(777),
            process_name: Some("agent-test".into()),
            direction: Some(PacketDirection::Outbound),
        };
        store
            .append_buffered_with_meta(1_000, 4, &[1, 2, 3, 4], Some(meta.clone()))
            .unwrap();
        store
            .append_buffered_with_meta(2_000, 4, &[5, 6, 7, 8], None)
            .unwrap();
        assert_eq!(store.count(), 0);
        assert_eq!(store.pending_count(), 2);

        // Unsynced buffered commit immediately advances count and exposes data in OS page cache.
        store.commit_buffered(false).unwrap();
        assert_eq!(store.count(), 2);
        assert_eq!(store.pending_count(), 0);

        let mut reader = Reader::open(&dir.0, 2).unwrap();
        let r0 = reader.packet(0).unwrap();
        assert_eq!(r0.data, vec![1, 2, 3, 4]);
        assert_eq!(r0.meta, Some(meta));
        let r1 = reader.packet(1).unwrap();
        assert_eq!(r1.data, vec![5, 6, 7, 8]);
        assert_eq!(r1.meta, None);

        // Durable checkpoint sync works even when pending is empty.
        store.sync_committed().unwrap();

        // Fault injection on sync_committed is honored.
        store.fault = Some(1);
        assert!(store.sync_committed().is_err());
        store.fault = Some(2);
        assert!(store.sync_committed().is_err());
        store.fault = None;
        store.sync_committed().unwrap();
        drop(store);

        let reopened = Store::open(&dir.0, 10_000, 4_000).unwrap();
        assert_eq!(reopened.count(), 2);
    }

    #[test]
    fn open_with_linktype_raw_validates_pcap_header_and_rejects_mismatch() {
        let dir = Temp::new();
        let mut store = Store::open_with_linktype(&dir.0, 10_000, 4_000, 101).unwrap();
        let ipv4_pkt = [
            0x45, 0x00, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00, 192, 168, 1, 1,
            192, 168, 1, 2,
        ];
        store
            .append(1_700_000_000_000_000_000, ipv4_pkt.len() as u32, &ipv4_pkt)
            .unwrap();
        store.seal().unwrap();
        drop(store);

        // Segment PCAP global header carries linktype 101 at bytes 20..24.
        let raw = fs::read(segment_path(&dir.0, 0)).unwrap();
        assert_eq!(&raw[..24], &header(101));
        assert_eq!(u32::from_le_bytes(raw[20..24].try_into().unwrap()), 101);

        // Opening with matching linktype succeeds; mismatched linktype fails closed.
        let mut reader = Reader::open_with_linktype(&dir.0, 1, 101).unwrap();
        assert_eq!(reader.packet(0).unwrap().data, ipv4_pkt);
        let mut wrong_reader = Reader::open(&dir.0, 1).unwrap();
        assert!(matches!(
            wrong_reader.packet(0),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(
            Store::open(&dir.0, 10_000, 4_000),
            Err(StoreError::Invalid(_))
        ));
        let reopened = Store::open_with_linktype(&dir.0, 10_000, 4_000, 101).unwrap();
        assert_eq!(reopened.count(), 1);
    }

    #[test]
    #[ignore = "optional small synthetic per-packet sync timing"]
    fn small_sync_timing() {
        let dir = Temp::new();
        let mut s = Store::open(&dir.0, 2_000_000, 1_000_000).unwrap();
        let start = std::time::Instant::now();
        for i in 0..1000 {
            s.append(i, 128, &[7; 128]).unwrap();
        }
        eprintln!(
            "1000 packets x 128 bytes: {} logical bytes, {:?}",
            s.used_bytes(),
            start.elapsed()
        );
        drop(s);
        let start = std::time::Instant::now();
        let s = Store::open(&dir.0, 2_000_000, 1_000_000).unwrap();
        eprintln!("reopen {} packets: {:?}", s.count(), start.elapsed());
    }
}
