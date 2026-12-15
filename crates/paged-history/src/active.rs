//! A temporary metadata index beside an append-only PCAPNG recording.
//! The original recorder owns every packet byte. A published prefix has readable
//! bytes and committed locators. Sync the recording periodically and on finish.

use crate::{
    history::{Writer, INGEST_BATCH},
    import::PcapngLocators,
    platform,
    recording::Identity,
    sqlite::Result,
    workbench::SectionBounds,
};
use protocol_analyzer_core::{FileStreamMetadata, Observation, ObservedFrame};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

/// Sequential `Read` adapter backed by explicit positional reads (`read_at`).
/// Never relies on the OS file pointer, so concurrent or interleaved positional
/// reads on the active recording handle (including Windows `FileExt::seek_read`)
/// cannot disturb the importer's sequential cursor.
struct PositionalReader {
    file: File,
    offset: u64,
}

impl PositionalReader {
    fn new(file: File) -> Self {
        Self { file, offset: 0 }
    }
}

impl Read for PositionalReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = platform::read_at(&self.file, buf, self.offset)?;
        self.offset = self
            .offset
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow"))?;
        Ok(n)
    }
}

pub(crate) struct ActiveFiles {
    pub(crate) index: PathBuf,
    pub(crate) raw: File,
}

/// Minimum observed timestamp of a committed batch, across all sections.
/// The bound is one-sided: it can only rule out changes to an earlier range.
/// Capped independently of capture length, including on the local IPC link.
#[derive(Clone,Copy,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
pub struct BatchFloor {
    after_frame: u64,
    first_ns: u64,
}
const RECENT_BATCHES:usize=32;
const SYNC_INTERVAL: Duration = Duration::from_secs(5);
const LOCATOR_BUFFER_BYTES: usize = 64 * 1024;

fn earliest_since(recent:&[BatchFloor],previous:u64)->Option<i128>{
    let start=recent.binary_search_by_key(&previous,|b|b.after_frame).ok()?;
    recent[start..].iter().map(|batch|i128::from(batch.first_ns)).min()
}

#[derive(Clone)]
pub struct CommittedPrefix {
    pub(crate) files: Arc<ActiveFiles>,
    pub(crate) frames: u64,
    pub(crate) bytes: u64,
    sections: Arc<[SectionBounds]>,
    recent: Arc<[BatchFloor]>,
    finished: bool,
}

impl CommittedPrefix {
    pub fn frames(&self) -> u64 {
        self.frames
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }

    pub fn sections(&self) -> &[SectionBounds] {
        &self.sections
    }

    pub fn recent_batches(&self)->&[BatchFloor]{&self.recent}

    /// None means the older prefix is outside our witness window. Never infer
    /// a monotone packet clock from a growing maximum.
    pub fn earliest_append_since(&self,previous:u64)->Option<i128>{
        earliest_since(&self.recent,previous)
    }

    pub fn is_same_recording(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.files, &other.files)
    }

    /// Compare a candidate on-disk artifact with the still-open source.
    pub fn identifies(&self,file:&File)->Result<bool>{
        Ok(Identity::of(file)?==Identity::of(&self.files.raw)?)
    }

    pub fn copy_original(&self, output: &mut impl Write) -> Result<()> {
        let mut buffer = vec![0; 128 * 1024];
        let mut offset = 0;
        while offset < self.bytes {
            let length = (self.bytes - offset).min(buffer.len() as u64) as usize;
            platform::read_exact_at(&self.files.raw, &mut buffer[..length], offset)?;
            output.write_all(&buffer[..length])?;
            offset += length as u64;
        }
        Ok(())
    }
}

/// A reader in another process attaches once to a recorder-owned raw file
/// and index. Later publications carry the readable high water marks.
/// Incoming paths must have been authenticated by the application transport.
pub struct PrefixReader {
    files: Arc<ActiveFiles>,
    previous: Option<CommittedPrefix>,
}

impl PrefixReader {
    pub fn attach(index: &Path, raw: File) -> Result<Self> {
        if !raw.metadata()?.is_file() || !index.is_dir() {
            return Err("recording handles unavailable".into());
        }
        Ok(Self { files: Arc::new(ActiveFiles { index: index.to_owned(), raw }), previous: None })
    }

    pub fn publish(&mut self, frames:u64, bytes:u64, sections:Vec<SectionBounds>, finished:bool) -> Result<CommittedPrefix> {
        self.publish_recent(frames,bytes,sections,finished,&[])
    }
    pub fn publish_recent(&mut self,frames:u64,bytes:u64,sections:Vec<SectionBounds>,finished:bool,recent:&[BatchFloor])->Result<CommittedPrefix>{
        if recent.len()>RECENT_BATCHES || recent.windows(2).any(|w|w[0].after_frame>=w[1].after_frame)
            || recent.iter().any(|r|r.after_frame>=frames || !sections.iter().any(|s|s.first_ns<=r.first_ns && r.first_ns<=s.last_ns)) {
            return Err("invalid committed time bounds".into());
        }
        if frames == 0 || frames > i64::MAX as u64 || bytes==0 || bytes>self.files.raw.metadata()?.len()
            || sections.is_empty() || sections.windows(2).any(|p| p[0].section>=p[1].section)
            || sections.iter().any(|s| s.frames==0 || s.last_ns<s.first_ns)
            || sections.iter().try_fold(0u64, |n,s| n.checked_add(s.frames))!=Some(frames) {
            return Err("invalid published recording boundaries".into());
        }
        if let Some(old)=self.previous.as_ref() {
            let shrank=old.sections().iter().any(|s| {
                sections.binary_search_by_key(&s.section, |t| t.section)
                    .map_or(true, |i| sections[i].first_ns>s.first_ns || sections[i].last_ns<s.last_ns
                        || sections[i].frames<s.frames || (sections[i].frames==s.frames && sections[i]!=*s))
            });
            if old.finished || frames<old.frames || bytes<old.bytes || (frames>old.frames && bytes<=old.bytes) || shrank {
                return Err("published recording does not extend this recording".into());
            }
        }
        let prefix=CommittedPrefix{files:self.files.clone(),frames,bytes,sections:sections.into(),recent:recent.into(),finished};
        // Pinning also checks the SQLite commit ceiling against the raw file.
        // Validation of this new reader happens before its first page is visible.
        if self.previous.is_none() {
            crate::workbench::LocalHistory::open_active(prefix.clone())?;
        }
        self.previous=Some(prefix.clone());
        Ok(prefix)
    }
}

pub struct ActiveIndex {
    writer: Writer,
    sync_file: File,
    last_sync: Instant,
    locators: PcapngLocators<BufReader<PositionalReader>>,
    prefix: CommittedPrefix,
    sections: BTreeMap<u32, SectionBounds>,
    available: bool,
}

impl ActiveIndex {
    /// Both handles must belong to the recorder's already-open output.
    /// Use a writable clone for sync_file. Windows requires write access to flush.
    /// The caller retains exclusive append-only ownership for the session.
    pub fn start(index: &Path, raw: File, sync_file: File) -> Result<Self> {
        if !raw.metadata()?.is_file() || Identity::of(&raw)? != Identity::of(&sync_file)? {
            return Err("active recorder files do not refer to the same regular file".into());
        }
        let locator_file = platform::reopen_independent_read(&raw)?;
        let locators = PcapngLocators::new(
            BufReader::with_capacity(LOCATOR_BUFFER_BYTES, PositionalReader::new(locator_file)),
            0,
        );
        let writer = Writer::create_active_located(index)?;
        Ok(Self {
            writer,
            sync_file,
            last_sync: Instant::now(),
            locators,
            prefix: CommittedPrefix {
                files: Arc::new(ActiveFiles {
                    index: index.to_path_buf(),
                    raw,
                }),
                frames: 0,
                bytes: 0,
                sections: Arc::default(),
                recent: Arc::default(),
                finished: false,
            },
            sections: BTreeMap::new(),
            available: true,
        })
    }

    /// Positional reads on the very same inode. Never reopen a path
    /// supplied by another process to follow an active recording.
    pub fn decoder_handle(&self)->Result<File>{
        Ok(self.prefix.files.raw.try_clone()?)
    }

    pub fn commit(&mut self, frames: Vec<ObservedFrame>) -> Result<CommittedPrefix> {
        if !self.available || frames.is_empty() || frames.len() > INGEST_BATCH {
            return Err("active index is closed or commit batch is outside its bound".into());
        }
        // A locator or transaction failure cannot be retried with an already
        // advanced sequential reader. Leave the last published prefix usable.
        self.available = false;
        let visible_bytes = self.sync_capture(false)?;
        let mut sections = self.sections.clone();
        let mut frames = frames.into_iter();
        let mut first_ns=u64::MAX;
        let added = self.writer.append_active(visible_bytes, || {
            let Some(frame) = frames.next() else {
                return Ok(None);
            };
            first_ns=first_ns.min(update_section(&mut sections, &frame.observation)?);
            let offset = self.locators.match_record(&frame.observation)?;
            Ok(Some((frame, offset)))
        })?;
        let mut recent:Vec<_>=self.prefix.recent[self.prefix.recent.len().saturating_sub(RECENT_BATCHES-1)..].to_vec();
        recent.push(BatchFloor{after_frame:self.prefix.frames, first_ns});
        self.prefix.recent=recent.into();
        self.prefix.frames = self
            .prefix
            .frames
            .checked_add(added as u64)
            .ok_or("frame count overflow")?;
        self.prefix.bytes = self.locators.position();
        self.prefix.sections = sections.values().copied().collect::<Vec<_>>().into();
        self.sections = sections;
        self.available = true;
        Ok(self.prefix.clone())
    }

    pub fn finish(mut self, metadata: &FileStreamMetadata) -> Result<CommittedPrefix> {
        if !self.available {
            return Err("active index cannot seal after a failed commit".into());
        }
        let bytes = self.sync_capture(true)?;
        self.locators.finish()?;
        self.writer.seal(metadata)?;
        self.prefix.bytes = bytes;
        self.prefix.finished = true;
        Ok(self.prefix)
    }

    fn sync_capture(&mut self, force_sync: bool) -> Result<u64> {
        let bytes = self.sync_file.metadata()?.len();
        if bytes < self.prefix.bytes {
            return Err("active recording shrank".into());
        }
        if force_sync || self.last_sync.elapsed() >= SYNC_INTERVAL {
            self.sync_file.sync_data()?;
            self.last_sync = Instant::now();
        }
        self.locators.set_end(bytes);
        Ok(bytes)
    }
}

fn update_section(
    sections: &mut BTreeMap<u32, SectionBounds>,
    observation: &Observation,
) -> Result<u64> {
    let (Some(ticks), Some(rate)) = (observation.timestamp_ticks, observation.ticks_per_second)
    else {
        return Err("active workbench requires a known packet clock".into());
    };
    if rate == 0 {
        return Err("active workbench requires a nonzero clock rate".into());
    }
    let offset = i128::from(observation.timestamp_offset_seconds.unwrap_or(0));
    let ns = u64::try_from(
        i128::from(ticks) * 1_000_000_000 / i128::from(rate) + offset * 1_000_000_000,
    )?;
    let section = observation.section;
    if sections.len() >= 1024 && !sections.contains_key(&section) {
        return Err("active capture exceeds the section limit".into());
    }
    let bounds = sections.entry(section).or_insert(SectionBounds {
        section,
        first_ns: ns,
        last_ns: ns,
        frames: 0,
    });
    bounds.first_ns = bounds.first_ns.min(ns);
    bounds.last_ns = bounds.last_ns.max(ns);
    bounds.frames += 1;
    Ok(ns)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::OpenOptions,
        io::{Seek, SeekFrom},
    };

    fn pcapng_block(block_type: u32, body: &[u8]) -> Vec<u8> {
        let total = (body.len() + 12) as u32;
        let mut out = Vec::with_capacity(total as usize);
        out.extend_from_slice(&block_type.to_le_bytes());
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(&total.to_le_bytes());
        out
    }

    fn shb_block() -> Vec<u8> {
        let mut body = [0u8; 16];
        body[0..4].copy_from_slice(&0x1a2b_3c4du32.to_le_bytes());
        body[4..6].copy_from_slice(&1u16.to_le_bytes());
        body[8..16].copy_from_slice(&(-1i64).to_le_bytes());
        pcapng_block(0x0a0d_0d0a, &body)
    }

    fn idb_block(linktype: u16) -> Vec<u8> {
        let mut body = [0u8; 8];
        body[0..2].copy_from_slice(&linktype.to_le_bytes());
        pcapng_block(0x0000_0001, &body)
    }

    fn epb_block(ticks: u64, data: &[u8]) -> Vec<u8> {
        let pad = (4 - (data.len() % 4)) % 4;
        let mut body = Vec::with_capacity(20 + data.len() + pad);
        body.extend_from_slice(&0u32.to_le_bytes()); // interface_id = 0
        body.extend_from_slice(&((ticks >> 32) as u32).to_le_bytes());
        body.extend_from_slice(&(ticks as u32).to_le_bytes());
        body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        body.extend_from_slice(&(data.len() as u32).to_le_bytes());
        body.extend_from_slice(data);
        body.resize(body.len() + pad, 0);
        pcapng_block(0x0000_0006, &body)
    }

    fn dummy_eth_frame(tag: u8) -> Vec<u8> {
        let mut frame = vec![0u8; 42];
        frame[0..6].copy_from_slice(&[2, 0, 0, 0, 0, 1]);
        frame[6..12].copy_from_slice(&[2, 0, 0, 0, 0, 2]);
        frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes()); // ARP
        frame[41] = tag;
        frame
    }

    fn observed(ticks: u64, data: Vec<u8>) -> ObservedFrame {
        let len = data.len() as u32;
        ObservedFrame {
            observation: Observation {
                timestamp_ticks: Some(ticks),
                ticks_per_second: Some(1_000_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: len,
                data,
            },
            direction: None,
            attribution: None,
        }
    }

    #[test]
    fn commit_publishes_bytes_between_syncs_and_force_bypasses_interval() -> Result<()> {
        let tmp = crate::tests::Temp::new()?;
        let path = tmp.0.join("live.pcapng");
        let mut file = File::create(&path)?;
        let mut active =
            ActiveIndex::start(&tmp.0.join("index"), File::open(&path)?, file.try_clone()?)?;
        let data = dummy_eth_frame(1);
        file.write_all(&shb_block())?;
        file.write_all(&idb_block(1))?;
        file.write_all(&epb_block(1000, &data))?;

        // Move the deadline out so the test does not depend on disk latency.
        let deferred = Instant::now() + Duration::from_secs(60);
        active.last_sync = deferred;
        let prefix = active.commit(vec![observed(1000, data.clone())])?;
        assert_eq!(active.last_sync, deferred);
        assert_eq!(prefix.bytes(), file.metadata()?.len());
        let local = crate::workbench::LocalHistory::open_active(prefix)?;
        assert_eq!(local.detail(1)?.packet.data, data);

        file.write_all(&epb_block(2000, &data))?;
        let now = Instant::now();
        let recent = now - Duration::from_secs(1);
        active.last_sync = recent;
        assert_eq!(active.sync_capture(false)?, file.metadata()?.len());
        assert_eq!(active.last_sync, recent);

        active.last_sync = now - SYNC_INTERVAL;
        let prefix = active.commit(vec![observed(2000, data)])?;
        assert!(active.last_sync >= now);
        assert_eq!(prefix.bytes(), file.metadata()?.len());

        active.last_sync = deferred;
        assert_eq!(active.sync_capture(true)?, prefix.bytes());
        assert_ne!(active.last_sync, deferred);
        Ok(())
    }

    #[test]
    fn positional_reads_and_file_pointer_moves_do_not_disturb_active_locators() -> Result<()> {
        // Declared first so that all file handles and snapshots are released
        // before directory cleanup, including on early returns on Windows.
        let tmp = crate::tests::Temp::new()?;
        let dir = &tmp.0;
        let pcapng_path = dir.join("live.pcapng");
        let index_dir = dir.join("index");

        let mut writer = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&pcapng_path)?;
        let raw_reader = File::open(&pcapng_path)?;
        let sync_handle = writer.try_clone()?;

        let mut active = ActiveIndex::start(&index_dir, raw_reader, sync_handle)?;

        // Write SHB + IDB + Frame 1 and commit batch 1.
        let f1 = dummy_eth_frame(0xAA);
        writer.write_all(&shb_block())?;
        writer.write_all(&idb_block(1))?;
        writer.write_all(&epb_block(1_000, &f1))?;
        writer.flush()?;

        let prefix1 = active.commit(vec![observed(1_000, f1.clone())])?;
        let mut subscriber=PrefixReader::attach(&index_dir, File::open(&pcapng_path)?)?;
        let copy=subscriber.publish(prefix1.frames(),prefix1.bytes(),prefix1.sections().to_vec(),false)?;
        assert!(!copy.is_same_recording(&prefix1));
        assert!(subscriber.publish(0,0,Vec::new(),false).is_err());
        assert!(subscriber.publish(2,prefix1.bytes()+3,prefix1.sections().to_vec(),false).is_err());
        assert_eq!(prefix1.frames(), 1);

        // Simulate positional reads AND OS file-pointer movement on `prefix1.files.raw`
        // (matching what Windows `FileExt::seek_read` does to a shared FILE_OBJECT).
        let mut copy_buf = Vec::new();
        prefix1.copy_original(&mut copy_buf)?;
        assert_eq!(copy_buf.len() as u64, prefix1.bytes());
        let mut raw_dup = prefix1.files.raw.try_clone()?;
        raw_dup.seek(SeekFrom::Start(0))?;
        let mut head = [0u8; 4];
        platform::read_exact_at(&prefix1.files.raw, &mut head, 0)?;
        assert_eq!(head, [0x0a, 0x0d, 0x0d, 0x0a]);

        // Append Frame 2 and commit batch 2: sequential locator must still be at `prefix1.bytes()`.
        let f2 = dummy_eth_frame(0xBB);
        writer.write_all(&epb_block(2_000, &f2))?;
        writer.flush()?;

        let prefix2 = active.commit(vec![observed(2_000, f2.clone())])?;
        let next=subscriber.publish(prefix2.frames(),prefix2.bytes(),prefix2.sections().to_vec(),false)?;
        assert!(next.is_same_recording(&copy));
        assert_eq!(next.earliest_append_since(1),None);
        let recent=prefix2.recent_batches();
        let earliest=prefix2.sections()[0].last_ns;
        assert_eq!(prefix2.earliest_append_since(1),Some(i128::from(earliest)));
        let again = subscriber.publish_recent(prefix2.frames(), prefix2.bytes(),prefix2.sections().to_vec(),false,recent)?;
        assert_eq!(again.earliest_append_since(1),Some(i128::from(earliest)));
        assert!(subscriber.publish(1,copy.bytes(),copy.sections().to_vec(),false).is_err());
        let mut preview=Vec::new();
        next.copy_original(&mut preview)?;
        assert_eq!(preview.len() as u64,prefix2.bytes());
        assert_eq!(prefix2.frames(), 2);
        assert!(prefix2.bytes() > prefix1.bytes());

        Ok(())
    }
}

#[test]
fn late_batches_in_a_skipped_publication_still_invalidate_history(){
    let early=BatchFloor{after_frame:100,first_ns:770};
    let late=BatchFloor{after_frame:104,first_ns:113};
    let newest=BatchFloor{after_frame:130,first_ns:1250};
    let recent=[early,late,newest];
    assert_eq!(earliest_since(&recent,99),None);
    assert_eq!(earliest_since(&recent,101),None);
    assert_eq!(earliest_since(&recent,100),Some(113));
    assert_eq!(earliest_since(&recent,104),Some(113));
    assert_eq!(earliest_since(&recent,130),Some(1250));
}
