//! Bounded classic PCAP and PCAPNG import. The caller retains the original
//! recording independently of this reader.
use crate::{
    Knowledge, MetadataOrigin, Observation, ObservedFrame, PktapStream, Quality, SourceMetadata,
    StopReason,
};
use std::io::{self, Cursor, ErrorKind, Read};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

const MAX_CLASSIC_PACKET: u32 = 16 * 1024 * 1024;

pub(crate) struct ClassicPcapPacket {
    pub ticks: u64,
    pub frequency: u64,
    pub linktype: u32,
    pub orig_len: u32,
    pub data: Vec<u8>,
}

pub(crate) struct ClassicPcapReader<R> {
    inner: R,
    little_endian: bool,
    frequency: u64,
    snaplen: u32,
    linktype: u32,
}

impl<R: Read> ClassicPcapReader<R> {
    pub(crate) fn new(mut inner: R) -> Result<Self, String> {
        let mut magic = [0u8; 4];
        inner
            .read_exact(&mut magic)
            .map_err(|e| format!("PCAP header: {e}"))?;
        Self::from_magic(magic, inner)
    }

    pub(crate) fn from_magic(magic: [u8; 4], mut inner: R) -> Result<Self, String> {
        let (little_endian, frequency) = match magic {
            [0xd4, 0xc3, 0xb2, 0xa1] => (true, 1_000_000),
            [0xa1, 0xb2, 0xc3, 0xd4] => (false, 1_000_000),
            [0x4d, 0x3c, 0xb2, 0xa1] => (true, 1_000_000_000),
            [0xa1, 0xb2, 0x3c, 0x4d] => (false, 1_000_000_000),
            _ => return Err("unrecognized PCAP magic".into()),
        };
        let mut rest = [0u8; 20];
        inner
            .read_exact(&mut rest)
            .map_err(|e| format!("PCAP header: {e}"))?;
        let u16_word = |b: &[u8]| {
            let a: [u8; 2] = b.try_into().unwrap();
            if little_endian {
                u16::from_le_bytes(a)
            } else {
                u16::from_be_bytes(a)
            }
        };
        let u32_word = |b: &[u8]| {
            let a: [u8; 4] = b.try_into().unwrap();
            if little_endian {
                u32::from_le_bytes(a)
            } else {
                u32::from_be_bytes(a)
            }
        };
        let major = u16_word(&rest[0..2]);
        let minor = u16_word(&rest[2..4]);
        if (major, minor) != (2, 4) {
            return Err(format!("unsupported PCAP version {major}.{minor}"));
        }
        let snaplen = u32_word(&rest[12..16]);
        // RFC draft-ietf-opsawg-pcap §4: upper 16 bits hold FCS/reserved flags;
        // the low 16 bits identify the LinkType.
        let linktype = u32_word(&rest[16..20]) & 0xFFFF;
        Ok(Self {
            inner,
            little_endian,
            frequency,
            snaplen,
            linktype,
        })
    }

    pub(crate) fn next_packet(&mut self) -> Result<Option<ClassicPcapPacket>, String> {
        let mut header = [0u8; 16];
        loop {
            match self.inner.read(&mut header[..1]) {
                Ok(0) => return Ok(None),
                Ok(_) => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("PCAP record: {e}")),
            }
        }
        self.inner
            .read_exact(&mut header[1..])
            .map_err(|e| format!("PCAP record header: {e}"))?;
        let u32_word = |b: &[u8]| {
            let a: [u8; 4] = b.try_into().unwrap();
            if self.little_endian {
                u32::from_le_bytes(a)
            } else {
                u32::from_be_bytes(a)
            }
        };
        let ts_sec = u32_word(&header[0..4]);
        let ts_frac = u32_word(&header[4..8]);
        let incl_len = u32_word(&header[8..12]);
        let orig_len = u32_word(&header[12..16]);
        if u64::from(ts_frac) >= self.frequency {
            return Err("PCAP record timestamp fraction out of range".into());
        }
        if incl_len > orig_len {
            return Err("PCAP record captured length exceeds original length".into());
        }
        // Classic PCAP legitimately allows orig_len > snaplen whenever a packet
        // was truncated at snaplen; only incl_len is bounded by snaplen.
        if self.snaplen != 0 && incl_len > self.snaplen {
            return Err("PCAP record captured length exceeds snaplen".into());
        }
        if incl_len > MAX_CLASSIC_PACKET {
            return Err("PCAP record exceeds maximum packet size".into());
        }
        let mut data = vec![0u8; incl_len as usize];
        self.inner
            .read_exact(&mut data)
            .map_err(|e| format!("PCAP record data: {e}"))?;
        // Classic record seconds are u32, so ts_sec * frequency + ts_frac fits in u64.
        let ticks = u64::from(ts_sec) * self.frequency + u64::from(ts_frac);
        Ok(Some(ClassicPcapPacket {
            ticks,
            frequency: self.frequency,
            linktype: self.linktype,
            orig_len,
            data,
        }))
    }
}

#[derive(Debug)]
pub enum FileStreamError {
    /// Reopen the same immutable source using the existing full-file decoder.
    Unsupported(&'static str),
    Invalid(String),
}
impl std::fmt::Display for FileStreamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported(message) => write!(f, "unsupported streaming import: {message}"),
            Self::Invalid(message) => write!(f, "invalid capture: {message}"),
        }
    }
}
impl std::error::Error for FileStreamError {}

#[derive(Clone, Debug)]
pub struct FileStreamMetadata {
    pub format: &'static str,
    pub source: Option<SourceMetadata>,
    pub metadata_origin: Option<MetadataOrigin>,
    pub stop_reason: Option<StopReason>,
    pub quality: Quality,
}

type WithMagic<R> = io::Chain<Cursor<[u8; 4]>, R>;

const NO_OFFSET: u64 = u64::MAX;

struct PcapngBlockTracker<R> {
    inner: R,
    pos: u64,
    block_start: u64,
    block_pos: usize,
    header: [u8; 12],
    block_type: u32,
    block_len: usize,
    little_endian: bool,
    corrupted: bool,
    last_epb_offset: Arc<AtomicU64>,
}

impl<R> PcapngBlockTracker<R> {
    fn new(inner: R, last_epb_offset: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            pos: 0,
            block_start: 0,
            block_pos: 0,
            header: [0; 12],
            block_type: 0,
            block_len: 0,
            little_endian: true,
            corrupted: false,
            last_epb_offset,
        }
    }

    fn finish_block(&mut self) {
        if self.block_type == 6 && self.block_len >= 32 {
            if let Some(data_offset) = self.block_start.checked_add(28) {
                if data_offset < NO_OFFSET {
                    self.last_epb_offset.store(data_offset, Ordering::Relaxed);
                }
            }
        }
        self.block_start = self.pos;
        self.block_pos = 0;
        self.block_type = 0;
        self.block_len = 0;
    }
}

impl<R: Read> Read for PcapngBlockTracker<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 || self.corrupted {
            return Ok(n);
        }
        let mut i = 0;
        while i < n {
            if self.block_pos < 12 {
                let take = (12 - self.block_pos).min(n - i);
                self.header[self.block_pos..self.block_pos + take]
                    .copy_from_slice(&buf[i..i + take]);
                self.block_pos += take;
                self.pos = self.pos.saturating_add(take as u64);
                i += take;
                if self.block_pos == 12 {
                    let is_shb = self.header[..4] == [0x0a, 0x0d, 0x0d, 0x0a];
                    if is_shb {
                        match self.header[8..12] {
                            [0x4d, 0x3c, 0x2b, 0x1a] => self.little_endian = true,
                            [0x1a, 0x2b, 0x3c, 0x4d] => self.little_endian = false,
                            _ => {
                                self.corrupted = true;
                                return Ok(n);
                            }
                        }
                    }
                    let u32_word = |b: &[u8]| {
                        let a: [u8; 4] = b.try_into().unwrap();
                        if self.little_endian {
                            u32::from_le_bytes(a)
                        } else {
                            u32::from_be_bytes(a)
                        }
                    };
                    let btype = if is_shb {
                        0x0a0d0d0a
                    } else {
                        u32_word(&self.header[0..4])
                    };
                    let blen = u32_word(&self.header[4..8]) as usize;
                    if blen < 12 || blen % 4 != 0 {
                        self.corrupted = true;
                        return Ok(n);
                    }
                    self.block_type = btype;
                    self.block_len = blen;
                    if self.block_len == 12 {
                        self.finish_block();
                    }
                }
            } else {
                let rem = self.block_len - self.block_pos;
                let take = rem.min(n - i);
                self.block_pos += take;
                self.pos = self.pos.saturating_add(take as u64);
                i += take;
                if self.block_pos == self.block_len {
                    self.finish_block();
                }
            }
        }
        Ok(n)
    }
}

enum CaptureReader<R: Read> {
    Classic {
        reader: ClassicPcapReader<R>,
        offset: u64,
    },
    Pcapng {
        reader: PktapStream<PcapngBlockTracker<WithMagic<R>>>,
        last_epb_offset: Arc<AtomicU64>,
    },
}

pub struct FileCaptureStream<R: Read> {
    stream: CaptureReader<R>,
    truncated: u64,
    finished: bool,
    failed: bool,
}
impl<R: Read> FileCaptureStream<R> {
    pub fn new(mut reader: R) -> Result<Self, FileStreamError> {
        let mut magic = [0; 4];
        reader
            .read_exact(&mut magic)
            .map_err(|e| FileStreamError::Invalid(format!("capture header: {e}")))?;
        let stream = match magic {
            [0x0a, 0x0d, 0x0d, 0x0a] => {
                let prefixed = Cursor::new(magic).chain(reader);
                let last_epb_offset = Arc::new(AtomicU64::new(NO_OFFSET));
                let tracker = PcapngBlockTracker::new(prefixed, Arc::clone(&last_epb_offset));
                CaptureReader::Pcapng {
                    reader: PktapStream::new(tracker),
                    last_epb_offset,
                }
            }
            [0xd4, 0xc3, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0xc3, 0xd4]
            | [0x4d, 0x3c, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0x3c, 0x4d] => CaptureReader::Classic {
                reader: ClassicPcapReader::from_magic(magic, reader)
                    .map_err(FileStreamError::Invalid)?,
                offset: 24,
            },
            _ => {
                return Err(FileStreamError::Invalid(
                    "unrecognized capture format".into(),
                ))
            }
        };
        Ok(Self {
            stream,
            truncated: 0,
            finished: false,
            failed: false,
        })
    }
    /// Return validated frames in source arrival order. On Unsupported, discard
    /// all partial output before reopening the original with the eager decoder.
    pub fn next_frame(&mut self) -> Result<Option<ObservedFrame>, FileStreamError> {
        self.next_located().map(|item| item.map(|(frame, _)| frame))
    }

    /// Return validated frames in source arrival order together with the exact
    /// byte offset in the underlying stream where the frame's raw payload begins:
    /// - Classic PCAP: byte immediately after the 16-byte packet record header.
    /// - PCAPNG EPB (`0x00000006`): byte immediately after the 28-byte EPB header.
    pub fn next_located(
        &mut self,
    ) -> Result<Option<(ObservedFrame, Option<u64>)>, FileStreamError> {
        if self.failed {
            return Err(FileStreamError::Invalid("stream already failed".into()));
        }
        if self.finished {
            return Ok(None);
        }
        let located = match &mut self.stream {
            CaptureReader::Classic { reader, offset } => match next_classic_frame(reader) {
                Ok(Some(frame)) => {
                    let Some(raw_offset) = offset.checked_add(16) else {
                        self.failed = true;
                        return Err(FileStreamError::Invalid(
                            "PCAP record offset overflow".into(),
                        ));
                    };
                    let Some(next_offset) =
                        raw_offset.checked_add(frame.observation.data.len() as u64)
                    else {
                        self.failed = true;
                        return Err(FileStreamError::Invalid(
                            "PCAP record offset overflow".into(),
                        ));
                    };
                    *offset = next_offset;
                    Ok(Some((frame, Some(raw_offset))))
                }
                Ok(None) => Ok(None),
                Err(error) => Err(error),
            },
            CaptureReader::Pcapng {
                reader,
                last_epb_offset,
            } => {
                last_epb_offset.store(NO_OFFSET, Ordering::Relaxed);
                match reader.next_frame().map_err(pcapng_error) {
                    Ok(Some(frame)) => {
                        let stored = last_epb_offset.load(Ordering::Relaxed);
                        let raw_offset = (stored != NO_OFFSET).then_some(stored);
                        Ok(Some((frame, raw_offset)))
                    }
                    Ok(None) => Ok(None),
                    Err(error) => Err(error),
                }
            }
        };
        match located {
            Ok(Some((frame, raw_offset))) => {
                if frame.observation.data.len() < frame.observation.original_len as usize {
                    self.truncated += 1;
                }
                Ok(Some((frame, raw_offset)))
            }
            Ok(None) => {
                self.finished = true;
                Ok(None)
            }
            Err(error) => {
                self.failed = true;
                Err(error)
            }
        }
    }
    /// File-level metadata is authoritative only after a successful EOF.
    pub fn metadata(&self) -> Option<FileStreamMetadata> {
        if !self.finished || self.failed {
            return None;
        }
        let (format, recorded) = match &self.stream {
            CaptureReader::Classic { .. } => ("pcap", None),
            CaptureReader::Pcapng { reader, .. } => ("pcapng", reader.recorded_metadata()),
        };
        let (source, stop_reason, dropped, application_dropped, filtered) = recorded.map_or(
            (
                None,
                None,
                Knowledge::Unknown,
                Knowledge::Unknown,
                Knowledge::Unknown,
            ),
            |(source, stop, dropped, app, filtered)| {
                (Some(source), Some(stop), dropped, app, filtered)
            },
        );
        Some(FileStreamMetadata {
            format,
            metadata_origin: source.as_ref().map(|_| MetadataOrigin::RecordedInFile),
            source,
            stop_reason,
            quality: Quality {
                dropped,
                application_dropped,
                filtered,
                truncated: self.truncated,
            },
        })
    }
}

fn next_classic_frame(
    reader: &mut ClassicPcapReader<impl Read>,
) -> Result<Option<ObservedFrame>, FileStreamError> {
    let Some(packet) = reader.next_packet().map_err(FileStreamError::Invalid)? else {
        return Ok(None);
    };
    let attribution = if packet.linktype == crate::pktap::DLT_PKTAP {
        crate::pktap::parse_record(&packet.data)
    } else {
        None
    };
    Ok(Some(ObservedFrame {
        observation: Observation {
            timestamp_ticks: Some(packet.ticks),
            ticks_per_second: Some(packet.frequency),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: packet.linktype,
            original_len: packet.orig_len,
            data: packet.data,
        },
        attribution,
        direction: None,
    }))
}

fn pcapng_error(error: String) -> FileStreamError {
    match error.as_str() {
        "unsupported PCAPNG packet block in capture stream" => {
            FileStreamError::Unsupported("PCAPNG simple or obsolete packet block")
        }
        "unsupported timestamp resolution"
        | "invalid or oversized PCAPNG block"
        | "oversized PCAPNG section header"
        | "too many PCAPNG interfaces"
        | "too many process blocks"
        | "process names too large"
        | "interface metadata too large" => {
            FileStreamError::Unsupported("stream reader limit or feature")
        }
        _ => FileStreamError::Invalid(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Capture;
    use pcap_file::pcap::{PcapHeader, PcapWriter, RawPcapPacket};
    use pcap_file::{DataLink, Endianness, TsResolution};
    use std::io::{Cursor, Read};

    // Force short reads, as a stream need not fill the caller's buffer.
    struct Chunked<R>(R);
    impl<R: Read> Read for Chunked<R> {
        fn read(&mut self, data: &mut [u8]) -> io::Result<usize> {
            let cap = data.len().min(7);
            self.0.read(&mut data[..cap])
        }
    }
    fn compare(bytes: &[u8]) {
        let expected = Capture::from_bytes(bytes.to_vec()).unwrap();
        let mut stream = FileCaptureStream::new(Chunked(Cursor::new(bytes))).unwrap();
        assert!(stream.metadata().is_none());
        for (id, packet) in expected.packets.iter().enumerate() {
            let frame = stream.next_frame().unwrap().expect("matching stream frame");
            let o = frame.observation;
            assert_eq!(o.data, packet.data, "id {id}");
            assert_eq!(
                (
                    o.timestamp_ticks,
                    o.ticks_per_second,
                    o.timestamp_offset_seconds
                ),
                (
                    packet.timestamp_ticks,
                    packet.ticks_per_second,
                    packet.timestamp_offset_seconds
                ),
                "id {id}"
            );
            assert_eq!(
                (o.section, o.interface_id, o.linktype, o.original_len),
                (
                    packet.section,
                    packet.interface_id,
                    packet.linktype,
                    packet.original_len
                ),
                "id {id}"
            );
            assert_eq!(frame.attribution, expected.attribution(id), "id {id}");
            assert_eq!(frame.direction, expected.packet_direction(id), "id {id}");
        }
        assert!(stream.next_frame().unwrap().is_none());
        let meta = stream.metadata().unwrap();
        assert_eq!(meta.format, expected.format);
        assert_eq!(meta.metadata_origin, expected.metadata_origin);
        assert_eq!(
            format!("{:?}", meta.source),
            format!("{:?}", expected.source)
        );
        assert_eq!(
            format!("{:?}", meta.stop_reason),
            format!("{:?}", expected.stop_reason)
        );
        assert_eq!(meta.quality.dropped, expected.quality.dropped);
        assert_eq!(
            meta.quality.application_dropped,
            expected.quality.application_dropped
        );
        assert_eq!(meta.quality.filtered, expected.quality.filtered);
        assert_eq!(meta.quality.truncated, expected.quality.truncated);
    }
    #[test]
    fn coursework_and_protocol_fixtures_match_eager_decoder() {
        compare(include_bytes!(
            "../../../fixtures/coursework_attribution.pcapng"
        ));
        compare(include_bytes!(
            "../../../fixtures/protocol_decode_cases.pcapng"
        ));
        compare(include_bytes!(
            "../../../fixtures/timeline_edge_cases.pcapng"
        ));
    }

    fn classic_fixture(order: Endianness, resolution: TsResolution) -> Vec<u8> {
        let header = PcapHeader {
            endianness: order,
            ts_resolution: resolution,
            datalink: DataLink::LINUX_SLL,
            ts_correction: -3_600,
            ts_accuracy: 5,
            snaplen: 128,
            ..Default::default()
        };
        let mut writer = PcapWriter::with_header(Vec::new(), header).unwrap();
        let last_tick = match resolution {
            TsResolution::MicroSecond => 999_999,
            TsResolution::NanoSecond => 999_999_999,
        };
        // Preserve arrival order across early, equal and high timestamps.
        for (id, ts_sec, ts_frac, orig_len) in [
            (0, 5, last_tick, 6),
            (1, 0, 0, 3),
            (2, 5, last_tick, 3),
            (3, u32::MAX, last_tick, 3),
        ] {
            writer
                .write_raw_packet(&RawPcapPacket {
                    ts_sec,
                    ts_frac,
                    incl_len: 3,
                    orig_len,
                    data: [1, id, 3].to_vec().into(),
                })
                .unwrap();
        }
        writer.into_writer()
    }

    #[test]
    fn classic_stream_matches_eager_endianness_resolution_and_lengths() {
        compare(include_bytes!("../../../fixtures/demo_traffic.pcap"));
        for order in [Endianness::Big, Endianness::Little] {
            for resolution in [TsResolution::MicroSecond, TsResolution::NanoSecond] {
                compare(&classic_fixture(order, resolution));
            }
        }
        let empty = classic_fixture(Endianness::Little, TsResolution::MicroSecond);
        compare(&empty[..24]);
    }

    #[test]
    fn classic_stream_preserves_recorded_pktap_identity() {
        let header = PcapHeader {
            datalink: DataLink::from(crate::pktap::DLT_PKTAP),
            ..Default::default()
        };
        let mut writer = PcapWriter::with_header(Vec::new(), header).unwrap();
        let mut frame = vec![0; 112];
        frame[0..4].copy_from_slice(&112u32.to_le_bytes());
        frame[4..8].copy_from_slice(&1u32.to_le_bytes());
        frame[52..56].copy_from_slice(&123i32.to_le_bytes());
        frame[56..60].copy_from_slice(b"curl");
        for capture in [&frame[..], &frame[..60]] {
            writer
                .write_raw_packet(&RawPcapPacket {
                    ts_sec: 8,
                    ts_frac: 14,
                    incl_len: capture.len() as u32,
                    orig_len: frame.len() as u32,
                    data: capture.into(),
                })
                .unwrap();
        }
        compare(&writer.into_writer());
    }

    #[test]
    fn classic_stream_requires_complete_and_valid_records() {
        let bytes = classic_fixture(Endianness::Little, TsResolution::MicroSecond);
        assert!(matches!(
            FileCaptureStream::new(Chunked(Cursor::new(&bytes[..23]))),
            Err(FileStreamError::Invalid(_))
        ));
        for mut invalid in [
            bytes[..bytes.len() - 1].to_vec(),
            bytes[..bytes.len() - 4].to_vec(),
            bytes.clone(),
        ] {
            if invalid.len() == bytes.len() {
                invalid[28..32].copy_from_slice(&1_000_000u32.to_le_bytes());
            }
            assert!(Capture::from_bytes(invalid.clone()).is_err());
            let mut stream = FileCaptureStream::new(Chunked(Cursor::new(invalid))).unwrap();
            let failure = loop {
                match stream.next_frame() {
                    Ok(Some(_)) => continue,
                    other => break other,
                }
            };
            assert!(matches!(failure, Err(FileStreamError::Invalid(_))));
            assert!(matches!(
                stream.next_frame(),
                Err(FileStreamError::Invalid(_))
            ));
            assert!(stream.metadata().is_none());
        }
    }

    #[test]
    fn saved_capture_retains_recorded_metadata_and_exact_clock() {
        let frame = Observation {
            timestamp_ticks: Some(4_294_967_419),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(-1),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: 6,
            data: vec![1, 2, 3],
        };
        let mut capture = Capture::from_observations(
            vec![frame],
            SourceMetadata {
                backend: "test backend".into(),
                interface: Some("test0".into()),
                clock: Some("realtime".into()),
            },
            StopReason::UserStopped,
            Knowledge::Known(4),
            Knowledge::Unknown,
        )
        .unwrap();
        capture.quality.application_dropped = Knowledge::Known(7);
        let path =
            std::env::temp_dir().join(format!("pa-stream-v26-{}.pcapng", std::process::id()));
        capture.export_live_pcapng(&path).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        compare(&bytes);
        let mut multisection = bytes.clone();
        multisection.extend_from_slice(&bytes);
        compare(&multisection);
        crate::export_recording_selection(Cursor::new(&bytes), &[0], &path).unwrap();
        let subset = std::fs::read(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        compare(&subset);
    }
    #[test]
    fn malformed_and_unsupported_are_distinct_and_never_publish_summary() {
        assert!(matches!(
            FileCaptureStream::new(Cursor::new(b"bad")),
            Err(FileStreamError::Invalid(_))
        ));
        let bytes = include_bytes!("../../../fixtures/coursework_attribution.pcapng");
        let mut truncated = FileCaptureStream::new(Cursor::new(&bytes[..bytes.len() - 1])).unwrap();
        let failure = loop {
            match truncated.next_frame() {
                Ok(Some(_)) => continue,
                other => break other,
            }
        };
        assert!(matches!(failure, Err(FileStreamError::Invalid(_))));
        assert!(truncated.metadata().is_none());

        // A valid Simple Packet Block is supported by the eager decoder but
        // not yet this bounded adapter. Its output must be discarded on fallback.
        let mut simple = bytes.to_vec();
        simple.extend_from_slice(&[3, 0, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 16, 0, 0, 0]);
        assert!(Capture::from_bytes(simple.clone()).is_ok());
        let mut stream = FileCaptureStream::new(Cursor::new(simple)).unwrap();
        let failure = loop {
            match stream.next_frame() {
                Ok(Some(_)) => continue,
                other => break other,
            }
        };
        assert!(matches!(failure, Err(FileStreamError::Unsupported(_))));
        assert!(stream.metadata().is_none());
    }

    fn verify_located_offsets(bytes: &[u8]) -> usize {
        let mut stream = FileCaptureStream::new(Chunked(Cursor::new(bytes))).unwrap();
        let mut count = 0;
        while let Some((frame, raw_offset)) = stream.next_located().unwrap() {
            let offset =
                raw_offset.expect("stream frame must yield exact raw byte offset") as usize;
            let end = offset + frame.observation.data.len();
            assert!(
                end <= bytes.len(),
                "frame {count} offset {offset}..{end} exceeds input len {}",
                bytes.len()
            );
            assert_eq!(
                &bytes[offset..end],
                frame.observation.data.as_slice(),
                "frame {count} raw payload bytes mismatch at offset {offset}"
            );
            count += 1;
        }
        assert!(stream.metadata().is_some());
        count
    }

    fn mixed_endian_pcapng_section(big: bool, payload: &[u8]) -> Vec<u8> {
        let u16b = |v: u16| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let u32b = |v: u32| {
            if big {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            }
        };
        let block = |t: u32, body: &[u8]| {
            let len = (body.len() + 12) as u32;
            let mut b = Vec::new();
            b.extend(u32b(t));
            b.extend(u32b(len));
            b.extend(body);
            b.extend(u32b(len));
            b
        };
        let option = |b: &mut Vec<u8>, typ: u16, val: &[u8]| {
            b.extend(u16b(typ));
            b.extend(u16b(val.len() as u16));
            b.extend(val);
            while b.len() % 4 != 0 {
                b.push(0);
            }
        };
        let mut sh = Vec::new();
        sh.extend(u32b(0x1a2b3c4d));
        sh.extend(u16b(1));
        sh.extend(u16b(0));
        sh.extend([255; 8]);
        let mut idb = Vec::new();
        idb.extend(u16b(101));
        idb.extend(u16b(0));
        idb.extend(u32b(65535));
        option(&mut idb, 9, &[9]);
        idb.extend([0; 4]);
        let mut epb = Vec::new();
        epb.extend(u32b(0)); // interface_id
        epb.extend(u32b(0)); // ts_high
        epb.extend(u32b(42)); // ts_low
        epb.extend(u32b(payload.len() as u32));
        epb.extend(u32b(payload.len() as u32));
        epb.extend(payload);
        while epb.len() % 4 != 0 {
            epb.push(0);
        }
        option(&mut epb, 2, &u32b(2)); // direction option after payload
        epb.extend([0; 4]);
        let mut result = block(0x0a0d0d0a, &sh);
        result.extend(block(1, &idb));
        result.extend(block(6, &epb));
        result
    }

    #[test]
    fn next_located_matches_exact_raw_bytes_for_classic_and_pcapng_fixtures() {
        assert!(verify_located_offsets(include_bytes!("../../../fixtures/demo_traffic.pcap")) > 0);
        assert!(
            verify_located_offsets(include_bytes!(
                "../../../fixtures/timeline_edge_cases.pcapng"
            )) > 0
        );
        assert!(
            verify_located_offsets(include_bytes!(
                "../../../fixtures/coursework_attribution.pcapng"
            )) > 0
        );
        assert!(
            verify_located_offsets(include_bytes!(
                "../../../fixtures/protocol_decode_cases.pcapng"
            )) > 0
        );

        for order in [Endianness::Big, Endianness::Little] {
            for resolution in [TsResolution::MicroSecond, TsResolution::NanoSecond] {
                assert_eq!(
                    verify_located_offsets(&classic_fixture(order, resolution)),
                    4
                );
            }
        }

        let mut mixed = mixed_endian_pcapng_section(false, b"\x45\x00\x00\x14\xaa\xbb\xcc");
        mixed.extend(mixed_endian_pcapng_section(true, b"\x60\x00\x00\x00\x11"));
        mixed.extend(mixed_endian_pcapng_section(false, b""));
        assert_eq!(verify_located_offsets(&mixed), 3);
    }

    #[test]
    fn classic_pcap_allows_snaplen_truncated_orig_len_and_advances_offsets() {
        // snaplen = 64, incl_len = 64, orig_len = 1500 (valid snaplen truncation)
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0xd4, 0xc3, 0xb2, 0xa1]); // LE microsecond
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&4u16.to_le_bytes());
        bytes.extend_from_slice(&0i32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&64u32.to_le_bytes()); // snaplen = 64
        bytes.extend_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET

        let first_payload: Vec<u8> = (0u8..64u8).collect();
        bytes.extend_from_slice(&100u32.to_le_bytes()); // ts_sec
        bytes.extend_from_slice(&500u32.to_le_bytes()); // ts_usec
        bytes.extend_from_slice(&64u32.to_le_bytes()); // incl_len = 64
        bytes.extend_from_slice(&1500u32.to_le_bytes()); // orig_len = 1500 > snaplen
        bytes.extend_from_slice(&first_payload);

        let second_payload = vec![0xaa, 0xbb, 0xcc, 0xdd];
        bytes.extend_from_slice(&101u32.to_le_bytes());
        bytes.extend_from_slice(&250u32.to_le_bytes());
        bytes.extend_from_slice(&(second_payload.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(second_payload.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&second_payload);

        compare(&bytes);
        assert_eq!(verify_located_offsets(&bytes), 2);

        let mut stream = FileCaptureStream::new(Chunked(Cursor::new(&bytes))).unwrap();
        let (f0, off0) = stream.next_located().unwrap().unwrap();
        assert_eq!(off0, Some(24 + 16));
        assert_eq!(f0.observation.data.len(), 64);
        assert_eq!(f0.observation.original_len, 1500);
        let (f1, off1) = stream.next_located().unwrap().unwrap();
        assert_eq!(off1, Some(24 + 16 + 64 + 16));
        assert_eq!(f1.observation.data, second_payload);
        assert!(stream.next_located().unwrap().is_none());
        assert_eq!(stream.metadata().unwrap().quality.truncated, 1);
    }

    #[test]
    fn classic_pcap_masks_fcs_bits_in_upper_linktype_words() {
        // RFC draft-ietf-opsawg-pcap §4: upper bits carry FCS length/flag (e.g., 4-byte FCS => 0x5000_0001).
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0xa1, 0xb2, 0xc3, 0xd4]); // BE microsecond
        bytes.extend_from_slice(&2u16.to_be_bytes());
        bytes.extend_from_slice(&4u16.to_be_bytes());
        bytes.extend_from_slice(&0i32.to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&65535u32.to_be_bytes());
        bytes.extend_from_slice(&0x5000_0001u32.to_be_bytes()); // Ethernet (1) + FCS bits

        let mut eth = vec![0u8; 34];
        eth[12..14].copy_from_slice(&[0x08, 0x00]); // IPv4
        eth[14] = 0x45;
        eth[16..18].copy_from_slice(&20u16.to_be_bytes());
        bytes.extend_from_slice(&10u32.to_be_bytes());
        bytes.extend_from_slice(&20u32.to_be_bytes());
        bytes.extend_from_slice(&(eth.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&(eth.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&eth);

        compare(&bytes);
        let mut stream = FileCaptureStream::new(Chunked(Cursor::new(&bytes))).unwrap();
        let frame = stream.next_frame().unwrap().unwrap();
        assert_eq!(frame.observation.linktype, 1);
        let cap = Capture::from_bytes(bytes).unwrap();
        assert_eq!(cap.packets[0].linktype, 1);
        assert_eq!(cap.packets[0].protocol, "IPv4");
    }

    #[test]
    fn file_stream_rejects_crafted_epb_with_overflowing_captured_len() {
        let mut bytes = Vec::new();
        // SHB (28 bytes)
        bytes.extend_from_slice(&0x0a0d0d0au32.to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());
        bytes.extend_from_slice(&0x1a2b3c4du32.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&(-1i64).to_le_bytes());
        bytes.extend_from_slice(&28u32.to_le_bytes());
        // IDB (20 bytes)
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&20u32.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&0u16.to_le_bytes());
        bytes.extend_from_slice(&65535u32.to_le_bytes());
        bytes.extend_from_slice(&20u32.to_le_bytes());
        // Crafted EPB (32 bytes) with captured_len = u32::MAX - 1
        bytes.extend_from_slice(&6u32.to_le_bytes());
        bytes.extend_from_slice(&32u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&(u32::MAX - 1).to_le_bytes());
        bytes.extend_from_slice(&u32::MAX.to_le_bytes());
        bytes.extend_from_slice(&32u32.to_le_bytes());

        let mut stream = FileCaptureStream::new(Chunked(Cursor::new(bytes))).unwrap();
        assert!(matches!(
            stream.next_frame(),
            Err(FileStreamError::Invalid(_))
        ));
        assert!(stream.metadata().is_none());
    }
}
