use crate::{
    history::{Writer, INGEST_BATCH},
    recording::{Identity, Recording},
    sqlite::Result,
};
use protocol_analyzer_core::{FileCaptureStream, Observation};
use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Seek},
    path::Path,
    thread,
    time::{Duration, Instant},
};

mod progress;
pub use progress::{ImportControl, ImportPhase};

/// Marks errors originating from the input capture file itself (missing/unreadable
/// source, truncated/invalid/unsupported PCAP or PCAPNG bytes) rather than the
/// cache/scratch destination directory.
#[derive(Debug)]
pub(crate) struct SourceImportError(pub(crate) Box<dyn std::error::Error + Send + Sync>);

impl std::fmt::Display for SourceImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for SourceImportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

pub(crate) fn unwrap_source_error(
    error: Box<dyn std::error::Error + Send + Sync>,
) -> Box<dyn std::error::Error + Send + Sync> {
    match error.downcast::<SourceImportError>() {
        Ok(source) => source.0,
        Err(other) => other,
    }
}

/// Inline-payload import (used for tests or live-replay simulations without a
/// separate canonical recording file).
pub fn capture_inline(
    input: &Path,
    directory: &Path,
    replay_live: bool,
    frames_per_second: u64,
) -> Result<(usize, f64)> {
    let started = Instant::now();
    let mut source =
        FileCaptureStream::new(BufReader::with_capacity(256 * 1024, File::open(input)?))?;
    let mut writer = Writer::create(directory, "file import", replay_live)?;
    let mut total = 0usize;
    loop {
        let added = writer.append(|| Ok(source.next_frame()?))?;
        total += added;
        if added < INGEST_BATCH {
            break;
        }
        if frames_per_second > 0 {
            let target = Duration::from_secs_f64(total as f64 / frames_per_second as f64);
            thread::sleep(target.saturating_sub(started.elapsed()));
        }
    }
    writer.seal(
        &source
            .metadata()
            .ok_or("source never reached a valid EOF")?,
    )?;
    Ok((total, started.elapsed().as_secs_f64()))
}

/// Single-pass canonical offset import for classic PCAP and PCAPNG files.
/// Copies the immutable source recording into `directory/recording`, reads it
/// once via `FileCaptureStream::next_located()`, and seals the featherweight
/// SQLite index.
pub fn capture_offsets(input: &Path, directory: &Path) -> Result<(usize, f64)> {
    capture_offsets_with_progress(input, directory, &ImportControl::default())
        .map_err(unwrap_source_error)
}

pub(crate) fn capture_offsets_with_progress(
    input: &Path,
    directory: &Path,
    progress: &ImportControl,
) -> Result<(usize, f64)> {
    capture_offsets_impl(input, directory, true, progress)
}

pub(crate) fn capture_offsets_in_existing_dir_with_progress(
    input: &Path,
    directory: &Path,
    progress: &ImportControl,
) -> Result<(usize, f64)> {
    capture_offsets_impl(input, directory, false, progress)
}

fn capture_offsets_impl(
    input: &Path,
    directory: &Path,
    create_dir: bool,
    progress: &ImportControl,
) -> Result<(usize, f64)> {
    let started = Instant::now();
    progress.check()?;
    let mut input_file = File::open(input).map_err(|e| SourceImportError(e.into()))?;
    let identity = Identity::of(&input_file).map_err(SourceImportError)?;
    let mut magic = [0; 4];
    input_file
        .read_exact(&mut magic)
        .map_err(|e| SourceImportError(e.into()))?;
    input_file
        .rewind()
        .map_err(|e| SourceImportError(e.into()))?;
    let label = if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
        "pcapng"
    } else {
        "pcap"
    };
    let copy = || {
        Recording::copy_with_progress(
            directory,
            &mut input_file,
            identity,
            identity.len(),
            progress,
        )
    };
    let (mut writer, recording) = if create_dir {
        Writer::create_located(directory, label, copy)?
    } else {
        Writer::create_located_in_existing(directory, label, copy)?
    };
    let result = index_private_copy(&mut writer, &recording, identity.len(), progress);
    if result.is_err() && progress.is_cancelled() {
        writer.abandon_private_import();
    }
    Ok((result?, started.elapsed().as_secs_f64()))
}

fn index_private_copy(
    writer: &mut Writer,
    recording: &Recording,
    total_bytes: u64,
    progress: &ImportControl,
) -> Result<usize> {
    let stream = recording.stream_handle()?;
    let mut source = FileCaptureStream::new(BufReader::with_capacity(256 * 1024, stream))
        .map_err(|e| SourceImportError(e.into()))?;
    let mut total = 0usize;
    let mut bytes = 0;
    loop {
        progress.update(ImportPhase::Reading {
            frames: total as u64,
            bytes,
            total: total_bytes,
        })?;
        let added = writer.append_located(|| {
            progress.check()?;
            let Some((frame, raw_offset)) = source
                .next_located()
                .map_err(|e| SourceImportError(e.into()))?
            else {
                return Ok(None);
            };
            let offset = raw_offset.ok_or_else(|| {
                SourceImportError("capture stream frame does not have a raw payload offset".into())
            })?;
            bytes = offset.saturating_add(frame.observation.data.len() as u64);
            Ok(Some((frame, offset)))
        })?;
        total += added;
        if added < INGEST_BATCH {
            break;
        }
    }
    recording.validate()?;
    let metadata = source
        .metadata()
        .ok_or_else(|| SourceImportError("source never reached a valid EOF".into()))?;
    writer.seal_with_progress(&metadata, progress)?;
    progress.update(ImportPhase::Verifying)?;
    Ok(total)
}

/// Sequential locator for append-only active PCAPNG recordings (`ActiveIndex`),
/// verifying every delivered `Observation` against the readable byte prefix of
/// the live recording file.
pub(crate) struct PcapngLocators<R> {
    source: R,
    position: u64,
    end: u64,
    endian: Option<bool>,
    section: u32,
    interfaces: Vec<(u32, u32, u64, i64)>,
}

impl<R: BufRead> PcapngLocators<R> {
    pub(crate) fn new(source: R, end: u64) -> Self {
        Self {
            source,
            position: 0,
            end,
            endian: None,
            section: 0,
            interfaces: Vec::new(),
        }
    }

    pub(crate) fn set_end(&mut self, end: u64) {
        self.end = end;
    }

    pub(crate) fn position(&self) -> u64 {
        self.position
    }

    fn word(b: &[u8], le: bool) -> u32 {
        let a = [b[0], b[1], b[2], b[3]];
        if le {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        }
    }

    fn qword(b: &[u8], le: bool) -> u64 {
        let a = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
        if le {
            u64::from_le_bytes(a)
        } else {
            u64::from_be_bytes(a)
        }
    }

    fn read_block(&mut self) -> Result<Option<(u32, u64, Vec<u8>, bool)>> {
        if self.position == self.end {
            return Ok(None);
        }
        if self.position > self.end {
            return Err("PCAPNG locator passed canonical EOF".into());
        }
        let offset = self.position;
        let mut head = [0u8; 8];
        self.source.read_exact(&mut head)?;
        let section_header = head[..4] == [0x0a, 0x0d, 0x0d, 0x0a];
        let le = if section_header {
            let mut bom = [0u8; 4];
            self.source.read_exact(&mut bom)?;
            match bom {
                [0x4d, 0x3c, 0x2b, 0x1a] => true,
                [0x1a, 0x2b, 0x3c, 0x4d] => false,
                _ => return Err("invalid PCAPNG byte-order magic".into()),
            }
        } else {
            self.endian.ok_or("PCAPNG block before section header")?
        };
        let block_type = if section_header {
            0x0a0d0d0a
        } else {
            Self::word(&head[..4], le)
        };
        let length = Self::word(&head[4..8], le) as usize;
        let prefix = if section_header { 12 } else { 8 };
        const MAX_BLOCK: usize = 16 * 1024 * 1024;
        if length < prefix + 4
            || length > MAX_BLOCK
            || length % 4 != 0
            || offset
                .checked_add(length as u64)
                .filter(|v| *v <= self.end)
                .is_none()
        {
            return Err("invalid PCAPNG block length".into());
        }
        let mut rest = vec![0; length - prefix];
        self.source.read_exact(&mut rest)?;
        if Self::word(&rest[rest.len() - 4..], le) as usize != length {
            return Err("PCAPNG block length trailer mismatch".into());
        }
        self.position += length as u64;
        rest.truncate(rest.len() - 4);
        if section_header {
            self.endian = Some(le);
            self.section = self
                .section
                .checked_add(1)
                .ok_or("PCAPNG section overflow")?;
            self.interfaces.clear();
            if rest.len() < 12 {
                return Err("short PCAPNG section header".into());
            }
        }
        Ok(Some((block_type, offset, rest, le)))
    }

    fn add_interface(&mut self, body: &[u8], le: bool) -> Result<()> {
        if body.len() < 8 {
            return Err("short PCAPNG interface block".into());
        }
        let link = u32::from(if le {
            u16::from_le_bytes([body[0], body[1]])
        } else {
            u16::from_be_bytes([body[0], body[1]])
        });
        let snap = Self::word(&body[4..8], le);
        let mut freq = 1_000_000u64;
        let mut offset = 0i64;
        let mut at = 8;
        while at < body.len() {
            if body.len() - at < 4 {
                return Err("truncated PCAPNG interface option".into());
            }
            let code = if le {
                u16::from_le_bytes([body[at], body[at + 1]])
            } else {
                u16::from_be_bytes([body[at], body[at + 1]])
            };
            let n = if le {
                u16::from_le_bytes([body[at + 2], body[at + 3]])
            } else {
                u16::from_be_bytes([body[at + 2], body[at + 3]])
            } as usize;
            at += 4;
            if code == 0 {
                if n != 0 {
                    return Err("invalid PCAPNG end option".into());
                }
                break;
            }
            let padded = (n + 3) & !3;
            if at + padded > body.len() {
                return Err("PCAPNG option exceeds block".into());
            }
            if code == 9 {
                if n != 1 {
                    return Err("invalid PCAPNG timestamp resolution".into());
                }
                let v = body[at];
                freq = if v & 0x80 == 0 {
                    10u64
                        .checked_pow(u32::from(v))
                        .ok_or("unsupported timestamp resolution")?
                } else {
                    2u64.checked_pow(u32::from(v & 0x7f))
                        .ok_or("unsupported timestamp resolution")?
                };
            }
            if code == 14 {
                if n != 8 {
                    return Err("invalid PCAPNG timestamp offset".into());
                }
                offset = Self::qword(&body[at..at + 8], le) as i64;
            }
            at += padded;
        }
        self.interfaces.push((link, snap, freq, offset));
        Ok(())
    }

    pub(crate) fn match_record(&mut self, obs: &Observation) -> Result<u64> {
        loop {
            let (kind, block_at, body, le) = self
                .read_block()?
                .ok_or("PCAPNG ended before indexed frame")?;
            match kind {
                0x0a0d0d0a => (),
                1 => self.add_interface(&body, le)?,
                6 => {
                    if body.len() < 20 {
                        return Err("truncated PCAPNG enhanced packet block".into());
                    }
                    let iface = Self::word(&body[..4], le) as usize;
                    let (link, snap, freq, ts_offset) = *self
                        .interfaces
                        .get(iface)
                        .ok_or("PCAPNG packet references unknown interface")?;
                    let ticks = (u64::from(Self::word(&body[4..8], le)) << 32)
                        | u64::from(Self::word(&body[8..12], le));
                    let cap = Self::word(&body[12..16], le) as usize;
                    let orig = Self::word(&body[16..20], le);
                    let padded = cap
                        .checked_add(3)
                        .map(|n| n & !3)
                        .ok_or("invalid PCAPNG enhanced packet length")?;
                    let needed = 20usize
                        .checked_add(padded)
                        .ok_or("invalid PCAPNG enhanced packet length")?;
                    if cap > orig as usize
                        || (snap != 0 && cap > snap as usize)
                        || needed > body.len()
                    {
                        return Err("invalid PCAPNG enhanced packet length".into());
                    }
                    if obs.section.checked_add(1) != Some(self.section)
                        || obs.interface_id != iface as u32
                        || obs.linktype != link
                        || obs.timestamp_ticks != Some(ticks)
                        || obs.ticks_per_second != Some(freq)
                        || obs.timestamp_offset_seconds != Some(ts_offset)
                        || obs.original_len != orig
                        || obs.data.len() != cap
                    {
                        return Err("PCAPNG locator metadata disagrees with Core stream".into());
                    }
                    let raw = block_at + 28;
                    if body[20..20 + cap] != obs.data {
                        return Err("PCAPNG raw bytes disagree with Core stream".into());
                    }
                    return Ok(raw);
                }
                3 | 2 => {
                    return Err(
                        "PCAPNG SPB/obsolete packet block has no supported timestamp locator"
                            .into(),
                    )
                }
                _ => (),
            }
        }
    }

    pub(crate) fn finish(&mut self) -> Result<()> {
        while let Some((kind, _, body, le)) = self.read_block()? {
            match kind {
                1 => self.add_interface(&body, le)?,
                2 | 3 | 6 => return Err("unindexed PCAPNG packet block after Core EOF".into()),
                _ => (),
            }
        }
        if self.position != self.end || !self.source.fill_buf()?.is_empty() {
            return Err("PCAPNG locator did not cover canonical file".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::PcapngLocators;
    use protocol_analyzer_core::Observation;
    use std::io::Cursor;

    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let len = (12 + body.len()) as u32;
        let mut out = Vec::with_capacity(len as usize);
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(&len.to_le_bytes());
        out
    }

    fn shb_and_idb() -> Vec<u8> {
        let mut shb = Vec::new();
        shb.extend_from_slice(&0x1a2b_3c4du32.to_le_bytes());
        shb.extend_from_slice(&1u16.to_le_bytes());
        shb.extend_from_slice(&0u16.to_le_bytes());
        shb.extend_from_slice(&(-1i64).to_le_bytes());
        let mut idb = Vec::new();
        idb.extend_from_slice(&1u16.to_le_bytes());
        idb.extend_from_slice(&0u16.to_le_bytes());
        idb.extend_from_slice(&0u32.to_le_bytes()); // snaplen = unlimited
        let mut out = block(0x0a0d_0d0a, &shb);
        out.extend_from_slice(&block(1, &idb));
        out
    }

    #[test]
    fn pcapng_locator_rejects_overflowing_epb_captured_lengths_cleanly() {
        let dummy_obs = Observation {
            timestamp_ticks: Some(0),
            ticks_per_second: Some(1_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: 4,
            data: vec![1, 2, 3, 4],
        };

        for bad_cap in [u32::MAX, u32::MAX - 2, u32::MAX - 16, 1024] {
            let mut stream = shb_and_idb();
            let mut epb = Vec::new();
            epb.extend_from_slice(&0u32.to_le_bytes()); // interface_id
            epb.extend_from_slice(&0u32.to_le_bytes()); // ts_high
            epb.extend_from_slice(&0u32.to_le_bytes()); // ts_low
            epb.extend_from_slice(&bad_cap.to_le_bytes()); // cap_len
            epb.extend_from_slice(&u32::MAX.to_le_bytes()); // orig_len
            stream.extend_from_slice(&block(6, &epb));

            let mut locator = PcapngLocators::new(Cursor::new(stream.as_slice()), stream.len() as u64);
            let err = locator.match_record(&dummy_obs).unwrap_err();
            assert!(
                err.to_string().contains("invalid PCAPNG enhanced packet length"),
                "cap={bad_cap}: {err}"
            );
        }

        // Valid EPB still matches cleanly.
        let mut stream = shb_and_idb();
        let epb_offset = stream.len() as u64;
        let mut epb = Vec::new();
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&0u32.to_le_bytes());
        epb.extend_from_slice(&4u32.to_le_bytes());
        epb.extend_from_slice(&4u32.to_le_bytes());
        epb.extend_from_slice(&[1, 2, 3, 4]);
        stream.extend_from_slice(&block(6, &epb));
        let mut locator = PcapngLocators::new(Cursor::new(stream.as_slice()), stream.len() as u64);
        assert_eq!(locator.match_record(&dummy_obs).unwrap(), epb_offset + 28);
        locator.finish().unwrap();
    }
}
