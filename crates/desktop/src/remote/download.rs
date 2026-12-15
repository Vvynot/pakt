use super::{
    hex_bytes,
    transport::{Error, Reply},
    unsigned,
};
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::{Seek, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) const B64_CHUNK_BYTES: u64 = 1024 * 1024;
const CHUNK_BYTES: u64 = 256 * 1024;
const LEGACY_CHUNK_BYTES: u64 = 32 * 1024;
const PCAP_HEADER_BYTES: u64 = 24;

#[derive(Clone, Copy)]
pub(super) enum SaveTarget {
    Segment(Segment),
    // Only available for a stopped recording with a server generation token.
    Recording { packets: u64 },
}
impl From<Segment> for SaveTarget {
    fn from(value: Segment) -> Self {
        Self::Segment(value)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Segment {
    pub(super) number: u32,
    pub(super) bytes: u64,
}

#[derive(Default)]
pub(super) struct Archive {
    pub(super) segments: Vec<Segment>,
    pub(super) next: Option<u32>,
}

impl Archive {
    pub(super) fn from_reply(value: &Value) -> Result<Self, Error> {
        let malformed = || Error::Transport("封存目录响应无效".into());
        let entries = value["segments"]
            .as_array()
            .filter(|items| items.len() <= 32)
            .ok_or_else(malformed)?;
        let mut segments = Vec::with_capacity(entries.len());
        for item in entries {
            let number = unsigned(&item["segment"])
                .and_then(|id| u32::try_from(id).ok())
                .filter(|id| *id != 0)
                .ok_or_else(malformed)?;
            let bytes = unsigned(&item["bytes"])
                .filter(|count| *count >= PCAP_HEADER_BYTES)
                .ok_or_else(malformed)?;
            if item["format"] != "pcap"
                || segments
                    .last()
                    .is_some_and(|prior: &Segment| prior.number >= number)
            {
                return Err(malformed());
            }
            segments.push(Segment { number, bytes });
        }
        let next = match value.get("next_after_segment") {
            Some(Value::Null) => None,
            Some(cursor) => Some(
                unsigned(cursor)
                    .and_then(|id| u32::try_from(id).ok())
                    .filter(|id| segments.last().is_some_and(|last| *id == last.number))
                    .ok_or_else(malformed)?,
            ),
            None => return Err(malformed()),
        };
        Ok(Self { segments, next })
    }
}

#[derive(Clone)]
pub(super) struct Progress {
    pub(super) total: u64,
    pub(super) written: Arc<AtomicU64>,
}

pub(super) struct Download {
    pub(super) session: String,
    generation: Option<String>,
    target: SaveTarget,
    b64: bool,
    pub(super) destination: PathBuf,
    pub(super) progress: Progress,
}

impl Download {
    pub(super) fn new(
        session: String,
        generation: Option<String>,
        target: impl Into<SaveTarget>,
        destination: PathBuf,
    ) -> Self {
        let target = target.into();
        Self {
            session,
            generation,
            target,
            b64: false,
            destination,
            progress: Progress {
                total: match target {
                    SaveTarget::Segment(s) => s.bytes,
                    SaveTarget::Recording { .. } => 0,
                },
                written: Arc::new(AtomicU64::new(0)),
            },
        }
    }

    pub(super) fn with_b64(mut self, enabled: bool) -> Self {
        self.b64 = enabled;
        self
    }

    pub(super) fn save(self, mut get: impl FnMut(Value) -> Reply, cancelled: &AtomicBool) -> Reply {
        if self.destination.symlink_metadata().is_ok() {
            return Err(Error::LocalIo("目标文件已存在，请选择新文件名".into()));
        }
        let mut staged = Staged::new(&self.destination)?;
        let file = staged.file.as_mut().unwrap();
        let mut header = None;
        let mut written = 0;
        match self.target {
            SaveTarget::Segment(segment) => self.copy_segment(
                segment,
                &mut get,
                cancelled,
                file,
                &mut header,
                &mut written,
            )?,
            SaveTarget::Recording { packets } => {
                let generation = self
                    .generation
                    .as_deref()
                    .filter(|g| !g.is_empty())
                    .ok_or_else(|| Error::Transport("无法核对这次录制，请分别保存片段".into()))?;
                let mut after = 0u32;
                let mut remaining = packets;
                loop {
                    if cancelled.load(Ordering::Acquire) {
                        return Err(Error::Cancelled);
                    }
                    let page = get(
                        json!({"v":1,"id":"1","op":"segments","session_id":self.session,"limit":32,"after_segment":after,"generation":generation}),
                    )?;
                    if page["generation"].as_str() != Some(generation) {
                        return Err(Error::Transport("远端录制已改变".into()));
                    }
                    let archive = Archive::from_reply(&page)?;
                    if archive.segments.is_empty() {
                        return Err(Error::Transport("未找到录制片段".into()));
                    }
                    for segment in archive.segments {
                        if after.checked_add(1) != Some(segment.number)
                            || segment.bytes == PCAP_HEADER_BYTES
                            || remaining == 0
                        {
                            return Err(Error::Transport(
                                "远端录制片段缺失、为空或顺序不符".into(),
                            ));
                        }
                        let start = written;
                        self.copy_segment(
                            segment,
                            &mut get,
                            cancelled,
                            file,
                            &mut header,
                            &mut written,
                        )?;
                        verify_segment(
                            file,
                            start,
                            written,
                            header.unwrap(),
                            &mut remaining,
                            cancelled,
                        )?;
                        after = segment.number;
                    }
                    if archive.next.is_none() {
                        break;
                    }
                }
                if remaining != 0 {
                    return Err(Error::Transport("录制帧数与已封存文件不符".into()));
                }
            }
        }
        staged.publish(&self.destination, cancelled)?;
        Ok(json!({
            "filename":self.destination.file_name().map(|name|name.to_string_lossy()).unwrap_or_default(),
            "bytes":written
        }))
    }
    fn copy_segment(
        &self,
        segment: Segment,
        get: &mut impl FnMut(Value) -> Reply,
        cancelled: &AtomicBool,
        out: &mut File,
        first_header: &mut Option<[u8; 24]>,
        written: &mut u64,
    ) -> Result<(), Error> {
        let mut chunk_bytes = if self.b64 {
            B64_CHUNK_BYTES
        } else {
            CHUNK_BYTES
        };
        let mut offset = 0;
        while offset < segment.bytes {
            if cancelled.load(Ordering::Acquire) {
                return Err(Error::Cancelled);
            }
            let requested = (segment.bytes - offset).min(chunk_bytes);
            let mut request = json!({
                "v":1, "id":"1", "op":"export_chunk", "session_id":self.session,
                "segment":segment.number, "offset":offset.to_string(), "limit":requested,
            });
            if self.b64 {
                request["encoding"] = json!("b64");
            }
            if let Some(token) = &self.generation {
                request["generation"] = json!(token);
            }
            let result = match get(request) {
                Ok(reply) => reply,
                Err(Error::Remote { code, .. })
                    if !self.b64 && code == "invalid_request" && requested > LEGACY_CHUNK_BYTES =>
                {
                    chunk_bytes = LEGACY_CHUNK_BYTES;
                    continue;
                }
                Err(err) => return Err(err),
            };
            if self
                .generation
                .as_deref()
                .is_some_and(|g| result["generation"].as_str() != Some(g))
            {
                return Err(Error::Transport("远端录制身份不匹配".into()));
            }
            let next = offset + requested;
            let bytes = verified_chunk(&result, offset, requested, self.b64, segment.bytes)?;
            // Agent segments are independent classic PCAP files. Preserve the
            // first global header exactly, and omit only subsequent copies.
            let data = if offset == 0 {
                let header = bytes
                    .get(..24)
                    .ok_or_else(|| Error::Transport("远端片段的文件头不完整".into()))?;
                if let Some(first) = first_header.as_ref() {
                    if first != header {
                        return Err(Error::Transport("片段的链路类型或时间精度不一致".into()));
                    }
                    &bytes[24..]
                } else {
                    *first_header = Some(header.try_into().unwrap());
                    &bytes[..]
                }
            } else {
                &bytes[..]
            };
            out.write_all(data).map_err(local_io)?;
            *written = written
                .checked_add(data.len() as u64)
                .ok_or_else(|| Error::Transport("文件长度溢出".into()))?;
            offset = next;
            self.progress.written.store(*written, Ordering::Release);
        }
        Ok(())
    }
}

// Parse each segment independently so a truncated record cannot consume bytes
// from the next one. Stream back from the staging handle, never a supplied path.
fn verify_segment(
    file: &mut File,
    start: u64,
    end: u64,
    header: [u8; 24],
    remaining: &mut u64,
    cancelled: &AtomicBool,
) -> Result<(), Error> {
    use std::io::{BufReader, Read, SeekFrom};
    let mut pos = start;
    if start == 0 {
        pos = PCAP_HEADER_BYTES
    }
    let bad = || Error::Transport("录制片段不完整或帧数不一致".into());
    file.seek(SeekFrom::Start(pos)).map_err(local_io)?;
    let bytes = header.as_slice().chain(file.take(end - pos));
    let mut input =
        protocol_analyzer_core::FileCaptureStream::new(BufReader::with_capacity(128 * 1024, bytes))
            .map_err(|_| bad())?;
    while input.next_frame().map_err(|_| bad())?.is_some() {
        if cancelled.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        *remaining = remaining.checked_sub(1).ok_or_else(bad)?;
    }
    if file.stream_position().map_err(local_io)? != end {
        return Err(bad());
    }
    Ok(())
}

fn verified_chunk(
    response: &Value,
    offset: u64,
    requested: u64,
    b64: bool,
    total: u64,
) -> Result<Vec<u8>, Error> {
    let invalid = || Error::Transport("封存片段的偏移或字节数与目录不符".into());
    let next = offset + requested;
    let valid_end = if next == total {
        response.get("next_offset") == Some(&Value::Null)
    } else {
        unsigned(&response["next_offset"]) == Some(next)
    };
    if unsigned(&response["offset"]) != Some(offset) || !valid_end {
        return Err(invalid());
    }
    let bytes = if b64 {
        let encoded = response["bytes_b64"]
            .as_str()
            .filter(|data| data.len() == (requested.div_ceil(3) * 4) as usize)
            .filter(|_| response.get("bytes_hex").is_none())
            .ok_or_else(invalid)?;
        super::feed::decode_b64(encoded).map_err(|_| invalid())?
    } else {
        let hex = response["bytes_hex"]
            .as_str()
            .filter(|hex| hex.len() == (requested * 2) as usize)
            .filter(|_| response.get("bytes_b64").is_none())
            .ok_or_else(invalid)?;
        hex_bytes(hex)
    };
    if bytes.len() as u64 != requested {
        return Err(invalid());
    }
    Ok(bytes)
}

struct Staged {
    directory: PathBuf,
    file: Option<File>,
}

impl Staged {
    fn new(destination: &Path) -> Result<Self, Error> {
        let directory = destination
            .parent()
            .ok_or_else(|| Error::LocalIo("无法定位目标目录".into()))?;
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let directory = directory.join(format!(".pa-download-{}-{nonce}.tmp", std::process::id()));
        let dir_builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let mut dir_builder = dir_builder;
        let mut options = OpenOptions::new();
        options.write(true).read(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            dir_builder.mode(0o700);
            options.mode(0o600);
        }
        dir_builder.create(&directory).map_err(local_io)?;
        let mut staged = Self {
            directory,
            file: None,
        };
        staged.file = Some(
            options
                .open(staged.directory.join("capture"))
                .map_err(local_io)?,
        );
        Ok(staged)
    }

    fn publish(mut self, destination: &Path, cancelled: &AtomicBool) -> Result<(), Error> {
        let file = self.file.take().unwrap();
        file.sync_all().map_err(local_io)?;
        drop(file);
        if cancelled.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        let staged_path = self.directory.join("capture");
        // Both paths are on the chosen filesystem. A competing destination is preserved.
        match publish_atomic_no_clobber(&staged_path, destination) {
            Ok(()) => Ok(()),
            Err(err) if should_fallback_from_hard_link(&err) => {
                publish_copy_no_clobber(&staged_path, destination).map_err(local_io)
            }
            Err(err) => Err(local_io(err)),
        }
    }
}

#[cfg(not(windows))]
fn publish_atomic_no_clobber(staged: &Path, destination: &Path) -> std::io::Result<()> {
    fs::hard_link(staged, destination)
}

#[cfg(windows)]
fn publish_atomic_no_clobber(staged: &Path, destination: &Path) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }

    fn wide(path: &Path) -> std::io::Result<Vec<u16>> {
        let mut units: Vec<_> = path.as_os_str().encode_wide().collect();
        if units.contains(&0) {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "path contains a null character",
            ));
        }
        units.push(0);
        Ok(units)
    }

    let name = destination
        .file_name()
        .ok_or_else(|| Error::new(ErrorKind::InvalidInput, "destination must name a file"))?;
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let src = wide(&staged.canonicalize()?)?;
    let dst = wide(&parent.canonicalize()?.join(name))?;
    // Zero flags forbid replacing an existing file or falling back to a copy across volumes.
    if unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), 0) } == 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn is_windows_hard_link_fallback_error(code: i32) -> bool {
    matches!(code, 1 | 5 | 17 | 50)
}

fn should_fallback_from_hard_link(err: &std::io::Error) -> bool {
    #[cfg(windows)]
    if err.raw_os_error().is_some_and(is_windows_hard_link_fallback_error) {
        return true;
    }
    matches!(
        err.kind(),
        std::io::ErrorKind::Unsupported
            | std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::CrossesDevices
    )
}

fn publish_copy_no_clobber(src: &Path, dest: &Path) -> std::io::Result<()> {
    let mut reader = File::open(src)?;
    let mut options = OpenOptions::new();
    options.write(true).read(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut writer = options.open(dest)?;
    let copy_result = (|| -> std::io::Result<()> {
        std::io::copy(&mut reader, &mut writer)?;
        writer.sync_all()?;
        Ok(())
    })();
    if let Err(err) = copy_result {
        drop(writer);
        let _ = fs::remove_file(dest);
        return Err(err);
    }
    drop(reader);
    drop(writer);
    let _ = fs::remove_file(src);
    Ok(())
}

impl Drop for Staged {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(self.directory.join("capture"));
        let _ = fs::remove_dir(&self.directory);
    }
}

fn local_io(e: std::io::Error) -> Error {
    Error::LocalIo(format!("保存封存片段失败：{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Directory(PathBuf);

    impl Directory {
        fn new() -> Self {
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path =
                std::env::temp_dir().join(format!("pa-download-{}-{nonce}", std::process::id()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn contents(&self) -> Vec<PathBuf> {
            fs::read_dir(&self.0)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect()
        }
    }

    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn classic_pcap() -> Vec<u8> {
        let mut bytes = vec![
            0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0,
            0,
        ];
        for n in 0..64u32 {
            let frame_len = 9000u32;
            bytes.extend(n.to_le_bytes());
            bytes.extend(0u32.to_le_bytes());
            bytes.extend(frame_len.to_le_bytes());
            bytes.extend(frame_len.to_le_bytes());
            bytes.extend(std::iter::repeat_n(n as u8, frame_len as usize));
        }
        bytes
    }

    fn provide(request: &Value, source: &[u8]) -> Value {
        assert_eq!(request["op"], "export_chunk");
        assert_eq!(request["session_id"], "same");
        assert_eq!(request["segment"], 2);
        let offset = unsigned(&request["offset"]).unwrap() as usize;
        let limit = unsigned(&request["limit"]).unwrap() as usize;
        assert!(limit <= CHUNK_BYTES as usize);
        let next = offset + limit;
        let hex: String = source[offset..next]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        json!({
            "offset":offset.to_string(),
            "next_offset":(next < source.len()).then(|| next.to_string()),
            "bytes_hex":hex,
        })
    }

    #[test]
    fn negotiated_export_rejects_corrupt_mixed_and_short_chunks() {
        let mut reply = json!({"offset":"3", "next_offset":null, "bytes_b64":"YWJj"});
        let read = |v: &Value| verified_chunk(v, 3, 3, true, 6);
        assert_eq!(read(&reply).unwrap(), b"abc");
        assert!(verified_chunk(&reply, 3, 3, false, 6).is_err());
        for wrong in ["YWJ?", "YQ==", "YWJjZA=="] {
            reply["bytes_b64"] = json!(wrong);
            assert!(read(&reply).is_err());
        }
        reply["bytes_b64"] = json!("YWJj");
        reply["bytes_hex"] = json!("616263");
        assert!(read(&reply).is_err());
        assert!(verified_chunk(&reply, 3, 3, false, 6).is_err());
    }

    #[test]
    fn catalogue_requires_a_sealed_pcap_segment_and_a_matching_cursor() {
        let page = json!({
            "segments":[{"segment":2,"bytes":"24","format":"pcap"}],
            "next_after_segment":2
        });
        let parsed = Archive::from_reply(&page).unwrap();
        assert_eq!(parsed.segments[0].number, 2);
        assert_eq!(parsed.next, Some(2));
        let mut malformed = page;
        malformed["next_after_segment"] = json!(3);
        assert!(Archive::from_reply(&malformed).is_err());
    }

    #[test]
    fn recording_save_joins_catalogue_pages_and_never_publishes_a_partial_file() {
        let mut part = classic_pcap();
        part.truncate(24 + 9016);
        for case in [
            "ok",
            "gap",
            "header",
            "identity",
            "truncated",
            "count",
            "order",
            "cancel",
        ] {
            let directory = Directory::new();
            let path = directory.0.join("capture.pcap");
            let cancelled = AtomicBool::new(false);
            let task = Download::new(
                "same".into(),
                Some("base".into()),
                SaveTarget::Recording {
                    packets: if case == "count" { 3 } else { 2 },
                },
                path.clone(),
            );
            let mut second = part.clone();
            second[24] = 17;
            if case == "header" {
                second[20] = 12
            }
            if case == "truncated" {
                second.pop();
            }
            let res=task.save(|mut req|{
                assert_eq!(req["generation"],"base");
                if req["op"]=="segments"{
                    let first=req["after_segment"]==0;
                    let number=if first{1}else if case=="gap"{3}else if case=="order"{1}else{2};
                    if !first && case=="cancel"{cancelled.store(true,Ordering::Release)}
                    return Ok(json!({"generation":if case=="identity"&&!first{"stale"}else{"base"},
                        "segments":[{"segment":number,"bytes":if first{part.len()}else{second.len()},"format":"pcap"}],
                        "next_after_segment":first.then_some(1)}));
                }
                let bytes=if req["segment"]==1{&part}else{&second};
                req["segment"]=json!(2);
                let mut reply=provide(&req,bytes);reply["generation"]=json!("base");Ok(reply)
            },&cancelled);
            if case == "ok" {
                assert_eq!(res.unwrap()["bytes"], part.len() + second.len() - 24);
                assert_eq!(
                    fs::read(&path).unwrap(),
                    [&part[..], &second[24..]].concat()
                );
            } else {
                assert!(res.is_err(), "{case}");
                assert!(directory.contents().is_empty(), "{case}");
            }
        }
    }

    #[test]
    fn streams_a_complete_sealed_segment_and_preserves_a_competing_file() {
        let directory = Directory::new();
        let source = classic_pcap();
        let segment = Segment {
            number: 2,
            bytes: source.len() as u64,
        };
        let cancelled = AtomicBool::new(false);
        let dest = directory.0.join("download.pcap");
        let mut offsets = Vec::new();
        let token = "a".repeat(32);
        let task = Download::new("same".into(), Some(token.clone()), segment, dest.clone());
        let progress = task.progress.clone();
        let complete = task
            .save(
                |request| {
                    offsets.push(unsigned(&request["offset"]).unwrap());
                    assert_eq!(request["generation"], token);
                    let mut result = provide(&request, &source);
                    result["generation"] = json!(token);
                    Ok(result)
                },
                &cancelled,
            )
            .unwrap();
        assert_eq!(offsets, [0, CHUNK_BYTES, 2 * CHUNK_BYTES]);
        assert_eq!(complete["bytes"], segment.bytes);
        assert_eq!(progress.written.load(Ordering::Acquire), segment.bytes);
        assert_eq!(fs::read(&dest).unwrap(), source);
        assert_eq!(directory.contents(), std::slice::from_ref(&dest));

        let other = directory.0.join("racing.pcap");
        let task = Download::new("same".into(), None, segment, other.clone());
        let result = task.save(
            |request| {
                if request["offset"] == "0" {
                    fs::write(&other, b"existing").unwrap();
                }
                Ok(provide(&request, &source))
            },
            &cancelled,
        );
        assert!(matches!(result, Err(Error::LocalIo(_))));
        assert_eq!(fs::read(&other).unwrap(), b"existing");
        assert_eq!(directory.contents().len(), 2);
    }

    #[test]
    fn missing_chunk_bad_offset_and_cancel_leave_no_destination_or_stage() {
        let directory = Directory::new();
        let source = classic_pcap();
        let segment = Segment {
            number: 2,
            bytes: source.len() as u64,
        };
        let dest = directory.0.join("download.pcap");
        for failure in 0..3 {
            let cancelled = AtomicBool::new(false);
            let task = Download::new("same".into(), None, segment, dest.clone());
            let result = task.save(
                |request| {
                    let mut response = provide(&request, &source);
                    if request["offset"] != "0" {
                        match failure {
                            0 => {
                                return Err(Error::Remote {
                                    code: "not_found".into(),
                                    message: "fixture".into(),
                                })
                            }
                            1 => response["offset"] = json!("0"),
                            _ => cancelled.store(true, Ordering::Release),
                        }
                    }
                    Ok(response)
                },
                &cancelled,
            );
            assert!(result.is_err());
            assert!(directory.contents().is_empty());
        }
    }

    #[test]
    fn falls_back_to_legacy_chunk_size_when_older_agent_rejects_large_limit() {
        let directory = Directory::new();
        let source = classic_pcap();
        let segment = Segment {
            number: 2,
            bytes: source.len() as u64,
        };
        let cancelled = AtomicBool::new(false);
        let dest = directory.0.join("legacy.pcap");
        let mut limits = Vec::new();
        let task = Download::new("same".into(), None, segment, dest.clone());
        let complete = task
            .save(
                |request| {
                    let limit = unsigned(&request["limit"]).unwrap();
                    limits.push(limit);
                    if limit > LEGACY_CHUNK_BYTES {
                        return Err(Error::Remote {
                            code: "invalid_request".into(),
                            message: "limit exceeds 32768".into(),
                        });
                    }
                    Ok(provide(&request, &source))
                },
                &cancelled,
            )
            .unwrap();
        assert_eq!(limits[0], CHUNK_BYTES);
        assert!(limits[1..].iter().all(|&limit| limit <= LEGACY_CHUNK_BYTES));
        assert_eq!(complete["bytes"], segment.bytes);
        assert_eq!(fs::read(&dest).unwrap(), source);
    }

    #[test]
    fn publish_copy_fallback_preserves_competing_file_and_removes_source() {
        let directory = Directory::new();
        let src = directory.0.join("staged.bin");
        let dest = directory.0.join("final.pcap");
        fs::write(&src, b"pcap-data").unwrap();
        publish_copy_no_clobber(&src, &dest).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"pcap-data");
        assert!(!src.exists());

        let src2 = directory.0.join("staged2.bin");
        fs::write(&src2, b"new-data").unwrap();
        let err = publish_copy_no_clobber(&src2, &dest).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&dest).unwrap(), b"pcap-data");
        assert!(src2.exists());
    }

    #[test]
    fn windows_exfat_and_fat32_raw_errors_trigger_fallback_without_clobbering_exists() {
        for code in [1, 5, 17, 50] {
            assert!(is_windows_hard_link_fallback_error(code));
        }
        // ERROR_FILE_EXISTS (80) and ERROR_ALREADY_EXISTS (183) must never fallback/clobber.
        for code in [80, 183] {
            assert!(!is_windows_hard_link_fallback_error(code));
        }
    }
}
