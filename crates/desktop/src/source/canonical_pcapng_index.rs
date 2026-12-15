//! Test-only candidate for a versioned locator sidecar on an app-owned PCAPNG recording.
//! This module is excluded from production builds until it is integrated with the
//! production sealed-record lifecycle.
//!
//! The canonical `capture.pcapng` remains the only raw capture copy. The
//! structural scanner below only finds Enhanced Packet Block payload offsets;
//! `FileCaptureStream` remains the authoritative packet/metadata decoder and
//! every locator is checked against its observations and raw bytes.

use super::recording_index::Record;
use protocol_analyzer_core::FileCaptureStream;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

const INDEX_MAGIC: &[u8; 8] = b"PAEPB002";
const MANIFEST_SCHEMA: &str = "protocol-analyzer-canonical-pcapng-index-v2";
const INDEX_VERSION: u32 = 2;
const HEADER_BYTES: u64 = 32;
const ROW_BYTES: u64 = 96;
const MAX_BLOCK_BYTES: u32 = 16 * 1024 * 1024;
const MAX_PAGE_ROWS: usize = 64;
const INDEX_NAME: &str = "capture-offset-v2";
const INDEX_PENDING: &str = "capture-offset-v2.pending";
const MANIFEST_NAME: &str = "capture-offset-v2.manifest";
const MANIFEST_PENDING: &str = "capture-offset-v2.manifest.pending";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileIdentity {
    device: u64,
    inode: u64,
    length: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

impl FileIdentity {
    fn from_file(file: &File) -> io::Result<Self> {
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(invalid("canonical capture is not a regular file"));
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            length: metadata.len(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            changed_seconds: metadata.ctime(),
            changed_nanoseconds: metadata.ctime_nsec(),
        })
    }
    fn from_path(path: &Path) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file() {
            return Err(invalid("canonical capture path is not a regular file"));
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            length: metadata.len(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            changed_seconds: metadata.ctime(),
            changed_nanoseconds: metadata.ctime_nsec(),
        })
    }
}

#[derive(Clone, Debug)]
struct Manifest {
    schema: String,
    index_version: u32,
    generation: String,
    source_identity: FileIdentity,
    source_sha256: String,
    index_sha256: String,
    rows: u64,
}

pub(super) struct CanonicalPcapngIndex {
    capture_path: PathBuf,
    cache_directory: PathBuf,
    generation: String,
    identity: FileIdentity,
    source_sha256: String,
    rows: u64,
    capture: File,
    index: File,
}

impl CanonicalPcapngIndex {
    /// Build the sidecar beside the app's external index cache, leaving the
    /// sealed recording directory and canonical PCAPNG bytes untouched.
    pub(super) fn build_new(
        sealed_directory: &Path,
        cache_directory: &Path,
        generation: &str,
    ) -> Result<Self, String> {
        validate_sealed_capture(sealed_directory, cache_directory, generation)?;
        let capture_path = sealed_directory.join("capture.pcapng");
        let capture = File::open(&capture_path).map_err(|e| e.to_string())?;
        let identity = FileIdentity::from_file(&capture).map_err(|e| e.to_string())?;
        if FileIdentity::from_path(&capture_path).map_err(|e| e.to_string())? != identity {
            return Err("canonical capture path changed while opening".into());
        }
        for name in [INDEX_NAME, INDEX_PENDING, MANIFEST_NAME, MANIFEST_PENDING] {
            if cache_directory.join(name).exists() {
                return Err("a canonical PCAPNG v2 index already exists in this cache".into());
            }
        }
        let pending = cache_directory.join(INDEX_PENDING);
        let mut index = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending)
            .map_err(|e| e.to_string())?;
        let result = (|| -> Result<Manifest, String> {
            index.write_all(INDEX_MAGIC).map_err(|e| e.to_string())?;
            index
                .write_all(&INDEX_VERSION.to_le_bytes())
                .map_err(|e| e.to_string())?;
            index
                .write_all(&(ROW_BYTES as u32).to_le_bytes())
                .map_err(|e| e.to_string())?;
            index
                .write_all(&0u64.to_le_bytes())
                .map_err(|e| e.to_string())?;
            index
                .write_all(&identity.length.to_le_bytes())
                .map_err(|e| e.to_string())?;

            let mut rows = 0u64;
            let mut scanner = EpbScanner::new(
                File::open(&capture_path).map_err(|e| e.to_string())?,
                identity.length,
            )?;
            let mut stream = FileCaptureStream::new(BufReader::new(
                File::open(&capture_path).map_err(|e| e.to_string())?,
            ))
            .map_err(|e| format!("Core rejected canonical capture: {e}"))?;
            while let Some((raw_offset, captured_len)) =
                scanner.next_epb().map_err(|e| e.to_string())?
            {
                let frame = stream
                    .next_frame()
                    .map_err(|e| format!("Core rejected PCAPNG record: {e}"))?
                    .ok_or("PCAPNG locator has no matching Core frame")?;
                let observation = frame.observation;
                if observation.data.len() != captured_len as usize {
                    return Err("EPB offset length disagrees with Core frame".into());
                }
                let mut raw = vec![0u8; captured_len as usize];
                read_exact_at(&capture, &mut raw, raw_offset).map_err(|e| e.to_string())?;
                if raw != observation.data {
                    return Err("EPB raw bytes disagree with Core frame".into());
                }
                let record = Record {
                    raw_offset,
                    captured_len,
                    original_len: observation.original_len,
                    section: observation.section,
                    interface: observation.interface_id,
                    linktype: observation.linktype,
                    ticks: observation.timestamp_ticks,
                    frequency: observation.ticks_per_second,
                    timestamp_offset_seconds: observation.timestamp_offset_seconds,
                };
                let digest: [u8; 32] = Sha256::digest(&raw).into();
                index
                    .write_all(&encode_row(rows, record, digest))
                    .map_err(|e| e.to_string())?;
                rows = rows.checked_add(1).ok_or("too many packet rows")?;
            }
            if stream
                .next_frame()
                .map_err(|e| format!("Core rejected PCAPNG tail: {e}"))?
                .is_some()
            {
                return Err("Core yielded more frames than the EPB locator".into());
            }
            let metadata = stream
                .metadata()
                .ok_or("Core did not validate PCAPNG EOF")?;
            if metadata.format != "pcapng" || rows == 0 {
                return Err("canonical recording must be a nonempty PCAPNG file".into());
            }
            index.seek(SeekFrom::Start(16)).map_err(|e| e.to_string())?;
            index
                .write_all(&rows.to_le_bytes())
                .map_err(|e| e.to_string())?;
            index.sync_all().map_err(|e| e.to_string())?;
            let after = FileIdentity::from_file(&capture).map_err(|e| e.to_string())?;
            if after != identity
                || FileIdentity::from_path(&capture_path).map_err(|e| e.to_string())? != identity
            {
                return Err("canonical capture changed while its offset index was built".into());
            }
            let source_sha256 = sha256_file(&capture_path).map_err(|e| e.to_string())?;
            Ok(Manifest {
                schema: MANIFEST_SCHEMA.into(),
                index_version: INDEX_VERSION,
                generation: generation.into(),
                source_identity: identity,
                source_sha256,
                index_sha256: sha256_file(&pending).map_err(|e| e.to_string())?,
                rows,
            })
        })();
        let manifest = match result {
            Ok(manifest) => manifest,
            Err(error) => {
                drop(index);
                let _ = fs::remove_file(&pending);
                return Err(error);
            }
        };
        drop(index);
        fs::rename(&pending, cache_directory.join(INDEX_NAME)).map_err(|e| e.to_string())?;
        sync_directory(cache_directory).map_err(|e| e.to_string())?;
        let manifest_pending = cache_directory.join(MANIFEST_PENDING);
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&manifest_pending)
            .map_err(|e| e.to_string())?;
        serde_json::to_writer(&mut output, &manifest_json(&manifest)).map_err(|e| e.to_string())?;
        output.sync_all().map_err(|e| e.to_string())?;
        drop(output);
        fs::rename(&manifest_pending, cache_directory.join(MANIFEST_NAME))
            .map_err(|e| e.to_string())?;
        sync_directory(cache_directory).map_err(|e| e.to_string())?;
        Self::open_verified(sealed_directory, cache_directory, generation)
    }

    /// Reopen a published sidecar only after full source/index digests and a
    /// complete Core-versus-locator content pass agree with the seal generation.
    pub(super) fn open_verified(
        sealed_directory: &Path,
        cache_directory: &Path,
        generation: &str,
    ) -> Result<Self, String> {
        validate_sealed_capture(sealed_directory, cache_directory, generation)?;
        let capture_path = sealed_directory.join("capture.pcapng");
        let capture = File::open(&capture_path).map_err(|e| e.to_string())?;
        let identity = FileIdentity::from_file(&capture).map_err(|e| e.to_string())?;
        let manifest_path = cache_directory.join(MANIFEST_NAME);
        let manifest = read_manifest(&manifest_path)?;
        if manifest.schema != MANIFEST_SCHEMA
            || manifest.index_version != INDEX_VERSION
            || manifest.generation != generation
            || manifest.source_identity != identity
        {
            return Err(
                "canonical index manifest does not match the sealed recording generation".into(),
            );
        }
        let index_path = cache_directory.join(INDEX_NAME);
        let index = OpenOptions::new()
            .read(true)
            .open(&index_path)
            .map_err(|e| e.to_string())?;
        if sha256_file(&capture_path).map_err(|e| e.to_string())? != manifest.source_sha256
            || sha256_file(&index_path).map_err(|e| e.to_string())? != manifest.index_sha256
        {
            return Err("canonical capture or offset index digest mismatch".into());
        }
        validate_index_header(&index, &manifest)?;
        let opened = Self {
            capture_path,
            cache_directory: cache_directory.to_path_buf(),
            generation: generation.into(),
            identity,
            source_sha256: manifest.source_sha256,
            rows: manifest.rows,
            capture,
            index,
        };
        opened.verify_all_records()?;
        Ok(opened)
    }

    pub(super) fn len(&self) -> u64 {
        self.rows
    }

    /// Return a bounded locator page; the capture itself is not copied into
    /// memory or duplicated in the cache.
    pub(super) fn page(&self, start: u64, limit: usize) -> Result<Vec<Record>, String> {
        if limit > MAX_PAGE_ROWS {
            return Err("canonical PCAPNG page exceeds 64 rows".into());
        }
        self.validate_binding()?;
        let end = start.saturating_add(limit as u64).min(self.rows);
        let mut rows = Vec::with_capacity((end.saturating_sub(start)) as usize);
        for id in start..end {
            rows.push(self.read_record(id)?.0);
        }
        self.validate_binding()?;
        Ok(rows)
    }

    pub(super) fn read_frame(&self, id: u64) -> Result<(Record, Vec<u8>), String> {
        self.validate_binding()?;
        let (record, expected_sha) = self.read_record(id)?;
        let mut bytes = vec![0; record.captured_len as usize];
        read_exact_at(&self.capture, &mut bytes, record.raw_offset).map_err(|e| e.to_string())?;
        if Sha256::digest(&bytes).as_slice() != expected_sha {
            return Err("canonical packet bytes no longer match the sealed index".into());
        }
        self.validate_binding()?;
        Ok((record, bytes))
    }

    /// Export the original container through a staged file. Nothing is
    /// published at the destination until the pinned source digest matches.
    pub(super) fn export_original_new(&self, destination: &Path) -> Result<(), String> {
        self.validate_binding()?;
        if destination.exists() {
            return Err("export destination already exists".into());
        }
        let pending = self.cache_directory.join("original-export.pending");
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending)
            .map_err(|e| e.to_string())?;
        let result = (|| -> Result<(), String> {
            let mut input = self.capture.try_clone().map_err(|e| e.to_string())?;
            input.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
            let mut hash = Sha256::default();
            let mut buffer = [0u8; 128 * 1024];
            loop {
                let count = input.read(&mut buffer).map_err(|e| e.to_string())?;
                if count == 0 {
                    break;
                }
                hash.update(&buffer[..count]);
                output
                    .write_all(&buffer[..count])
                    .map_err(|e| e.to_string())?;
            }
            if digest_hex(&hash.finalize()) != self.source_sha256 {
                return Err("source changed while Original export was staged".into());
            }
            self.validate_binding()?;
            output.sync_all().map_err(|e| e.to_string())?;
            drop(output);
            fs::hard_link(&pending, destination).map_err(|e| e.to_string())?;
            fs::remove_file(&pending).map_err(|e| e.to_string())?;
            sync_directory(destination.parent().unwrap_or(Path::new(".")))
                .map_err(|e| e.to_string())?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(pending);
        }
        result
    }

    fn read_record(&self, id: u64) -> Result<(Record, [u8; 32]), String> {
        if id >= self.rows {
            return Err("canonical frame ID is outside the indexed range".into());
        }
        let offset = HEADER_BYTES
            .checked_add(id.checked_mul(ROW_BYTES).ok_or("index row overflow")?)
            .ok_or("index row overflow")?;
        let mut row = [0u8; ROW_BYTES as usize];
        read_exact_at(&self.index, &mut row, offset).map_err(|e| e.to_string())?;
        let record = decode_record(id, &row[..64]).map_err(|e| e.to_string())?;
        let digest: [u8; 32] = row[64..96].try_into().unwrap();
        let end = record
            .raw_offset
            .checked_add(u64::from(record.captured_len))
            .ok_or("canonical frame locator overflow")?;
        if end > self.identity.length {
            return Err("canonical frame locator exceeds the recording".into());
        }
        Ok((record, digest))
    }

    fn validate_binding(&self) -> Result<(), String> {
        validate_sealed_capture(
            self.capture_path
                .parent()
                .ok_or("canonical capture parent is missing")?,
            &self.cache_directory,
            &self.generation,
        )?;
        if FileIdentity::from_file(&self.capture).map_err(|e| e.to_string())? != self.identity
            || FileIdentity::from_path(&self.capture_path).map_err(|e| e.to_string())?
                != self.identity
        {
            return Err("sealed canonical capture was replaced or modified".into());
        }
        Ok(())
    }

    fn verify_all_records(&self) -> Result<(), String> {
        let mut scanner = EpbScanner::new(
            File::open(&self.capture_path).map_err(|e| e.to_string())?,
            self.identity.length,
        )?;
        let mut stream = FileCaptureStream::new(BufReader::new(
            File::open(&self.capture_path).map_err(|e| e.to_string())?,
        ))
        .map_err(|e| format!("Core rejected canonical capture: {e}"))?;
        let mut id = 0u64;
        while let Some((raw_offset, captured_len)) = scanner.next_epb()? {
            let frame = stream
                .next_frame()
                .map_err(|e| format!("Core rejected PCAPNG record: {e}"))?
                .ok_or("canonical offset index contains a frame beyond Core EOF")?;
            let (record, digest) = self.read_record(id)?;
            let observation = frame.observation;
            if record.raw_offset != raw_offset
                || record.captured_len != captured_len
                || record.original_len != observation.original_len
                || record.section != observation.section
                || record.interface != observation.interface_id
                || record.linktype != observation.linktype
                || record.ticks != observation.timestamp_ticks
                || record.frequency != observation.ticks_per_second
                || record.timestamp_offset_seconds != observation.timestamp_offset_seconds
                || Sha256::digest(&observation.data).as_slice() != digest
            {
                return Err("canonical PCAPNG bytes and v2 offset index disagree".into());
            }
            id += 1;
        }
        if id != self.rows
            || stream
                .next_frame()
                .map_err(|e| format!("Core rejected PCAPNG tail: {e}"))?
                .is_some()
            || stream
                .metadata()
                .is_none_or(|metadata| metadata.format != "pcapng")
        {
            return Err("canonical PCAPNG row count or EOF does not match the manifest".into());
        }
        self.validate_binding()
    }
}

fn validate_sealed_capture(
    directory: &Path,
    cache_directory: &Path,
    generation: &str,
) -> Result<(), String> {
    crate::recording_staging::ReservedCapture::validate_sealed_directory(directory)
        .map_err(|e| format!("production seal validation failed: {e}"))?;
    if generation.len() < 9
        || !generation.starts_with("capture-")
        || !generation
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err("invalid app-managed capture generation".into());
    }
    let root = directory
        .parent()
        .and_then(Path::parent)
        .ok_or("managed capture is outside its library")?;
    if root.file_name().and_then(|name| name.to_str()) != Some(".protocol-analyzer-library-v1")
        || directory
            .parent()
            .and_then(|path| path.file_name().and_then(|n| n.to_str()))
            != Some("captures")
        || directory.file_name().and_then(|name| name.to_str()) != Some(generation)
    {
        return Err("canonical capture is outside the app-managed recording namespace".into());
    }
    for path in [
        root,
        directory.parent().unwrap(),
        directory,
        cache_directory,
    ] {
        let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != unsafe { libc::getuid() }
            || metadata.permissions().mode() & 0o077 != 0
        {
            return Err("managed capture or index cache is not a private owned directory".into());
        }
    }
    if fs::read(root.join(".library-v1")).map_err(|e| e.to_string())?
        != b"protocol-analyzer-library-v1\n"
    {
        return Err("managed recording library marker is invalid".into());
    }
    let marker_path = directory.join(".sealed-v1");
    let marker_meta = fs::symlink_metadata(&marker_path).map_err(|e| e.to_string())?;
    if !marker_meta.file_type().is_file()
        || marker_meta.file_type().is_symlink()
        || marker_meta.uid() != unsafe { libc::getuid() }
        || marker_meta.permissions().mode() & 0o077 != 0
        || marker_meta.len() > 256
    {
        return Err("managed capture seal marker is unsafe".into());
    }
    let marker = fs::read(marker_path).map_err(|e| e.to_string())?;
    let mut lines = marker.split(|byte| *byte == b'\n');
    if lines.next() != Some(b"protocol-analyzer-sealed-v1".as_slice())
        || lines.next() != Some(generation.as_bytes())
        || lines
            .next()
            .is_none_or(|line| line.is_empty() || !line.iter().all(|byte| byte.is_ascii_digit()))
        || lines.next() != Some(b"")
        || lines.next().is_some()
    {
        return Err("seal marker does not attest the requested generation".into());
    }
    let capture_path = directory.join("capture.pcapng");
    let capture_meta = fs::symlink_metadata(&capture_path).map_err(|e| e.to_string())?;
    if !capture_meta.file_type().is_file()
        || capture_meta.file_type().is_symlink()
        || capture_meta.nlink() != 1
        || capture_meta.uid() != unsafe { libc::getuid() }
        || capture_meta.permissions().mode() & 0o077 != 0
    {
        return Err("canonical PCAPNG is not an owned private single-link file".into());
    }
    Ok(())
}

fn read_manifest(path: &Path) -> Result<Manifest, String> {
    let metadata = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::getuid() }
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.len() > 64 * 1024
    {
        return Err("canonical index manifest is not a private regular file".into());
    }
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let string = |key: &str| -> Result<String, String> {
        value[key]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("manifest field {key} is invalid"))
    };
    let number = |key: &str| -> Result<u64, String> {
        value[key]
            .as_u64()
            .ok_or_else(|| format!("manifest field {key} is invalid"))
    };
    let identity = &value["source_identity"];
    let source_identity = FileIdentity {
        device: identity["device"].as_u64().ok_or("invalid source device")?,
        inode: identity["inode"].as_u64().ok_or("invalid source inode")?,
        length: identity["length"].as_u64().ok_or("invalid source length")?,
        modified_seconds: identity["modified_seconds"]
            .as_i64()
            .ok_or("invalid source mtime")?,
        modified_nanoseconds: identity["modified_nanoseconds"]
            .as_i64()
            .ok_or("invalid source mtime nanos")?,
        changed_seconds: identity["changed_seconds"]
            .as_i64()
            .ok_or("invalid source ctime")?,
        changed_nanoseconds: identity["changed_nanoseconds"]
            .as_i64()
            .ok_or("invalid source ctime nanos")?,
    };
    Ok(Manifest {
        schema: string("schema")?,
        index_version: u32::try_from(number("index_version")?)
            .map_err(|_| "invalid index version")?,
        generation: string("generation")?,
        source_identity,
        source_sha256: string("source_sha256")?,
        index_sha256: string("index_sha256")?,
        rows: number("rows")?,
    })
}

fn manifest_json(manifest: &Manifest) -> serde_json::Value {
    serde_json::json!({
        "schema": manifest.schema,
        "index_version": manifest.index_version,
        "generation": manifest.generation,
        "source_identity": {
            "device": manifest.source_identity.device,
            "inode": manifest.source_identity.inode,
            "length": manifest.source_identity.length,
            "modified_seconds": manifest.source_identity.modified_seconds,
            "modified_nanoseconds": manifest.source_identity.modified_nanoseconds,
            "changed_seconds": manifest.source_identity.changed_seconds,
            "changed_nanoseconds": manifest.source_identity.changed_nanoseconds,
        },
        "source_sha256": manifest.source_sha256,
        "index_sha256": manifest.index_sha256,
        "rows": manifest.rows,
    })
}

fn validate_index_header(index: &File, manifest: &Manifest) -> Result<(), String> {
    let metadata = index.metadata().map_err(|e| e.to_string())?;
    let expected = HEADER_BYTES
        .checked_add(
            manifest
                .rows
                .checked_mul(ROW_BYTES)
                .ok_or("index size overflow")?,
        )
        .ok_or("index size overflow")?;
    if metadata.len() != expected {
        return Err("canonical offset index has a truncated or extra row".into());
    }
    let mut header = [0u8; HEADER_BYTES as usize];
    read_exact_at(index, &mut header, 0).map_err(|e| e.to_string())?;
    if &header[..8] != INDEX_MAGIC
        || u32::from_le_bytes(header[8..12].try_into().unwrap()) != INDEX_VERSION
        || u32::from_le_bytes(header[12..16].try_into().unwrap()) != ROW_BYTES as u32
        || u64::from_le_bytes(header[16..24].try_into().unwrap()) != manifest.rows
        || u64::from_le_bytes(header[24..32].try_into().unwrap()) != manifest.source_identity.length
    {
        return Err("canonical offset index header/version mismatch".into());
    }
    Ok(())
}

struct EpbScanner {
    reader: BufReader<File>,
    position: u64,
    length: u64,
    little_endian: Option<bool>,
}

impl EpbScanner {
    fn new(file: File, length: u64) -> Result<Self, String> {
        if length < 28 {
            return Err("PCAPNG source is too short".into());
        }
        Ok(Self {
            reader: BufReader::with_capacity(128 * 1024, file),
            position: 0,
            length,
            little_endian: None,
        })
    }

    fn next_epb(&mut self) -> Result<Option<(u64, u32)>, String> {
        loop {
            if self.position == self.length {
                return Ok(None);
            }
            if self.position > self.length {
                return Err("PCAPNG locator passed the sealed capture length".into());
            }
            let block_start = self.position;
            let mut header = [0u8; 8];
            self.reader
                .read_exact(&mut header)
                .map_err(|e| format!("truncated PCAPNG block header: {e}"))?;
            let section_header = header[..4] == [0x0a, 0x0d, 0x0d, 0x0a];
            let little = if section_header {
                let mut bom = [0u8; 4];
                self.reader
                    .read_exact(&mut bom)
                    .map_err(|e| format!("truncated PCAPNG section byte order: {e}"))?;
                match bom {
                    [0x4d, 0x3c, 0x2b, 0x1a] => true,
                    [0x1a, 0x2b, 0x3c, 0x4d] => false,
                    _ => return Err("invalid PCAPNG byte order".into()),
                }
            } else {
                self.little_endian
                    .ok_or("PCAPNG block appears before its section header")?
            };
            let block_type = if little {
                u32::from_le_bytes(header[..4].try_into().unwrap())
            } else {
                u32::from_be_bytes(header[..4].try_into().unwrap())
            };
            let block_length = if little {
                u32::from_le_bytes(header[4..8].try_into().unwrap())
            } else {
                u32::from_be_bytes(header[4..8].try_into().unwrap())
            };
            let prefix = if section_header { 12u32 } else { 8u32 };
            if block_length < prefix + 4
                || block_length > MAX_BLOCK_BYTES
                || block_length % 4 != 0
                || block_start
                    .checked_add(u64::from(block_length))
                    .is_none_or(|end| end > self.length)
            {
                return Err("invalid or truncated PCAPNG block length".into());
            }
            if section_header {
                self.little_endian = Some(little);
                self.reader
                    .seek(SeekFrom::Current(i64::from(block_length - prefix)))
                    .map_err(|e| e.to_string())?;
                self.position = block_start + u64::from(block_length);
                continue;
            }
            if block_type == 6 {
                if block_length < 32 {
                    return Err("truncated Enhanced Packet Block".into());
                }
                let mut epb = [0u8; 20];
                self.reader
                    .read_exact(&mut epb)
                    .map_err(|e| format!("truncated Enhanced Packet Block header: {e}"))?;
                let captured = if little {
                    u32::from_le_bytes(epb[12..16].try_into().unwrap())
                } else {
                    u32::from_be_bytes(epb[12..16].try_into().unwrap())
                };
                let original = if little {
                    u32::from_le_bytes(epb[16..20].try_into().unwrap())
                } else {
                    u32::from_be_bytes(epb[16..20].try_into().unwrap())
                };
                let padded = captured.checked_add(3).ok_or("EPB length overflow")? & !3;
                if captured > original || padded > block_length - 32 {
                    return Err("invalid Enhanced Packet Block captured length".into());
                }
                self.reader
                    .seek(SeekFrom::Current(i64::from(block_length - 28)))
                    .map_err(|e| e.to_string())?;
                self.position = block_start + u64::from(block_length);
                return Ok(Some((block_start + 28, captured)));
            }
            self.reader
                .seek(SeekFrom::Current(i64::from(block_length - 8)))
                .map_err(|e| e.to_string())?;
            self.position = block_start + u64::from(block_length);
        }
    }
}

fn encode_row(id: u64, record: Record, payload_sha256: [u8; 32]) -> [u8; ROW_BYTES as usize] {
    let mut row = [0u8; ROW_BYTES as usize];
    row[..8].copy_from_slice(&record.raw_offset.to_le_bytes());
    for (index, value) in [
        record.captured_len,
        record.original_len,
        record.section,
        record.interface,
        record.linktype,
    ]
    .into_iter()
    .enumerate()
    {
        let at = 8 + index * 4;
        row[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    let flags = u32::from(record.ticks.is_some())
        | (u32::from(record.frequency.is_some()) << 1)
        | (u32::from(record.timestamp_offset_seconds.is_some()) << 2);
    row[28..32].copy_from_slice(&flags.to_le_bytes());
    row[32..40].copy_from_slice(&record.ticks.unwrap_or_default().to_le_bytes());
    row[40..48].copy_from_slice(&record.frequency.unwrap_or_default().to_le_bytes());
    row[48..56].copy_from_slice(
        &record
            .timestamp_offset_seconds
            .unwrap_or_default()
            .to_le_bytes(),
    );
    let checksum = locator_checksum(id, &row[..56]);
    row[56..64].copy_from_slice(&checksum.to_le_bytes());
    row[64..96].copy_from_slice(&payload_sha256);
    row
}

fn decode_record(id: u64, row: &[u8]) -> io::Result<Record> {
    if row.len() != 64 {
        return Err(invalid("canonical locator row has an invalid size"));
    }
    let wide = |at| u64::from_le_bytes(row[at..at + 8].try_into().unwrap());
    let word = |at| u32::from_le_bytes(row[at..at + 4].try_into().unwrap());
    if locator_checksum(id, &row[..56]) != wide(56) || word(28) & !7 != 0 {
        return Err(invalid("canonical locator checksum or flags are invalid"));
    }
    Ok(Record {
        raw_offset: wide(0),
        captured_len: word(8),
        original_len: word(12),
        section: word(16),
        interface: word(20),
        linktype: word(24),
        ticks: (word(28) & 1 != 0).then(|| wide(32)),
        frequency: (word(28) & 2 != 0).then(|| wide(40)),
        timestamp_offset_seconds: (word(28) & 4 != 0)
            .then(|| i64::from_le_bytes(row[48..56].try_into().unwrap())),
    })
}

fn locator_checksum(id: u64, bytes: &[u8]) -> u64 {
    id.to_le_bytes()
        .into_iter()
        .chain(bytes.iter().copied())
        .fold(0xcbf29ce484222325, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
        })
}

fn read_exact_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buffer, offset)
}

fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 128 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    Ok(digest_hex(&hash.finalize()))
}

fn digest_hex(digest: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fixture_with_direction_and_truncation(source: &[u8]) -> Vec<u8> {
        assert_eq!(&source[..4], &[0x0a, 0x0d, 0x0d, 0x0a]);
        let mut output = Vec::with_capacity(source.len() + 16);
        let mut position = 0usize;
        let mut packet = 0usize;
        while position < source.len() {
            let kind = u32::from_le_bytes(source[position..position + 4].try_into().unwrap());
            let length =
                u32::from_le_bytes(source[position + 4..position + 8].try_into().unwrap()) as usize;
            let mut block = source[position..position + length].to_vec();
            if kind == 6 {
                let captured = u32::from_le_bytes(block[20..24].try_into().unwrap()) as usize;
                let padded = (captured + 3) & !3;
                if packet == 0 {
                    let original = u32::from_le_bytes(block[24..28].try_into().unwrap());
                    block[24..28].copy_from_slice(&original.saturating_add(5).to_le_bytes());
                }
                if packet < 2 {
                    let mut option_at = 28 + padded;
                    loop {
                        let code =
                            u16::from_le_bytes(block[option_at..option_at + 2].try_into().unwrap());
                        let option_len = u16::from_le_bytes(
                            block[option_at + 2..option_at + 4].try_into().unwrap(),
                        ) as usize;
                        if code == 0 {
                            break;
                        }
                        option_at += 4 + ((option_len + 3) & !3);
                    }
                    let direction = if packet == 0 { 1u32 } else { 2u32 };
                    let mut option = Vec::with_capacity(8);
                    option.extend(2u16.to_le_bytes());
                    option.extend(4u16.to_le_bytes());
                    option.extend(direction.to_le_bytes());
                    block.splice(option_at..option_at, option);
                    let new_len = block.len() as u32;
                    block[4..8].copy_from_slice(&new_len.to_le_bytes());
                    let trailer = block.len() - 4;
                    block[trailer..].copy_from_slice(&new_len.to_le_bytes());
                }
                packet += 1;
            }
            output.extend(block);
            position += length;
        }
        assert_eq!(packet, 7);
        output
    }

    #[test]
    fn sha256_matches_the_published_abc_vector() {
        let actual: [u8; 32] = Sha256::digest(b"abc").into();
        assert_eq!(
            actual,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }

    #[test]
    fn simple_packet_block_with_unknown_time_is_rejected_not_misindexed() {
        fn block(kind: u32, body: &[u8]) -> Vec<u8> {
            let size = (body.len() + 12) as u32;
            let mut bytes = Vec::with_capacity(size as usize);
            bytes.extend(kind.to_le_bytes());
            bytes.extend(size.to_le_bytes());
            bytes.extend(body);
            bytes.extend(size.to_le_bytes());
            bytes
        }
        let mut pcapng = block(
            0x0a0d0d0a,
            &[
                0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            ],
        );
        pcapng.extend(block(1, &[1, 0, 0, 0, 0xff, 0xff, 0, 0]));
        let mut body = 14u32.to_le_bytes().to_vec();
        body.extend([0u8; 16]); // 14 captured bytes plus two bytes of alignment padding.
        pcapng.extend(block(3, &body));
        let mut stream = FileCaptureStream::new(&pcapng[..]).unwrap();
        assert!(stream.next_frame().is_err());
    }

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "pa-canonical-pcapng-index-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn sealed(&self) -> (PathBuf, PathBuf, String) {
            use crate::recording_staging::{
                ManagedCaptureKind, RecordingStorageConfig, RetentionPolicy,
            };
            use protocol_analyzer_core::{Knowledge, Observation, SourceMetadata, StopReason};
            let root = self.0.join("selected");
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let storage = RecordingStorageConfig {
                selected_parent: root.clone(),
                retention: RetentionPolicy::default(),
                automatic_retention: false,
            };
            let reserved = storage.reserve(ManagedCaptureKind::Bpf).unwrap();
            let generation = reserved.id.clone();
            let directory = reserved.directory.clone();
            let mut session = super::super::Session::new_live_managed(
                SourceMetadata {
                    backend: "synthetic managed BPF".into(),
                    interface: Some("offline fixture".into()),
                    clock: None,
                },
                &reserved,
            )
            .unwrap();
            let data = super::super::sample().raw(0).unwrap();
            let observation = Observation {
                timestamp_ticks: Some(42),
                ticks_per_second: Some(1_000_000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: data.len() as u32,
                data,
            };
            session
                .append_live(vec![observation.clone(), observation])
                .unwrap();
            session.finish_live(
                StopReason::UserStopped,
                Knowledge::Unknown,
                Knowledge::Known(0),
                Knowledge::Unknown,
            );
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                session.service_indexed_checkpoint(std::time::Instant::now());
                match session.indexed_checkpoint_status() {
                    super::super::IndexedCheckpointStatus::Ready => break,
                    super::super::IndexedCheckpointStatus::Pending
                        if std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    status => panic!("synthetic durable prefix unavailable: {status:?}"),
                }
            }
            session
                .prepare_indexed_snapshot_save()
                .unwrap()
                .publish_managed(reserved, 1_733_443_200)
                .unwrap();
            drop(session);
            let cache = root.join("offset-cache").join(&generation);
            fs::create_dir_all(&cache).unwrap();
            fs::set_permissions(cache.parent().unwrap(), fs::Permissions::from_mode(0o700))
                .unwrap();
            fs::set_permissions(&cache, fs::Permissions::from_mode(0o700)).unwrap();
            (directory, cache, generation)
        }

        fn pktap_sealed(&self, bytes: &[u8]) -> (PathBuf, PathBuf, String) {
            use crate::recording_staging::{
                ManagedCaptureKind, RecordingStorageConfig, RetentionPolicy,
            };
            use protocol_analyzer_core::{Knowledge, SourceMetadata, StopReason};
            let root = self.0.join("selected-pktap");
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let storage = RecordingStorageConfig {
                selected_parent: root.clone(),
                retention: RetentionPolicy::default(),
                automatic_retention: false,
            };
            let reserved = storage.reserve(ManagedCaptureKind::Pktap).unwrap();
            let generation = reserved.id.clone();
            let directory = reserved.directory.clone();
            let mut capture_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&reserved.capture_pcapng)
                .unwrap();
            capture_file.write_all(bytes).unwrap();
            capture_file.sync_all().unwrap();
            drop(capture_file);

            let mut source = protocol_analyzer_core::PktapStream::new(bytes);
            let mut frames = Vec::new();
            while let Some(frame) = source.next_frame().unwrap() {
                frames.push(frame);
            }
            let normalized_source_frames = frames.clone();
            let mut session = super::super::Session::new_live_managed(
                SourceMetadata {
                    backend: "synthetic PKTAP fixture".into(),
                    interface: Some("offline fixture".into()),
                    clock: None,
                },
                &reserved,
            )
            .unwrap();
            session.append_live_evidenced(frames).unwrap();
            for (id, frame) in normalized_source_frames.iter().enumerate() {
                assert_eq!(session.attribution(id), frame.attribution);
                assert_eq!(session.packet_direction(id), frame.direction);
            }
            session.finish_live(
                StopReason::UserStopped,
                Knowledge::Unknown,
                Knowledge::Known(0),
                Knowledge::Unknown,
            );
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                session.service_indexed_checkpoint(std::time::Instant::now());
                match session.indexed_checkpoint_status() {
                    super::super::IndexedCheckpointStatus::Ready => break,
                    super::super::IndexedCheckpointStatus::Pending
                        if std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    status => panic!("PKTAP fixture checkpoint unavailable: {status:?}"),
                }
            }
            session
                .set_original_recording(File::open(&reserved.capture_pcapng).unwrap())
                .unwrap();
            session
                .prepare_indexed_snapshot_save()
                .unwrap()
                .publish_managed(reserved.clone(), 1_733_443_200)
                .unwrap();
            drop(session);
            let cache = root.join("offset-cache").join(&generation);
            fs::create_dir_all(&cache).unwrap();
            fs::set_permissions(cache.parent().unwrap(), fs::Permissions::from_mode(0o700))
                .unwrap();
            fs::set_permissions(&cache, fs::Permissions::from_mode(0o700)).unwrap();
            (directory, cache, generation)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn published_capture_offsets_pages_and_original_export_match_core_and_v1() {
        let temp = Temp::new();
        let (directory, cache, generation) = temp.sealed();
        let v1 = super::super::IndexedRecording::open(&directory).unwrap();
        assert_eq!(v1.len(), 2);
        let selected_parent = directory
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .unwrap();
        assert!(super::super::managed_lease::ManagedRecordLease::exclusive(
            selected_parent,
            &generation,
            |path, _| crate::recording_staging::ReservedCapture::validate_sealed_directory(path),
        )
        .is_err());
        let capture_before = fs::read(directory.join("capture.pcapng")).unwrap();
        let index = CanonicalPcapngIndex::build_new(&directory, &cache, &generation).unwrap();
        assert_eq!(index.len(), v1.len() as u64);
        let rows = index.page(0, MAX_PAGE_ROWS).unwrap();
        assert!(!rows.is_empty());
        let (_, first_bytes) = index.read_frame(0).unwrap();
        assert_eq!(first_bytes, v1.read_frame(0).unwrap().bytes);
        let mut core = FileCaptureStream::new(BufReader::new(
            File::open(directory.join("capture.pcapng")).unwrap(),
        ))
        .unwrap();
        let expected = core.next_frame().unwrap().unwrap().observation;
        assert_eq!(first_bytes, expected.data);
        assert_eq!(
            rows[0].raw_offset,
            index.read_frame(0).unwrap().0.raw_offset
        );
        assert!(rows[0].raw_offset >= 28);
        assert!(
            rows[0].raw_offset + u64::from(rows[0].captured_len) <= capture_before.len() as u64
        );
        let export = temp.0.join("original-export.pcapng");
        index.export_original_new(&export).unwrap();
        assert_eq!(fs::read(export).unwrap(), capture_before);
        assert_eq!(
            fs::read(directory.join("capture.pcapng")).unwrap(),
            capture_before
        );
        assert!(!cache.join("capture.pcapng").exists());
        assert!(cache.join(INDEX_NAME).metadata().unwrap().len() > HEADER_BYTES);
        let mut cache_entries: Vec<_> = fs::read_dir(&cache)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        cache_entries.sort();
        assert_eq!(cache_entries, [INDEX_NAME, MANIFEST_NAME]);
        assert_eq!(
            fs::read_dir(&directory)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name() == "capture.pcapng")
                .count(),
            1,
            "sidecar must not add a second raw capture to the sealed archive"
        );
    }

    #[test]
    fn pktap_attribution_direction_and_clock_fields_match_core_v1_and_v2() {
        let base_fixture = include_bytes!("../../../../fixtures/coursework_attribution.pcapng");
        let fixture = fixture_with_direction_and_truncation(base_fixture);
        let temp = Temp::new();
        let (directory, cache, generation) = temp.pktap_sealed(&fixture);
        let v1 = super::super::IndexedRecording::open(&directory).unwrap();
        let index = CanonicalPcapngIndex::build_new(&directory, &cache, &generation).unwrap();
        assert_eq!(index.len(), 7);
        assert_eq!(v1.len(), 7);

        let mut core = FileCaptureStream::new(BufReader::new(
            File::open(directory.join("capture.pcapng")).unwrap(),
        ))
        .unwrap();
        let mut frames = Vec::new();
        while let Some(frame) = core.next_frame().unwrap() {
            frames.push(frame);
        }
        assert_eq!(frames.len(), 7);
        assert_eq!(
            frames[0].direction,
            Some(protocol_analyzer_core::PacketDirection::Inbound)
        );
        assert_eq!(
            frames[1].direction,
            Some(protocol_analyzer_core::PacketDirection::Outbound)
        );
        assert!(frames[2..].iter().any(|frame| frame.direction.is_none()));
        assert!(frames.iter().any(|frame| frame.attribution.is_none()));
        assert!(frames
            .iter()
            .any(|frame| frame.observation.data.len() < frame.observation.original_len as usize));

        for (id, frame) in frames.iter().enumerate() {
            let (v2_record, v2_bytes) = index.read_frame(id as u64).unwrap();
            let v1_frame = v1.read_frame(id).unwrap();
            let observation = &frame.observation;
            assert_eq!(v2_bytes, observation.data, "Core bytes for frame {id}");
            assert_eq!(v1_frame.bytes, observation.data, "v1 bytes for frame {id}");
            assert_eq!(v1_frame.locator.captured_len, v2_record.captured_len);
            assert_eq!(v1_frame.locator.original_len, observation.original_len);
            assert_eq!(v2_record.captured_len as usize, observation.data.len());
            assert_eq!(v2_record.original_len, observation.original_len);
            assert_eq!(v2_record.section, observation.section);
            assert_eq!(v2_record.interface, observation.interface_id);
            assert_eq!(v2_record.linktype, observation.linktype);
            assert_eq!(v2_record.ticks, observation.timestamp_ticks);
            assert_eq!(v2_record.frequency, observation.ticks_per_second);
            assert_eq!(v2_record.frequency, Some(1_000_000));
            assert_eq!(v2_record.timestamp_offset_seconds, Some(0));
            assert_eq!(
                v2_record.timestamp_offset_seconds,
                observation.timestamp_offset_seconds
            );
            assert_eq!(v1_frame.locator.ticks, observation.timestamp_ticks);
            assert_eq!(v1_frame.locator.frequency, observation.ticks_per_second);
            assert_eq!(
                v1_frame.locator.timestamp_offset_seconds,
                observation.timestamp_offset_seconds
            );
        }
        for frame in &frames[..2] {
            let process = frame
                .attribution
                .as_ref()
                .and_then(|value| value.process.as_ref())
                .unwrap();
            assert_eq!(process.pid, Some(41001));
            assert_eq!(process.name.as_deref(), Some("demo-curl"));
        }
        for frame in &frames[2..6] {
            let process = frame
                .attribution
                .as_ref()
                .and_then(|value| value.process.as_ref())
                .unwrap();
            assert_eq!(process.pid, Some(42002));
            assert_eq!(process.name.as_deref(), Some("demo-ping"));
        }
        assert!(frames[6].attribution.is_none());
        let core_metadata = core.metadata().unwrap();
        assert_eq!(core_metadata.format, "pcapng");

        let original = fs::read(directory.join("capture.pcapng")).unwrap();
        let export = temp.0.join("pktap-original-export.pcapng");
        index.export_original_new(&export).unwrap();
        assert_eq!(fs::read(export).unwrap(), fixture);
        assert_eq!(original, fixture);
        assert!(!cache.join("capture.pcapng").exists());
    }

    #[test]
    fn mismatched_or_replaced_capture_is_rejected_before_page_or_export() {
        let temp = Temp::new();
        let (directory, cache, generation) = temp.sealed();
        let index = CanonicalPcapngIndex::build_new(&directory, &cache, &generation).unwrap();
        drop(index);
        let replacement = temp.0.join("replacement.pcapng");
        fs::write(
            &replacement,
            fs::read(directory.join("capture.pcapng")).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o400)).unwrap();
        fs::rename(replacement, directory.join("capture.pcapng")).unwrap();
        assert!(CanonicalPcapngIndex::open_verified(&directory, &cache, &generation).is_err());
        let destination = temp.0.join("must-not-export.pcapng");
        assert!(!destination.exists());
    }

    #[test]
    fn in_place_capture_mutation_rejects_reads_and_export_before_publish() {
        let temp = Temp::new();
        let (directory, cache, generation) = temp.sealed();
        let index = CanonicalPcapngIndex::build_new(&directory, &cache, &generation).unwrap();
        let capture = directory.join("capture.pcapng");
        fs::set_permissions(&capture, fs::Permissions::from_mode(0o600)).unwrap();
        let mut file = OpenOptions::new().write(true).open(&capture).unwrap();
        file.seek(SeekFrom::Start(48)).unwrap();
        let mut old = [0u8; 1];
        read_exact_at(&File::open(&capture).unwrap(), &mut old, 48).unwrap();
        file.write_all(&[old[0] ^ 1]).unwrap();
        file.sync_all().unwrap();
        fs::set_permissions(&capture, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(index.read_frame(0).is_err());
        let destination = temp.0.join("must-not-export.pcapng");
        assert!(index.export_original_new(&destination).is_err());
        assert!(!destination.exists());
    }

    #[test]
    fn corrupt_manifest_or_index_version_fails_closed() {
        let temp = Temp::new();
        let (directory, cache, generation) = temp.sealed();
        let _index = CanonicalPcapngIndex::build_new(&directory, &cache, &generation).unwrap();
        let manifest_path = cache.join(MANIFEST_NAME);
        let mut manifest = read_manifest(&manifest_path).unwrap();
        manifest.index_version = 99;
        fs::write(
            &manifest_path,
            serde_json::to_vec(&manifest_json(&manifest)).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(CanonicalPcapngIndex::open_verified(&directory, &cache, &generation).is_err());
    }
}
