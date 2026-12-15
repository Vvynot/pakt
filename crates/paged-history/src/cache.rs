//! Bounded multi-slot persistent sealed index cache with strict identity
//! validation, safe allowlisted cleanup, and LRU eviction.

use crate::{
    fingerprint::{file_fingerprint_hex, Sha256},
    history::{History, APPLICATION_ID, DATABASE_FILE, SCHEMA_VERSION},
    import, platform,
    recording::{Identity, ReaderLease, RECORDING_FILE},
    sqlite::Result,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const MANIFEST_VERSION: u32 = 2;
pub(crate) const SLOT_LEASE_FILE: &str = "slot.lock";

#[derive(Clone, Copy, Debug)]
pub struct CachePolicy {
    /// Maximum number of sealed cache slots retained under `cache_root/slots`.
    pub max_slots: usize,
    /// Maximum aggregate byte size of all retained slots.
    pub max_total_bytes: u64,
    /// Maximum input capture file size eligible for persistent caching.
    pub max_source_bytes: u64,
    /// When true, always compute full-file SHA-256 even for large (> 4 MiB) files.
    pub verify_full_hash: bool,
}

impl Default for CachePolicy {
    fn default() -> Self {
        Self {
            max_slots: 5,
            max_total_bytes: 2 * 1024 * 1024 * 1024,
            max_source_bytes: 1024 * 1024 * 1024,
            verify_full_hash: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheUsage {
    pub slots: usize,
    pub total_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheOutcome {
    WarmHit,
    ColdBuild,
    ScratchFallback,
}

impl CacheOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WarmHit => "warm_hit",
            Self::ColdBuild => "cold_build",
            Self::ScratchFallback => "scratch_fallback",
        }
    }
}

pub struct CachedOpen {
    pub history: History,
    pub outcome: CacheOutcome,
    pub store_dir: PathBuf,
    pub frames: u64,
    pub store_bytes: u64,
}

pub(crate) enum CacheOpenError {
    /// Cache root unavailable/unwritable, policy limit exceeded (`max_source_bytes`
    /// or `max_total_bytes`), or cache slot/storage infrastructure error.
    /// Callers may fall back to a private scratch import.
    CacheFallback(Box<dyn std::error::Error + Send + Sync>),
    /// Input file error (`NotFound`, `PermissionDenied`, non-regular file, mutation),
    /// PCAP/PCAPNG parse/format error, or cancellation. Must NOT be swallowed
    /// into a redundant scratch import.
    Fatal(Box<dyn std::error::Error + Send + Sync>),
}

impl CacheOpenError {
    pub(crate) fn into_error(self) -> Box<dyn std::error::Error + Send + Sync> {
        match self {
            Self::CacheFallback(err) | Self::Fatal(err) => err,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Manifest {
    manifest_version: u32,
    database_application_id: i64,
    database_schema_version: i64,
    sealed: bool,
    source_path: PathBuf,
    source_identity: Identity,
    source_fingerprint: String,
    canonical_fingerprint: String,
    format: String,
    frames: u64,
    store_bytes: u64,
    last_used_ms: u64,
}

struct SourceProbe {
    path: PathBuf,
    identity: Identity,
    fingerprint: String,
}

struct CacheLock(File);

impl Drop for CacheLock {
    fn drop(&mut self) {
        let _ = platform::unlock(&self.0);
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn acquire_lock(root: &Path) -> Result<CacheLock> {
    let file = open_lock_file(root)?;
    platform::lock_exclusive(&file)?;
    Ok(CacheLock(file))
}

fn open_lock_file(root: &Path) -> Result<File> {
    let path = root.join("cache.lock");
    if path.exists() {
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err("cache lock path must be a regular nonsymlink file".into());
        }
    }
    let file = platform::open_private_lock_file(&path)?;
    platform::verify_private_file(&file.metadata()?, "cache lock must have mode 0600")?;
    Ok(file)
}

fn lock_for_import(root: &Path, progress: &import::ImportControl) -> Result<CacheLock> {
    let file = open_lock_file(root)?;
    while !platform::try_lock_exclusive(&file)? {
        progress.update(import::ImportPhase::WaitingForCache)?;
        std::thread::sleep(std::time::Duration::from_millis(80));
    }
    progress.update(import::ImportPhase::Preparing)?;
    Ok(CacheLock(file))
}

fn ensure_private_root(root: &Path) -> Result<PathBuf> {
    if !root.is_absolute() {
        return Err("cache root must be an absolute path".into());
    }
    if !root.exists() {
        platform::create_private_dir_all(root)?;
    } else if fs::symlink_metadata(root)?.file_type().is_symlink() {
        return Err("cache root cannot be a symlink".into());
    }
    let resolved = root.canonicalize()?;
    let metadata = fs::symlink_metadata(&resolved)?;
    platform::verify_private_dir(&resolved, &metadata)?;
    let slots = resolved.join("slots");
    if !slots.exists() {
        platform::create_private_dir(&slots)?;
    } else {
        let sm = fs::symlink_metadata(&slots)?;
        if !sm.is_dir() || sm.file_type().is_symlink() {
            return Err("cache slots path must be a regular directory".into());
        }
    }
    Ok(resolved)
}

fn probe_source(
    path: &Path,
    policy: CachePolicy,
) -> std::result::Result<SourceProbe, CacheOpenError> {
    let canonical = path
        .canonicalize()
        .map_err(|err| CacheOpenError::Fatal(err.into()))?;
    let file = File::open(&canonical).map_err(|err| CacheOpenError::Fatal(err.into()))?;
    let identity = Identity::of(&file).map_err(CacheOpenError::Fatal)?;
    if identity.len() > policy.max_source_bytes {
        return Err(CacheOpenError::CacheFallback(
            format!(
                "source exceeds cache source limit of {} bytes",
                policy.max_source_bytes
            )
            .into(),
        ));
    }
    let fingerprint = file_fingerprint_hex(&file, identity.len(), policy.verify_full_hash)
        .map_err(|err| CacheOpenError::Fatal(err.into()))?;
    let still_same = Identity::of(&file).map_err(CacheOpenError::Fatal)? == identity
        && Identity::of(&File::open(&canonical).map_err(|err| CacheOpenError::Fatal(err.into()))?)
            .map_err(CacheOpenError::Fatal)?
            == identity;
    if !still_same {
        return Err(CacheOpenError::Fatal(
            "source changed while it was being fingerprinted".into(),
        ));
    }
    Ok(SourceProbe {
        path: canonical,
        identity,
        fingerprint,
    })
}

fn slot_key(probe: &SourceProbe) -> String {
    let mut sha = Sha256::default();
    sha.update(probe.path.as_os_str().as_encoded_bytes());
    sha.update(&[0]);
    sha.update(probe.fingerprint.as_bytes());
    let hex = sha.finish_hex();
    hex[..32].to_owned()
}

pub fn directory_bytes(directory: &Path) -> Result<u64> {
    let mut sum = 0u64;
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(format!("cache entry contains a symlink: {}", path.display()).into());
        }
        if metadata.is_file() {
            if !matches!(
                path.file_name().and_then(|name| name.to_str()),
                Some("manifest.json" | "manifest.pending" | SLOT_LEASE_FILE)
            ) {
                sum = sum
                    .checked_add(metadata.len())
                    .ok_or("cache byte count overflow")?;
            }
        } else {
            return Err(format!("unexpected nested cache path: {}", path.display()).into());
        }
    }
    Ok(sum)
}

fn validate_remove_store_entries(directory: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(directory)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(format!(
            "refusing to remove non-directory cache path: {}",
            directory.display()
        )
        .into());
    }
    const ALLOWED: [&str; 7] = [
        RECORDING_FILE,
        DATABASE_FILE,
        "history.sqlite3-wal",
        "history.sqlite3-shm",
        "manifest.json",
        "manifest.pending",
        SLOT_LEASE_FILE,
    ];
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !ALLOWED.contains(&name.as_ref()) {
            return Err(
                format!("refusing unexpected cache file: {}", entry.path().display()).into(),
            );
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err(format!(
                "refusing non-regular cache file: {}",
                entry.path().display()
            )
            .into());
        }
    }
    Ok(())
}

pub fn remove_store(directory: &Path) -> Result<()> {
    validate_remove_store_entries(directory)?;
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        platform::remove_file(&path)?;
    }
    fs::remove_dir(directory)?;
    Ok(())
}

fn acquire_slot_reader_lease(directory: &Path) -> Result<ReaderLease> {
    let path = directory.join(SLOT_LEASE_FILE);
    if path.exists() {
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            return Err("slot lease lock must be a regular nonsymlink file".into());
        }
    }
    let file = platform::open_private_lock_file(&path)?;
    platform::verify_private_file(&file.metadata()?, "slot lease lock must have mode 0600")?;
    if !platform::try_lock_shared(&file)? {
        return Err("cache slot is exclusively locked".into());
    }
    Ok(ReaderLease::new(file))
}

/// Attempts to acquire an exclusive lock on the slot's reader lease before
/// removing it. Returns `Ok(false)` when at least one active reader still holds
/// a shared lease on this slot so eviction/cleanup skips it cleanly.
fn try_remove_slot(directory: &Path) -> Result<bool> {
    validate_remove_store_entries(directory)?;
    #[cfg(unix)]
    {
        let lease_path = directory.join(SLOT_LEASE_FILE);
        if !lease_path.exists() {
            remove_store(directory)?;
            return Ok(true);
        }
        let lock_file = platform::open_private_lock_file(&lease_path)?;
        if !platform::try_lock_exclusive(&lock_file)? {
            return Ok(false);
        }
        let res = remove_store(directory);
        let _ = platform::unlock(&lock_file);
        drop(lock_file);
        res?;
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        remove_slot_via_staging(directory)
    }
}

#[cfg(any(not(unix), test))]
fn remove_slot_via_staging(directory: &Path) -> Result<bool> {
    let lease_path = directory.join(SLOT_LEASE_FILE);
    if lease_path.exists() {
        let lock_file = platform::open_private_lock_file(&lease_path)?;
        if !platform::try_lock_exclusive(&lock_file)? {
            return Ok(false);
        }
        // Release the handle before renaming the directory (Windows rejects
        // directory renames while any handle inside it is open). If a concurrent
        // reader acquires a handle in this gap, the rename fails before any
        // inner file is removed, leaving the live slot intact.
        let _ = platform::unlock(&lock_file);
        drop(lock_file);
    }
    let parent = directory
        .parent()
        .ok_or("cache slot has no parent directory")?;
    static REMOVE_SEQ: AtomicU64 = AtomicU64::new(0);
    let staging = parent.join(format!(
        ".removing-{}-{}",
        std::process::id(),
        REMOVE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    match fs::rename(directory, &staging) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(err)
            if err.kind() == std::io::ErrorKind::PermissionDenied
                || matches!(err.raw_os_error(), Some(5 | 32 | 33)) =>
        {
            return Ok(false);
        }
        Err(err) => return Err(err.into()),
    }
    remove_store(&staging)?;
    Ok(true)
}

fn is_removing_staging_name(name: &str) -> bool {
    name.strip_prefix(".removing-")
        .and_then(|id| id.split_once('-'))
        .is_some_and(|(pid, seq)| {
            !pid.is_empty()
                && !seq.is_empty()
                && pid.bytes().chain(seq.bytes()).all(|b| b.is_ascii_digit())
        })
}

fn manifest_path(directory: &Path) -> PathBuf {
    directory.join("manifest.json")
}

fn read_manifest(directory: &Path) -> Result<Manifest> {
    let path = manifest_path(directory);
    let metadata = fs::symlink_metadata(&path)?;
    if metadata.len() > 64 * 1024 {
        return Err("cache manifest is not a private regular file".into());
    }
    platform::verify_private_file(&metadata, "cache manifest is not a private regular file")?;
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn write_manifest(directory: &Path, manifest: &Manifest) -> Result<()> {
    let pending = directory.join("manifest.pending");
    let _ = fs::remove_file(&pending);
    let mut file = platform::open_private_create_new(&pending)?;
    file.write_all(&serde_json::to_vec_pretty(manifest)?)?;
    file.sync_all()?;
    drop(file);
    fs::rename(pending, manifest_path(directory))?;
    platform::sync_dir(directory)?;
    Ok(())
}

fn canonical_fingerprint(directory: &Path, full: bool) -> Result<String> {
    let path = directory.join(RECORDING_FILE);
    let file = File::open(&path)?;
    let len = file.metadata()?.len();
    Ok(file_fingerprint_hex(&file, len, full)?)
}

fn cleanup_stale_builds(root: &Path) {
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            // Only reclaim this cache's private, interprocess-locked staging dirs.
            // An unrelated folder can share a prefix and even a file name.
            let private = name
                .strip_prefix("building-")
                .and_then(|id| id.split_once('-'))
                .is_some_and(|(pid, seq)| {
                    !pid.is_empty()
                        && !seq.is_empty()
                        && pid.bytes().chain(seq.bytes()).all(|b| b.is_ascii_digit())
                });
            if private {
                let _ = remove_store(&entry.path());
            }
        }
    }
    let slots_root = root.join("slots");
    if let Ok(entries) = fs::read_dir(&slots_root) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if is_removing_staging_name(&name.to_string_lossy()) {
                let _ = remove_store(&entry.path());
            }
        }
    }
}

fn evict_slots(slots_root: &Path, keep_name: &str, policy: CachePolicy) -> Result<()> {
    let mut entries: Vec<(String, PathBuf, u64, u64)> = Vec::new();
    let mut total_bytes = 0u64;
    for entry in fs::read_dir(slots_root)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_removing_staging_name(&name) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        let bytes = directory_bytes(&path).unwrap_or(0);
        let last_used = read_manifest(&path).map(|m| m.last_used_ms).unwrap_or(0);
        total_bytes = total_bytes.saturating_add(bytes);
        entries.push((name, path, last_used, bytes));
    }

    // Oldest first so we evict LRU slots.
    entries.sort_by_key(|(_, _, last_used, _)| *last_used);
    let mut remaining = entries.len();
    for (name, path, _, bytes) in entries {
        if remaining <= policy.max_slots && total_bytes <= policy.max_total_bytes {
            break;
        }
        if name == keep_name {
            continue;
        }
        if try_remove_slot(&path).unwrap_or(false) {
            remaining = remaining.saturating_sub(1);
            total_bytes = total_bytes.saturating_sub(bytes);
        }
    }
    Ok(())
}

fn open_checked(
    directory: &Path,
    manifest: &Manifest,
    source: &SourceProbe,
    policy: CachePolicy,
) -> Result<(History, u64, u64)> {
    if manifest.manifest_version != MANIFEST_VERSION
        || manifest.database_application_id != APPLICATION_ID
        || manifest.database_schema_version != SCHEMA_VERSION
        || !manifest.sealed
        || manifest.source_path != source.path
        || manifest.source_identity != source.identity
        || manifest.source_fingerprint != source.fingerprint
    {
        return Err("cache manifest does not match this source or index format".into());
    }
    let lease = acquire_slot_reader_lease(directory)?;
    let history = History::open_with_lease(directory, lease)?;
    if !history.is_canonical()
        || !history.is_sealed()?
        || history.schema_version() != SCHEMA_VERSION
    {
        return Err(
            "cache database is not a sealed canonical index of the required version".into(),
        );
    }
    let inventory = history.snapshot(|snapshot| {
        snapshot.validate_source()?;
        snapshot.inventory()
    })?;
    if inventory.frames != manifest.frames || inventory.format != manifest.format {
        return Err("cache database inventory differs from the sealed manifest".into());
    }
    let canon_fp = canonical_fingerprint(directory, policy.verify_full_hash)?;
    if canon_fp != manifest.canonical_fingerprint || canon_fp != source.fingerprint {
        return Err("sealed canonical bytes do not match the source fingerprint".into());
    }
    let bytes = directory_bytes(directory)?;
    if bytes > policy.max_total_bytes || bytes != manifest.store_bytes {
        return Err(
            "cache store size differs from the sealed manifest or exceeds its bound".into(),
        );
    }
    Ok((history, manifest.frames, bytes))
}

fn validate_existing_private_root(root: &Path) -> Result<Option<PathBuf>> {
    if !root.is_absolute() {
        return Err("cache root must be an absolute path".into());
    }
    if !root.exists() {
        return Ok(None);
    }
    if fs::symlink_metadata(root)?.file_type().is_symlink() {
        return Err("cache root cannot be a symlink".into());
    }
    let resolved = root.canonicalize()?;
    let metadata = fs::symlink_metadata(&resolved)?;
    platform::verify_private_dir(&resolved, &metadata)?;
    Ok(Some(resolved))
}

/// Inspect current sealed slot count and total disk usage under `root` without
/// creating or modifying any directories.
pub fn inspect_cache(root: &Path) -> Result<CacheUsage> {
    let Some(resolved) = validate_existing_private_root(root)? else {
        return Ok(CacheUsage::default());
    };
    let slots_root = resolved.join("slots");
    if !slots_root.exists() {
        return Ok(CacheUsage::default());
    }
    let sm = fs::symlink_metadata(&slots_root)?;
    if !sm.is_dir() || sm.file_type().is_symlink() {
        return Err("cache slots path must be a regular directory".into());
    }
    let mut usage = CacheUsage::default();
    for entry in fs::read_dir(&slots_root)? {
        let entry = entry?;
        if is_removing_staging_name(&entry.file_name().to_string_lossy()) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        if read_manifest(&path).is_err() {
            continue;
        }
        if let Ok(bytes) = directory_bytes(&path) {
            usage.slots += 1;
            usage.total_bytes = usage.total_bytes.saturating_add(bytes);
        }
    }
    Ok(usage)
}

/// Safely clear all allowlisted sealed cache slots under `root`, returning how
/// many slot directories were removed.
pub fn clear_cache(root: &Path) -> Result<usize> {
    clear_cache_except(root, None).map(|(removed, _)| removed)
}

/// Safely clear allowlisted sealed cache slots under `root`, optionally
/// skipping an actively open `keep_slot` directory. Returns `(removed, skipped)`.
pub fn clear_cache_except(root: &Path, keep_slot: Option<&Path>) -> Result<(usize, usize)> {
    let Some(resolved) = validate_existing_private_root(root)? else {
        return Ok((0, 0));
    };
    let _lock = acquire_lock(&resolved)?;
    cleanup_stale_builds(&resolved);
    let slots_root = resolved.join("slots");
    if !slots_root.exists() {
        return Ok((0, 0));
    }
    let sm = fs::symlink_metadata(&slots_root)?;
    if !sm.is_dir() || sm.file_type().is_symlink() {
        return Err("cache slots path must be a regular directory".into());
    }
    let keep_canonical = keep_slot.and_then(|path| path.canonicalize().ok());
    let mut removed = 0usize;
    let mut skipped = 0usize;
    for entry in fs::read_dir(&slots_root)? {
        let entry = entry?;
        if is_removing_staging_name(&entry.file_name().to_string_lossy()) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        if keep_canonical
            .as_ref()
            .is_some_and(|keep| path.canonicalize().ok().as_ref() == Some(keep))
        {
            skipped += 1;
            continue;
        }
        if try_remove_slot(&path).unwrap_or(false) {
            removed += 1;
        } else {
            skipped += 1;
        }
    }
    Ok((removed, skipped))
}

/// Open a validated warm cached index for `input`, or import & seal it atomically
/// into a persistent cache slot under `cache_root`.
pub fn open_or_build(input: &Path, cache_root: &Path, policy: CachePolicy) -> Result<CachedOpen> {
    open_with_progress(input, cache_root, policy, &import::ImportControl::default())
        .map_err(CacheOpenError::into_error)
}

pub(crate) fn open_with_progress(
    input: &Path,
    cache_root: &Path,
    policy: CachePolicy,
    progress: &import::ImportControl,
) -> std::result::Result<CachedOpen, CacheOpenError> {
    progress.check().map_err(CacheOpenError::Fatal)?;
    let root = ensure_private_root(cache_root).map_err(CacheOpenError::CacheFallback)?;
    let _lock = lock_for_import(&root, progress).map_err(|err| {
        if progress.is_cancelled() {
            CacheOpenError::Fatal(err)
        } else {
            CacheOpenError::CacheFallback(err)
        }
    })?;
    cleanup_stale_builds(&root);

    let source = probe_source(input, policy)?;
    let key = slot_key(&source);
    let slots_root = root.join("slots");
    let slot_dir = slots_root.join(&key);

    // 1. Check for warm cache hit.
    if slot_dir.exists() {
        let hit = (|| -> Result<_> {
            let mut manifest = read_manifest(&slot_dir)?;
            let (history, frames, store_bytes) =
                open_checked(&slot_dir, &manifest, &source, policy)?;
            // Post-open source identity confirmation.
            let confirmed =
                probe_source(&source.path, policy).map_err(CacheOpenError::into_error)?;
            if confirmed.identity != source.identity || confirmed.fingerprint != source.fingerprint
            {
                return Err("source changed during warm cache validation".into());
            }
            manifest.last_used_ms = now_epoch_ms();
            let _ = write_manifest(&slot_dir, &manifest);
            Ok((history, frames, store_bytes))
        })();
        if let Ok((history, frames, store_bytes)) = hit {
            return Ok(CachedOpen {
                history,
                outcome: CacheOutcome::WarmHit,
                store_dir: slot_dir,
                frames,
                store_bytes,
            });
        }
        if !try_remove_slot(&slot_dir).unwrap_or(false) {
            return Err(CacheOpenError::CacheFallback(
                "cache slot is actively leased and cannot be invalidated".into(),
            ));
        }
    }

    // 2. Cold build in a private staging directory.
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let build_dir = root.join(format!(
        "building-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    if build_dir.exists() {
        let _ = remove_store(&build_dir);
    }

    if let Err(error) = import::capture_offsets_with_progress(&source.path, &build_dir, progress) {
        let _ = remove_store(&build_dir);
        if progress.is_cancelled()
            || error.is::<import::SourceImportError>()
            || error.is::<protocol_analyzer_core::FileStreamError>()
        {
            return Err(CacheOpenError::Fatal(import::unwrap_source_error(error)));
        }
        return Err(CacheOpenError::CacheFallback(
            format!("cold import failed; cache left unpublished: {error}").into(),
        ));
    }

    let after = match probe_source(&source.path, policy) {
        Ok(after) => after,
        Err(error) => {
            let _ = remove_store(&build_dir);
            return Err(error);
        }
    };
    if after.identity != source.identity || after.fingerprint != source.fingerprint {
        let _ = remove_store(&build_dir);
        return Err(CacheOpenError::Fatal(
            "source changed during cold import; cache was not published".into(),
        ));
    }

    let inventory = {
        let history = match History::open(&build_dir) {
            Ok(history) => history,
            Err(error) => {
                let _ = remove_store(&build_dir);
                return Err(CacheOpenError::CacheFallback(error));
            }
        };
        let sealed = match history.is_sealed() {
            Ok(sealed) => sealed,
            Err(error) => {
                drop(history);
                let _ = remove_store(&build_dir);
                return Err(CacheOpenError::CacheFallback(error));
            }
        };
        if !history.is_canonical() || !sealed || history.schema_version() != SCHEMA_VERSION {
            drop(history);
            let _ = remove_store(&build_dir);
            return Err(CacheOpenError::CacheFallback(
                "new import did not produce a sealed canonical index".into(),
            ));
        }
        match history.snapshot(|snapshot| {
            snapshot.validate_source()?;
            snapshot.inventory()
        }) {
            Ok(inventory) => inventory,
            Err(error) => {
                drop(history);
                let _ = remove_store(&build_dir);
                return Err(CacheOpenError::CacheFallback(error));
            }
        }
    };
    let canon_fp = match canonical_fingerprint(&build_dir, policy.verify_full_hash) {
        Ok(fp) => fp,
        Err(error) => {
            let _ = remove_store(&build_dir);
            return Err(CacheOpenError::CacheFallback(error));
        }
    };
    if canon_fp != source.fingerprint {
        let _ = remove_store(&build_dir);
        return Err(CacheOpenError::CacheFallback(
            "imported canonical bytes differ from source".into(),
        ));
    }
    let store_bytes = match directory_bytes(&build_dir) {
        Ok(bytes) => bytes,
        Err(error) => {
            let _ = remove_store(&build_dir);
            return Err(CacheOpenError::CacheFallback(error));
        }
    };
    if store_bytes > policy.max_total_bytes {
        let _ = remove_store(&build_dir);
        return Err(CacheOpenError::CacheFallback(
            format!(
                "sealed cache ({store_bytes} B) exceeds {} byte retention bound",
                policy.max_total_bytes
            )
            .into(),
        ));
    }
    let manifest = Manifest {
        manifest_version: MANIFEST_VERSION,
        database_application_id: APPLICATION_ID,
        database_schema_version: SCHEMA_VERSION,
        sealed: true,
        source_path: source.path.clone(),
        source_identity: source.identity,
        source_fingerprint: source.fingerprint.clone(),
        canonical_fingerprint: canon_fp,
        format: inventory.format,
        frames: inventory.frames,
        store_bytes,
        last_used_ms: now_epoch_ms(),
    };
    if let Err(error) = write_manifest(&build_dir, &manifest) {
        let _ = remove_store(&build_dir);
        return Err(CacheOpenError::CacheFallback(error));
    }

    // 3. Publish slot atomically and enforce slot/byte bounds.
    if progress.is_cancelled() {
        let _ = remove_store(&build_dir);
        return Err(CacheOpenError::Fatal(
            "cancelled before publishing the recording index".into(),
        ));
    }
    if slot_dir.exists() && !try_remove_slot(&slot_dir).unwrap_or(false) {
        let _ = remove_store(&build_dir);
        return Err(CacheOpenError::CacheFallback(
            "cache slot is actively leased and cannot be replaced".into(),
        ));
    }
    if let Err(error) = fs::rename(&build_dir, &slot_dir) {
        let _ = remove_store(&build_dir);
        return Err(CacheOpenError::CacheFallback(error.into()));
    }
    platform::sync_dir(&slots_root).map_err(|err| CacheOpenError::CacheFallback(err.into()))?;
    let _ = evict_slots(&slots_root, &key, policy);

    let (history, frames, store_bytes) = open_checked(&slot_dir, &manifest, &source, policy)
        .map_err(CacheOpenError::CacheFallback)?;
    Ok(CachedOpen {
        history,
        outcome: CacheOutcome::ColdBuild,
        store_dir: slot_dir,
        frames,
        store_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let nonce = now_epoch_ms();
        let dir = std::env::temp_dir().join(format!(
            "{prefix}-{}-{nonce}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        platform::create_private_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn default_policy_matches_5_slots_and_2_gib_quota() {
        let policy = CachePolicy::default();
        assert_eq!(policy.max_slots, 5);
        assert_eq!(policy.max_total_bytes, 2 * 1024 * 1024 * 1024);
    }

    #[test]
    fn inspect_and_clear_cache_handle_missing_active_and_foreign_entries_safely() {
        let temp = unique_temp_dir("pa-cache-helpers");
        let cache_root = temp.join("history-v3");

        // Non-existent cache root reports empty without creating directories.
        let empty = inspect_cache(&cache_root).unwrap();
        assert_eq!(empty, CacheUsage::default());
        assert!(!cache_root.exists());
        assert_eq!(clear_cache(&cache_root).unwrap(), 0);
        assert!(!cache_root.exists());

        // Build two real cache slots.
        let fixture = include_bytes!("../../../fixtures/demo_traffic.pcap");
        let pcap_a = temp.join("a.pcap");
        let pcap_b = temp.join("b.pcap");
        fs::write(&pcap_a, fixture).unwrap();
        fs::write(&pcap_b, fixture).unwrap();

        let open_a = open_or_build(&pcap_a, &cache_root, CachePolicy::default()).unwrap();
        let open_b = open_or_build(&pcap_b, &cache_root, CachePolicy::default()).unwrap();
        let slot_a = open_a.store_dir.clone();
        let expected_bytes = open_a.store_bytes + open_b.store_bytes;

        let usage = inspect_cache(&cache_root).unwrap();
        assert_eq!(usage.slots, 2);
        assert_eq!(usage.total_bytes, expected_bytes);

        // Plant a foreign directory inside slots/ containing a non-allowlisted file.
        let foreign_dir = cache_root.join("slots").join("foreign-not-a-slot");
        platform::create_private_dir(&foreign_dir).unwrap();
        let foreign_file = foreign_dir.join("keep-me.txt");
        fs::write(&foreign_file, b"important").unwrap();

        // Clearing while keeping slot_a removes slot_b, skips slot_a and foreign_dir.
        drop(open_b);
        let (removed, skipped) = clear_cache_except(&cache_root, Some(&slot_a)).unwrap();
        assert_eq!(removed, 1);
        assert_eq!(skipped, 2);
        assert!(slot_a.exists());
        assert!(foreign_file.exists());

        let after_partial = inspect_cache(&cache_root).unwrap();
        assert_eq!(after_partial.slots, 1);
        assert_eq!(after_partial.total_bytes, open_a.store_bytes);

        // Full clear removes slot_a and leaves foreign_dir untouched.
        drop(open_a);
        let removed_all = clear_cache(&cache_root).unwrap();
        assert_eq!(removed_all, 1);
        assert!(!slot_a.exists());
        assert!(foreign_file.exists());
        assert_eq!(inspect_cache(&cache_root).unwrap().slots, 0);

        let _ = fs::remove_dir_all(&temp);
    }

    #[test]
    fn eviction_and_clear_skip_actively_leased_slots() {
        let temp = unique_temp_dir("pa-cache-lease-evict");
        let cache_root = temp.join("history-v3");
        let fixture = include_bytes!("../../../fixtures/demo_traffic.pcap");

        let pcap_a = temp.join("a.pcap");
        let pcap_b = temp.join("b.pcap");
        let pcap_c = temp.join("c.pcap");
        fs::write(&pcap_a, fixture).unwrap();
        fs::write(&pcap_b, fixture).unwrap();
        fs::write(&pcap_c, fixture).unwrap();

        let policy = CachePolicy {
            max_slots: 1,
            max_total_bytes: 64 * 1024 * 1024,
            max_source_bytes: 64 * 1024 * 1024,
            verify_full_hash: true,
        };

        // Open slot A and keep it actively leased.
        let open_a = open_or_build(&pcap_a, &cache_root, policy).unwrap();
        let slot_a = open_a.store_dir.clone();

        // Open slot B (eviction tries slot A -> skips it because A is actively leased),
        // then drop B so B becomes evictable.
        let open_b = open_or_build(&pcap_b, &cache_root, policy).unwrap();
        let slot_b = open_b.store_dir.clone();
        assert!(
            slot_a.exists(),
            "actively leased slot A must survive B's eviction"
        );
        drop(open_b);

        // Open slot C with max_slots = 1:
        // Eviction must skip leased slot A and evict unleased slot B.
        let open_c = open_or_build(&pcap_c, &cache_root, policy).unwrap();
        let slot_c = open_c.store_dir.clone();

        assert!(
            slot_a.exists(),
            "actively leased slot A must not be evicted"
        );
        assert!(!slot_b.exists(), "unleased slot B should be evicted");
        assert!(slot_c.exists(), "newly published slot C must remain");

        // Slot A's open History must remain completely valid and readable!
        let frames_a = open_a
            .history
            .snapshot(|snap| {
                snap.validate_source()?;
                Ok(snap.inventory()?.frames)
            })
            .unwrap();
        assert_eq!(frames_a, open_a.frames);

        // `clear_cache` (without keep_slot) must also skip actively leased slot A.
        drop(open_c);
        let removed_while_a_open = clear_cache(&cache_root).unwrap();
        assert_eq!(removed_while_a_open, 1);
        assert!(slot_a.exists(), "actively leased slot A must survive clear");
        assert!(!slot_c.exists(), "released slot C must be cleared");

        // Once slot A is dropped, its lease is released and clear_cache removes it cleanly.
        drop(open_a);
        let removed_after_drop = clear_cache(&cache_root).unwrap();
        assert_eq!(removed_after_drop, 1);
        assert!(!slot_a.exists());

        let _ = fs::remove_dir_all(&temp);
    }

    #[test]
    fn cold_build_manifest_excludes_shm_and_staged_removal_reaps_stale_dirs() {
        let temp = unique_temp_dir("pa-cache-staged-rm");
        let cache_root = temp.join("history-v5");
        let fixture = include_bytes!("../../../fixtures/demo_traffic.pcap");
        let pcap = temp.join("sample.pcap");
        fs::write(&pcap, fixture).unwrap();

        let opened = open_or_build(&pcap, &cache_root, CachePolicy::default()).unwrap();
        let slot_dir = opened.store_dir.clone();
        assert!(!slot_dir.join("history.sqlite3-wal").exists());
        assert!(!slot_dir.join("history.sqlite3-shm").exists());
        assert_eq!(directory_bytes(&slot_dir).unwrap(), opened.store_bytes);

        // Staged removal must skip actively leased slots.
        assert!(!remove_slot_via_staging(&slot_dir).unwrap());
        assert!(slot_dir.exists());

        // Dropping the lease allows staged removal to detach and remove the slot cleanly.
        drop(opened);
        assert!(remove_slot_via_staging(&slot_dir).unwrap());
        assert!(!slot_dir.exists());

        // Plant a stale allowlisted `.removing-*` staging directory and a foreign one under slots/.
        let slots_root = cache_root.join("slots");
        let stale = slots_root.join(".removing-99999-0");
        platform::create_private_dir(&stale).unwrap();
        fs::write(stale.join(DATABASE_FILE), b"stale").unwrap();
        let foreign = slots_root.join(".removing-99999-1");
        platform::create_private_dir(&foreign).unwrap();
        fs::write(foreign.join("keep.txt"), b"foreign").unwrap();

        // `inspect_cache` ignores `.removing-*` staging dirs.
        assert_eq!(inspect_cache(&cache_root).unwrap().slots, 0);

        // `cleanup_stale_builds` removes the allowlisted `.removing-*` dir but leaves foreign untouched.
        cleanup_stale_builds(&cache_root);
        assert!(!stale.exists());
        assert!(foreign.join("keep.txt").exists());

        let _ = fs::remove_dir_all(&temp);
    }
}
