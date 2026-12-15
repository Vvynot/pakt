//! Rebuildable, single-session fact index over the existing Agent segment
//! store. A private, disposable slot may survive a service restart only
//! for a fully indexed stopped session. Raw payloads stay in the recorder.
#[cfg(unix)]
#[path = "first_window.rs"]
mod first_window;
#[cfg(unix)]
#[path = "sealed_projection.rs"]
mod sealed;
type Key = (String, String, u32);
use crate::{
    service::{RpcError, Session},
    storage::{IndexPage, Reader, Record, Segments},
};
use protocol_analyzer_core::{
    pktap::{ProcessAttribution, ProcessIdentity},
    Observation, ObservedFrame,
};
use protocol_analyzer_paged_history::{
    history::Writer,
    investigation::{Request, Response},
    workbench::LocalHistory,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    cell::RefCell,
    fs,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Args {
    pub session_id: String,
    pub generation: String,
    pub request: Request,
}
#[derive(Default)]
pub struct Cache {
    index: Option<Projection>,
    #[cfg(unix)]
    keep_stopped: bool,
}
struct Projection {
    #[cfg(unix)]
    cold: first_window::Cold,
    key: Key,
    anchor: RecordAnchor,
    #[cfg(unix)]
    saved: Option<sealed::Saved>,
    #[cfg(unix)]
    baseline: Option<sealed::Source>,
    segments: Segments,
    writer: Option<Writer>,
    frames: u64,
    folder: Scratch,
    recording: protocol_analyzer_paged_history::workbench::ExternalRecording,
    review: protocol_analyzer_paged_history::review::Cache,
}
/// The generation receipt identifies the logical recording. Also pin its
/// physical index, since reusing an aggregate after a directory swap would
/// mix old endpoint counts with unrelated raw data. Timestamps and lengths
/// legitimately change during a recording.
#[derive(Debug, PartialEq, Eq)]
struct RecordAnchor {
    #[cfg(unix)]
    directory: (u64, u64),
    #[cfg(unix)]
    index: (u64, u64),
    #[cfg(unix)]
    meta: Option<(u64, u64)>,
}
impl RecordAnchor {
    fn read(path: &Path, through: u64) -> Result<Self, RpcError> {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        let dir = fs::symlink_metadata(path)?;
        let index = fs::symlink_metadata(path.join("index"))?;
        let meta = match fs::symlink_metadata(path.join("meta")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            other => Some(other?),
        };
        if !dir.is_dir()
            || !index.is_file()
            || meta.as_ref().is_some_and(|m| !m.is_file())
            || !Reader::contains_prefix(index.len(), through)
        {
            return Err(RpcError::new(
                "storage_error",
                "recording index unavailable",
            ));
        }
        Ok(Self {
            #[cfg(unix)]
            directory: (dir.dev(), dir.ino()),
            #[cfg(unix)]
            index: (index.dev(), index.ino()),
            #[cfg(unix)]
            meta: meta.map(|m| (m.dev(), m.ino())),
        })
    }
    fn check(&self, path: &Path, through: u64) -> Result<(), RpcError> {
        if &Self::read(path, through)? != self {
            return Err(RpcError::new("stale_generation", "recording index changed"));
        }
        Ok(())
    }
}
struct Scratch {
    path: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
    #[cfg(unix)]
    keep: bool,
}
impl Scratch {
    fn create(root: &Path, limit: u64, first: Option<u64>) -> Result<(Self, Writer), RpcError> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static ID: AtomicU64 = AtomicU64::new(0);
        let path = root.join(format!(
            ".pa-view-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        let writer = match first {
            #[cfg(unix)]
            Some(start) => Writer::create_external_window(&path, limit, start),
            #[cfg(not(unix))]
            Some(_) => return Err(query_error("window scratch unsupported")),
            None => Writer::create_external(&path, limit),
        }
        .map_err(query_error)?;
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::symlink_metadata(&path)?;
            (meta.dev(), meta.ino())
        };
        let folder = Scratch {
            path,
            #[cfg(unix)]
            identity,
            #[cfg(unix)]
            keep: false,
        };
        // A future service may discard abandoned scratch files only when
        // it can prove this directory belonged to the indexer.
        #[cfg(unix)]
        let _ = sealed::mark(&folder);
        Ok((folder, writer))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if self.keep
                || !fs::symlink_metadata(&self.path)
                    .is_ok_and(|m| m.is_dir() && (m.dev(), m.ino()) == self.identity)
            {
                return;
            }
        }
        for name in [
            "history.sqlite3",
            "history.sqlite3-shm",
            "history.sqlite3-wal",
            "history.sqlite3-journal",
            "projection.json",
            ".owner",
        ] {
            let _ = fs::remove_file(self.path.join(name));
        }
        let _ = fs::remove_dir(&self.path);
    }
}
fn query_error(e: impl ToString) -> RpcError {
    RpcError::new("analysis_error", e)
}
fn observed(r: Record, linktype: u32) -> ObservedFrame {
    let direction = r.meta.as_ref().and_then(|m| m.direction);
    let attribution = r.meta.and_then(|m| {
        if m.pid.is_none() && m.process_name.is_none() {
            return None;
        }
        Some(ProcessAttribution {
            process: Some(ProcessIdentity {
                pid: m.pid,
                name: m.process_name,
            }),
            effective_process: None,
        })
    });
    ObservedFrame {
        observation: Observation {
            timestamp_ticks: Some(r.timestamp_ns),
            ticks_per_second: Some(1_000_000_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype,
            original_len: r.original_len,
            data: r.data,
        },
        direction,
        attribution,
    }
}
// One decoder, offset validator and transactional writer for the initial
// visible window and the complete, durable prefix.
fn ingest(
    source: &mut Reader,
    writer: &mut Writer,
    segments: &mut Segments,
    linktype: u32,
    frames: &mut u64,
    target: u64,
    budget: Option<Duration>,
) -> Result<(), RpcError> {
    let mut page = IndexPage::new();
    let mut entries = Vec::with_capacity(256);
    let started = Instant::now();
    while *frames < target {
        let mut at = *frames;
        let end = target.min(at.saturating_add(2048));
        let appended = writer
            .append(|| {
                if at == end {
                    return Ok(None);
                }
                if entries.is_empty() {
                    source.index_page(at, (end - at).min(256) as usize, &mut page)?;
                    entries.extend(page.iter().rev());
                }
                let entry = entries.pop().ok_or("short index page")?;
                let record = source.packet_from_index(entry)?;
                segments.observe(source, entry)?;
                if record.id != at {
                    return Err("segment returned a different frame".into());
                }
                at += 1;
                Ok(Some(observed(record, linktype)))
            })
            .map_err(query_error)?;
        if appended == 0 || appended as u64 != at - *frames {
            return Err(query_error("partial fact transaction"));
        }
        *frames = at;
        if budget.is_some_and(|limit| started.elapsed() >= limit) {
            break;
        }
    }
    Ok(())
}
impl Projection {
    fn new(
        root: &Path,
        key: Key,
        limit: u64,
        anchor: RecordAnchor,
        _session: &Session,
        _records: &Path,
        #[cfg(unix)] keep_stopped: bool,
    ) -> Result<Self, RpcError> {
        #[cfg(unix)]
        if keep_stopped {
            if let Some((folder, saved)) =
                sealed::Saved::load(root, &key, _session, _records, limit)
            {
                return Ok(Self {
                    cold: Default::default(),
                    key,
                    anchor,
                    frames: saved.frames,
                    saved: Some(saved),
                    folder,
                    segments: Default::default(),
                    writer: None,
                    baseline: None,
                    recording: Default::default(),
                    review: Default::default(),
                });
            }
            // Keep no second index when the user starts querying another recording.
            sealed::retire(root, None);
        }
        let (folder, writer) = Scratch::create(root, limit, None)?;
        Ok(Self {
            #[cfg(unix)]
            cold: Default::default(),
            key,
            anchor,
            #[cfg(unix)]
            saved: None,
            #[cfg(unix)]
            baseline: sealed::Source::read(_records, _session).ok(),
            segments: Segments::default(),
            folder,
            writer: Some(writer),
            frames: 0,
            recording: Default::default(),
            review: Default::default(),
        })
    }
    fn advance(&mut self, path: &Path, target: u64) -> Result<bool, RpcError> {
        if self.frames >= target {
            return Ok(true);
        }
        let linktype = self.key.2;
        let mut source = Reader::open_with_linktype(path, target, linktype)?;
        #[cfg(unix)]
        self.cold.release_slice();
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| query_error("closed index cannot grow"))?;
        ingest(
            &mut source,
            writer,
            &mut self.segments,
            linktype,
            &mut self.frames,
            target,
            Some(Duration::from_millis(180)),
        )?;
        Ok(self.frames >= target)
    }
    fn check(&self, path: &Path, _session: &Session, through: u64) -> Result<(), RpcError> {
        self.anchor.check(path, through.max(self.frames))?;
        #[cfg(unix)]
        if let Some(saved) = &self.saved {
            return saved.check(&self.folder, path, _session).map_err(|_| {
                RpcError::new("stale_generation", "sealed recording or analysis changed")
            });
        }
        #[cfg(unix)]
        if let Some(before) = &self.baseline {
            if &sealed::Source::read(path, _session)? != before {
                return Err(RpcError::new(
                    "stale_generation",
                    "stopped recording changed",
                ));
            }
        }
        self.segments.check(path)?;
        Ok(())
    }

    #[cfg(unix)]
    fn checkpoint(&mut self, path: &Path, session: &Session, limit: u64) {
        if !session.reusable_projection() || self.frames != session.packets || self.writer.is_none()
        {
            return;
        }
        let Some(source) = self
            .baseline
            .take()
            .or_else(|| sealed::Source::read(path, session).ok())
        else {
            return;
        };
        let Some(writer) = self.writer.take() else {
            return;
        };
        // Publication is opportunistic. A read-only state directory, a
        // full disk or a WAL checkpoint failure must never lose a capture.
        if writer
            .finish_external(self.frames)
            .inspect_err(|e| eprintln!("index checkpoint skipped: {e}"))
            .is_ok()
        {
            self.saved =
                sealed::Saved::publish(&mut self.folder, &self.key, source, path, session, limit)
                    .inspect_err(|e| eprintln!("index publication skipped: {e}"))
                    .ok();
        }
    }

    fn execute(&mut self, path: &Path, request: &Request) -> Result<Response, RpcError> {
        let through = request.through_id;
        let reader = RefCell::new(Reader::open_with_linktype(path, through, self.key.2)?);
        let history = LocalHistory::external_snapshot(
            &self.folder.path,
            self.recording.clone(),
            through,
            move |ordinal| {
                if ordinal >= through {
                    return Err("frame is beyond the recording snapshot".into());
                }
                let frame = reader.borrow_mut().packet(ordinal)?;
                if frame.id != ordinal {
                    return Err("recording item changed".into());
                }
                Ok(frame.data)
            },
        )
        .map_err(query_error)?;
        request
            .execute_with_cache(&history, &AtomicBool::new(false), &mut self.review)
            .map_err(query_error)
    }
}
impl Cache {
    #[cfg(unix)]
    pub(crate) fn open(
        root: &Path,
        keep_stopped: bool,
        limit: u64,
        present: impl Fn(&str, &str, u64) -> bool,
    ) -> Self {
        sealed::maintain(root, keep_stopped, limit, present);
        Self {
            index: None,
            keep_stopped,
        }
    }

    #[cfg(unix)]
    pub(crate) fn last_source(&self) -> Option<(&str, &str)> {
        let p = self.index.as_ref()?;
        (self.keep_stopped && p.writer.is_some()).then_some((&p.key.0, &p.key.1))
    }

    #[cfg(unix)]
    pub(crate) fn finish(&mut self, path: &Path, session: &Session, limit: u64) {
        let Some(index) = self.index.as_mut() else {
            return;
        };
        // Never trigger a new import on shutdown. At most one ordinary
        // catch-up slice is allowed for a viewer behind the last commit.
        if !self.keep_stopped
            || !session.reusable_projection()
            || index.writer.is_none()
            || index.frames == 0
            || index.frames > session.packets
            || session.packets - index.frames > 16384
            || index.check(path, session, session.packets).is_err()
        {
            return;
        }
        if matches!(index.advance(path, session.packets), Ok(true))
            && index.check(path, session, session.packets).is_ok()
        {
            index.checkpoint(path, session, limit);
        }
    }

    #[cfg(not(unix))]
    pub(crate) fn open_non_unix(root: &Path) -> Self {
        sweep_orphaned_views(root);
        Self::default()
    }

    #[cfg(any(target_os = "linux", target_os = "windows", test))]
    pub(crate) fn forget(&mut self, root: &Path, id: &str) {
        if self.index.as_ref().is_some_and(|p| p.key.0 == id) {
            self.index = None;
        }
        #[cfg(unix)]
        sealed::retire(root, Some(id));
        #[cfg(not(unix))]
        let _ = root;
    }

    pub fn query(
        &mut self,
        args: &Args,
        session: &Session,
        root: &Path,
        path: &Path,
        limit: u64,
    ) -> Result<Value, RpcError> {
        args.request.validate().map_err(RpcError::invalid)?;
        let through = args.request.through_id;
        if through > session.packets
            || args.session_id != session.session_id
            || args.request.window.section != 0
        {
            return Err(RpcError::invalid(
                "request lies outside the selected recording",
            ));
        }
        let key = (
            args.session_id.clone(),
            args.generation.clone(),
            session.linktype,
        );
        if self.index.as_ref().is_none_or(|index| index.key != key) {
            self.index = None;
            self.index = Some(Projection::new(
                root,
                key,
                limit,
                RecordAnchor::read(path, through)?,
                session,
                path,
                #[cfg(unix)]
                self.keep_stopped,
            )?)
        }
        let index = self.index.as_mut().unwrap();
        if let Err(e) = index.check(path, session, through) {
            self.index = None;
            return Err(e);
        }
        #[cfg(unix)]
        if index.frames < through
            && index.baseline.is_some()
            && session.reusable_projection()
            && !(index.frames > 0
                && matches!(
                    args.request.operation,
                    protocol_analyzer_paged_history::investigation::Operation::Flow { .. }
                ))
        {
            // A cancelled scan of the entire recording must not turn the
            // next short pan into another full scan. Use only the unspent
            // part of the index budget for temporary range materialization.
            let available = if index.frames == 0 {
                limit
            } else {
                let mut free = limit;
                for file in [
                    "history.sqlite3",
                    "history.sqlite3-wal",
                    "history.sqlite3-shm",
                ] {
                    match fs::symlink_metadata(index.folder.path.join(file)) {
                        Ok(m) if m.is_file() => free = free.saturating_sub(m.len()),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                        _ => {
                            free = 0;
                            break;
                        }
                    }
                }
                free
            };
            match index
                .cold
                .try_window(root, path, session, &args.request, available)
            {
                Ok(Some(value)) => {
                    if let Err(error) = index.check(path, session, through) {
                        self.index = None;
                        return Err(error);
                    }
                    return Ok(value);
                }
                Ok(None) => {}
                Err(error) => {
                    self.index = None;
                    return Err(error);
                }
            }
        }
        let value = match index.advance(path, through) {
            Err(e) => {
                self.index = None;
                return Err(e);
            }
            Ok(false) => json!({"through_id":through,"indexed":index.frames,"phase":"indexing"}),
            Ok(true) => {
                #[cfg(unix)]
                if index.frames == session.packets {
                    index.cold = Default::default();
                }
                let result = index.execute(path, &args.request)?;
                json!({"through_id":through,"indexed":through,"phase":"ready","result":result})
            }
        };
        if let Err(e) = index.check(path, session, through) {
            self.index = None;
            return Err(e);
        }
        #[cfg(unix)]
        if self.keep_stopped {
            index.checkpoint(path, session, limit);
        }
        Ok(value)
    }
}

/// Reclaim orphaned `.pa-view-<pid>-<nanos>-<seq>` scratch directories left
/// behind in `state_dir` after an unclean exit. Refuses reparse points,
/// symlinks, nested directories, and unexpected filenames.
#[cfg(any(not(unix), test))]
pub(crate) fn sweep_orphaned_views(root: &Path) {
    const ALLOWED: [&str; 6] = [
        "history.sqlite3",
        "history.sqlite3-shm",
        "history.sqlite3-wal",
        "history.sqlite3-journal",
        "projection.json",
        ".owner",
    ];
    fn is_reparse_point(meta: &fs::Metadata) -> bool {
        if meta.file_type().is_symlink() {
            return true;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return true;
            }
        }
        false
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(part) = name.to_str().and_then(|s| s.strip_prefix(".pa-view-")) else {
            continue;
        };
        let valid_name = part.split('-').count() == 3
            && part
                .split('-')
                .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
        if !valid_name {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() || is_reparse_point(&meta) {
            continue;
        }
        let Ok(children) = fs::read_dir(&path) else {
            continue;
        };
        let mut files = Vec::new();
        let mut safe = true;
        for child in children {
            let Ok(child) = child else {
                safe = false;
                break;
            };
            let child_name = child.file_name();
            let child_path = child.path();
            let allowed = child_name
                .to_str()
                .is_some_and(|s| ALLOWED.contains(&s));
            let Ok(child_meta) = fs::symlink_metadata(&child_path) else {
                safe = false;
                break;
            };
            if !allowed || !child_meta.is_file() || is_reparse_point(&child_meta) {
                safe = false;
                break;
            }
            files.push(child_path);
        }
        if !safe {
            continue;
        }
        let mut all_removed = true;
        for file in files {
            if fs::remove_file(file).is_err() {
                all_removed = false;
            }
        }
        if all_removed {
            let _ = fs::remove_dir(&path);
        }
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[test]
    fn sweep_orphaned_views_reclaims_only_valid_allowlisted_scratch_dirs() {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "pa-agent-sweep-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();

        let orphan = root.join(".pa-view-1234-999999999999999-0");
        fs::create_dir(&orphan).unwrap();
        fs::write(orphan.join("history.sqlite3"), b"db").unwrap();
        fs::write(orphan.join("history.sqlite3-wal"), b"wal").unwrap();
        fs::write(orphan.join("history.sqlite3-shm"), b"shm").unwrap();

        let foreign = root.join(".pa-view-1234-999999999999999-1");
        fs::create_dir(&foreign).unwrap();
        fs::write(foreign.join("history.sqlite3"), b"db").unwrap();
        fs::write(foreign.join("unrelated.txt"), b"keep").unwrap();

        let bad_name = root.join(".pa-view-not-numeric");
        fs::create_dir(&bad_name).unwrap();
        fs::write(bad_name.join("history.sqlite3"), b"db").unwrap();

        sweep_orphaned_views(&root);

        assert!(!orphan.exists(), "valid allowlisted orphan view must be swept");
        assert!(
            foreign.join("unrelated.txt").exists(),
            "dir with unexpected file must not be removed"
        );
        assert!(
            bad_name.join("history.sqlite3").exists(),
            "dir with non-matching name must not be removed"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
