//! One replaceable index per private Agent state. The state lock and indexed
//! query slot already serialize publication, adoption and session pruning.
//! Captures are never opened for writing here. A miss behaves like a cold read.
use super::{Key, Scratch};
use crate::{
    service::{open_readonly_nofollow, Session},
    storage::segment_path,
};
use protocol_analyzer_paged_history::{
    fingerprint::file_fingerprint_hex,
    history::{History, DATABASE_FILE, SCHEMA_VERSION},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

const SLOT: &str = ".pa-analysis-v1";
const OWNER: &str = ".owner";
const RECEIPT: &str = "projection.json";
// Bump when extraction or rollups change without a SQL schema change.
const REVISION: u32 = 1;
const MAX_SEGMENTS: u64 = 4096;
const MAX_RECEIPT: u64 = 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    inode: u64,
    bytes: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

fn owned(meta: &fs::Metadata) -> bool {
    meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0
}

impl Stamp {
    fn read(path: &Path) -> io::Result<Self> {
        let m = fs::symlink_metadata(path)?;
        require(m.is_file() && owned(&m) && m.nlink() == 1)?;
        Ok(Self {
            dev: m.dev(),
            inode: m.ino(),
            bytes: m.len(),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
        })
    }
}

/// The ordered list is fixed by the recorder, never by filenames in JSON.
/// ctime catches normal in-place writes even if mtime has been restored.
#[derive(Deserialize, Serialize, PartialEq, Eq)]
pub(super) struct Source {
    receipt: Stamp,
    index: Stamp,
    metadata: Option<Stamp>,
    segments: Vec<Stamp>,
}
impl Source {
    pub(super) fn read(path: &Path, session: &Session) -> io::Result<Self> {
        require(session.reusable_projection() && session.sealed_segments <= MAX_SEGMENTS)?;
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        for dir in [parent, path] {
            let m = fs::symlink_metadata(dir)?;
            require(m.is_dir() && owned(&m))?;
        }
        let receipt = Stamp::read(&parent.join("session.json"))?;
        let index = Stamp::read(&path.join("index"))?;
        let metadata = match Stamp::read(&path.join("meta")) {
            Ok(stamp) => Some(stamp),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let segments = (0..session.sealed_segments)
            .map(|id| Stamp::read(&segment_path(path, id)))
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self {
            receipt,
            index,
            metadata,
            segments,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Saved {
    revision: u32,
    schema: i64,
    key: Key,
    pub(super) frames: u64,
    source: Source,
    database: Stamp,
    fingerprint: String,
}

fn small_digest(path: &Path, stamp: &Stamp) -> io::Result<String> {
    let f = open_readonly_nofollow(path)?;
    let result = file_fingerprint_hex(&f, stamp.bytes, false)?;
    require(&Stamp::read(path)? == stamp)?;
    Ok(result)
}

fn directory(path: &Path) -> io::Result<(u64, u64)> {
    let dir = fs::symlink_metadata(path)?;
    require(dir.is_dir() && owned(&dir))?;
    Ok((dir.dev(), dir.ino()))
}

fn owner_text((dev, ino): (u64, u64)) -> String {
    format!("Protocol Analyzer projection v1 {dev:x} {ino:x}\n")
}

pub(super) fn mark(dir: &Scratch) -> io::Result<()> {
    require(directory(&dir.path)? == dir.identity)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.path.join(OWNER))?;
    file.write_all(owner_text(dir.identity).as_bytes())
}

fn marked(path: &Path) -> io::Result<(u64, u64)> {
    let pin = directory(path)?;
    let owner = path.join(OWNER);
    require(Stamp::read(&owner)?.bytes < 128)?;
    let mut found = String::new();
    open_readonly_nofollow(&owner)?
        .take(128)
        .read_to_string(&mut found)?;
    require(found == owner_text(pin))?;
    Ok(pin)
}

fn leaves(path: &Path) -> io::Result<()> {
    let mut count = 0;
    for entry in fs::read_dir(path)? {
        let item = entry?;
        require(
            [RECEIPT, DATABASE_FILE, OWNER]
                .iter()
                .any(|name| item.file_name() == *name),
        )?;
        Stamp::read(&item.path())?;
        count += 1;
    }
    require(count == 3)
}

fn receipt(slot: &Path) -> io::Result<Saved> {
    marked(slot)?;
    leaves(slot)?;
    let f = open_readonly_nofollow(&slot.join(RECEIPT))?;
    require(f.metadata()?.len() <= MAX_RECEIPT)?;
    let mut bytes = Vec::new();
    f.take(MAX_RECEIPT + 1).read_to_end(&mut bytes)?;
    require(bytes.len() as u64 <= MAX_RECEIPT)?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Do not recursively delete a reserved path. Unexpected leaves, symlinks,
/// foreign owners and hardlinks are left alone, even on a cache miss.
pub(super) fn retire(root: &Path, id: Option<&str>) {
    let slot = root.join(SLOT);
    if marked(&slot).is_err() {
        return;
    }
    if let Some(expected) = id {
        if !receipt(&slot).is_ok_and(|r| r.key.0 == expected) {
            return;
        }
    }
    let _ = clean_owned(&slot);
}

fn clean_owned(path: &Path) -> io::Result<()> {
    let pin = marked(path)?;
    let mut files = Vec::new();
    for item in fs::read_dir(path)? {
        let item = item?;
        if item.file_name() == OWNER {
            continue;
        }
        require(
            [
                DATABASE_FILE,
                RECEIPT,
                "history.sqlite3-shm",
                "history.sqlite3-wal",
                "history.sqlite3-journal",
            ]
            .iter()
            .any(|name| item.file_name() == *name),
        )?;
        files.push((item.path(), Stamp::read(&item.path())?));
    }
    for (file, before) in files {
        require(directory(path)? == pin && Stamp::read(&file)? == before)?;
        fs::remove_file(file)?;
    }
    require(marked(path)? == pin)?;
    fs::remove_file(path.join(OWNER))?;
    fs::remove_dir(path)
}

// Run only during startup under the exclusive state lock. Do not traverse
// arbitrary subdirectories or remove untagged files from older versions.
pub(super) fn maintain(
    root: &Path,
    keep: bool,
    limit: u64,
    present: impl Fn(&str, &str, u64) -> bool,
) {
    if !(keep
        && receipt(&root.join(SLOT)).is_ok_and(|r| {
            r.schema == SCHEMA_VERSION
                && r.revision == REVISION
                && r.database.bytes <= limit
                && present(&r.key.0, &r.key.1, r.frames)
        }))
    {
        retire(root, None);
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(part) = name.to_str().and_then(|s| s.strip_prefix(".pa-view-")) else {
            continue;
        };
        if part.split('-').count() == 3 && part.split('-').all(|s| s.parse::<u64>().is_ok()) {
            let _ = clean_owned(&entry.path());
        }
    }
}

impl Saved {
    pub(super) fn check(&self, dir: &Scratch, path: &Path, session: &Session) -> io::Result<()> {
        require(directory(&dir.path)? == dir.identity && self.frames == session.packets)?;
        leaves(&dir.path)?;
        require(
            self.database == Stamp::read(&dir.path.join(DATABASE_FILE))?
                && self.source == Source::read(path, session)?,
        )
    }

    pub(super) fn load(
        root: &Path,
        key: &Key,
        session: &Session,
        path: &Path,
        limit: u64,
    ) -> Option<(Scratch, Self)> {
        let slot = root.join(SLOT);
        let stamp = directory(&slot).ok()?;
        let saved = receipt(&slot).ok()?;
        if &saved.key != key
            || saved.revision != REVISION
            || saved.schema != SCHEMA_VERSION
            || saved.database.bytes > limit
            || saved.frames != session.packets
        {
            return None;
        }
        let folder = Scratch {
            path: slot,
            identity: stamp,
            keep: true,
        };
        saved.check(&folder, path, session).ok()?;
        let db = folder.path.join(DATABASE_FILE);
        if small_digest(&db, &saved.database).ok()? != saved.fingerprint {
            return None;
        }
        let history = History::open(&folder.path).ok()?;
        let end = history.snapshot(|snap| Ok(snap.through_id())).ok()??;
        if u64::try_from(end).ok()?.checked_add(1)? != saved.frames {
            return None;
        }
        drop(history);
        saved.check(&folder, path, session).ok()?;
        Some((folder, saved))
    }

    pub(super) fn publish(
        dir: &mut Scratch,
        key: &Key,
        source: Source,
        path: &Path,
        session: &Session,
        limit: u64,
    ) -> io::Result<Self> {
        let root = dir
            .path
            .parent()
            .ok_or(io::ErrorKind::InvalidInput)?
            .to_owned();
        let slot = root.join(SLOT);
        require(
            marked(&dir.path)? == dir.identity
                && matches!(fs::symlink_metadata(&slot), Err(e) if e.kind()==io::ErrorKind::NotFound),
        )?;
        let db = dir.path.join(DATABASE_FILE);
        // The real service sets 077 before starting worker threads. Embedders
        // may not. Tighten only this freshly created, exclusively owned file.
        let handle = open_readonly_nofollow(&db)?;
        let meta = handle.metadata()?;
        require(meta.is_file() && meta.nlink() == 1 && meta.uid() == unsafe { libc::geteuid() })?;
        if !owned(&meta) {
            use std::os::unix::fs::PermissionsExt;
            handle.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        let database = Stamp::read(&db)?;
        // Apple's SQLite can retain an orphaned shm file after a successful
        // transition out of WAL. No connection is open in this private scratch
        // directory. Never remove a WAL, a hot journal or an unrecognized leaf.
        let shm = dir.path.join("history.sqlite3-shm");
        if fs::symlink_metadata(&shm).is_ok() {
            require(
                matches!(fs::symlink_metadata(dir.path.join("history.sqlite3-wal")),
                Err(e) if e.kind()==io::ErrorKind::NotFound),
            )?;
            let m = fs::symlink_metadata(&shm)?;
            require(m.is_file() && m.nlink() == 1 && m.uid() == unsafe { libc::geteuid() })?;
            fs::remove_file(shm)?;
        }
        require(database.bytes <= limit && fs::read_dir(&dir.path)?.count() == 2)?;
        handle.sync_all()?;
        let fingerprint = small_digest(&db, &database)?;
        let result = Self {
            revision: REVISION,
            schema: SCHEMA_VERSION,
            key: key.clone(),
            frames: session.packets,
            source,
            database,
            fingerprint,
        };
        let bytes = serde_json::to_vec(&result)?;
        require(bytes.len() as u64 <= MAX_RECEIPT)?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.path.join(RECEIPT))?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        result.check(dir, path, session)?;
        File::open(&dir.path)?.sync_all()?;
        fs::rename(&dir.path, &slot)?;
        dir.path = slot;
        dir.keep = true;
        let _ = File::open(root).and_then(|f| f.sync_all());
        Ok(result)
    }
}
