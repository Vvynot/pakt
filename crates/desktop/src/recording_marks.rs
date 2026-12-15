//! A mark is a clock reading made by the user, never an extra packet.
//! Companion files are deliberately small and bound to the published file.
//! A moved copy with an unrelated or stale companion opens without marks.
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_FILE: u64 = 64 * 1024;
pub(crate) const MAX_MARKS: usize = 1024;

#[derive(serde::Serialize, serde::Deserialize)]
struct Companion {
    schema: u32,
    bytes: u64,
    device: u64,
    inode: u64,
    #[serde(default)]
    modified: Option<(i64, i64)>,
    #[serde(default)]
    #[cfg_attr(not(unix), allow(dead_code))]
    frames: Option<u64>,
    #[serde(default)]
    complete: Option<bool>,
    markers_ns: Vec<u64>,
    // Terminal capture totals apply only to this entire, sealed recording.
    // Older companions have no counter and continue to report unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kernel_dropped: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(not(unix), allow(dead_code))]
    library: Option<LibraryIdentity>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[cfg_attr(not(unix), allow(dead_code))]
struct LibraryIdentity {
    id: String,
    sha256: String,
}

static TEMP_NONCE: AtomicU64 = AtomicU64::new(0);

fn companion_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".markers.json");
    PathBuf::from(name)
}

#[cfg(unix)]
fn modified(meta: &fs::Metadata) -> (i64, i64) {
    (meta.mtime(), meta.mtime_nsec())
}

#[cfg(windows)]
fn modified(meta: &fs::Metadata) -> (i64, i64) {
    use std::os::windows::fs::MetadataExt;
    (meta.last_write_time() as i64, meta.creation_time() as i64)
}

#[cfg(unix)]
fn file_identity(_path: &Path, meta: &fs::Metadata) -> Option<(u64, u64)> {
    Some((meta.dev(), meta.ino()))
}

#[cfg(windows)]
fn windows_open_regular_readonly(path: &Path) -> io::Result<(fs::File, (u64, u64))> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0010;

    #[repr(C)]
    #[allow(dead_code)]
    struct ByHandleFileInformation {
        attributes: u32,
        creation_time: [u32; 2],
        last_access_time: [u32; 2],
        last_write_time: [u32; 2],
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(
            file: std::os::windows::io::RawHandle,
            info: *mut ByHandleFileInformation,
        ) -> i32;
    }

    let sym = fs::symlink_metadata(path)?;
    if !sym.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to open a non-regular file",
        ));
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let mut info = std::mem::MaybeUninit::uninit();
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let info = unsafe { info.assume_init() };
    if info.attributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to open a reparse point or directory",
        ));
    }
    let volume = u64::from(info.volume_serial_number);
    let index = (u64::from(info.file_index_high) << 32) | u64::from(info.file_index_low);
    Ok((file, (volume, index)))
}

#[cfg(windows)]
fn file_identity(path: &Path, _meta: &fs::Metadata) -> Option<(u64, u64)> {
    windows_open_regular_readonly(path).ok().map(|(_, id)| id)
}

#[cfg(unix)]
fn open_companion_readonly(path: &Path) -> Option<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE || meta.uid() != unsafe { libc::geteuid() } {
        return None;
    }
    Some(file)
}

#[cfg(windows)]
fn open_companion_readonly(path: &Path) -> Option<fs::File> {
    let (file, _) = windows_open_regular_readonly(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return None;
    }
    Some(file)
}

fn read(path: &Path, raw: &fs::Metadata, raw_id: (u64, u64)) -> Option<Companion> {
    let file = open_companion_readonly(path)?;
    let record: Companion = serde_json::from_reader(file.take(MAX_FILE)).ok()?;
    if record.schema != 1
        || record.markers_ns.len() > MAX_MARKS
        || record.bytes != raw.len()
        || (record.device, record.inode) != raw_id
        || record.modified.is_some_and(|time| time != modified(raw))
    {
        return None;
    }
    Some(record)
}

#[derive(Debug, Default, PartialEq)]
pub(crate) struct Annotations {
    pub markers_ns: Vec<u64>,
    pub kernel_dropped: Option<u64>,
}

pub(crate) fn open(path: &Path) -> Annotations {
    let Ok(raw) = fs::symlink_metadata(path) else {
        return Annotations::default();
    };
    if !raw.is_file() {
        return Annotations::default();
    }
    let Some(raw_id) = file_identity(path, &raw) else {
        return Annotations::default();
    };
    // Save As may itself be named capture.pcapng. Prefer the specific
    // companion and use the recording directory only as a fallback.
    read(&companion_path(path), &raw, raw_id)
        .or_else(|| {
            matches!(
                path.file_name()?.to_str()?,
                "capture.pcapng" | "partial.pcapng"
            )
            .then(|| read(&path.with_file_name("markers.json"), &raw, raw_id))
            .flatten()
        })
        .map(|record| Annotations {
            markers_ns: record.markers_ns,
            kernel_dropped: record
                .kernel_dropped
                .filter(|_| record.complete == Some(true) && record.modified.is_some()),
        })
        .unwrap_or_default()
}

pub(crate) fn save_as(
    raw: &Path,
    expected: u64,
    marks: &[u64],
    kernel_dropped: Option<u64>,
) -> io::Result<()> {
    if marks.is_empty() && kernel_dropped.is_none() {
        return Ok(());
    }
    let meta = fs::symlink_metadata(raw)?;
    if !meta.is_file() || meta.len() != expected {
        return Err(io::Error::other("录制文件已变化"));
    }
    let raw_id = file_identity(raw, &meta).ok_or_else(|| io::Error::other("录制文件已变化"))?;
    write_record(
        &companion_path(raw),
        &meta,
        raw_id,
        None,
        kernel_dropped.map(|_| true),
        marks,
        kernel_dropped,
        None,
    )
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn write(
    path: &Path,
    raw: &fs::Metadata,
    frames: Option<u64>,
    complete: Option<bool>,
    marks: &[u64],
    kernel_dropped: Option<u64>,
) -> io::Result<()> {
    write_record(
        path,
        raw,
        (raw.dev(), raw.ino()),
        frames,
        complete,
        marks,
        kernel_dropped,
        None,
    )
}

struct TempFileGuard {
    path: PathBuf,
    active: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(windows)]
fn publish_temp_no_clobber(staged: &Path, destination: &Path) -> io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
    }

    fn wide(path: &Path) -> io::Result<Vec<u16>> {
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
    // Zero flags forbid replacing an existing file or falling back to a cross-volume copy.
    if unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), 0) } == 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

fn create_sibling_temp(path: &Path) -> io::Result<(fs::File, TempFileGuard)> {
    let parent = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "标记文件路径无效"))?
        .to_string_lossy();
    let pid = std::process::id();
    for _ in 0..8 {
        let seq = TEMP_NONCE.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let candidate = parent.join(format!(".{base}.tmp.{pid}.{nanos}.{seq}"));
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600);
        match opts.open(&candidate) {
            Ok(file) => return Ok((file, TempFileGuard::new(candidate))),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "无法创建临时标记文件",
    ))
}

#[allow(clippy::too_many_arguments)]
fn write_record(
    path: &Path,
    raw: &fs::Metadata,
    raw_id: (u64, u64),
    frames: Option<u64>,
    complete: Option<bool>,
    marks: &[u64],
    kernel_dropped: Option<u64>,
    library: Option<LibraryIdentity>,
) -> io::Result<()> {
    if marks.len() > MAX_MARKS {
        return Err(io::Error::other("标记数超过上限"));
    }
    let record = Companion {
        library,
        schema: 1,
        device: raw_id.0,
        inode: raw_id.1,
        modified: Some(modified(raw)),
        bytes: raw.len(),
        frames,
        complete,
        markers_ns: marks.to_vec(),
        kernel_dropped: kernel_dropped.filter(|_| complete == Some(true)),
    };
    let payload = serde_json::to_vec(&record)?;
    let (mut f, mut guard) = create_sibling_temp(path)?;
    f.write_all(&payload)?;
    f.flush()?;
    f.sync_all()?;
    drop(f);
    #[cfg(unix)]
    {
        fs::hard_link(&guard.path, path)?;
        let _ = fs::remove_file(&guard.path);
        guard.disarm();
        if let Some(parent) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            fs::File::open(parent)?.sync_all()?;
        }
    }
    #[cfg(windows)]
    {
        publish_temp_no_clobber(&guard.path, path)?;
        guard.disarm();
    }
    Ok(())
}

// An opt-in library seal adds the recording id and a content digest. Never
// authorize a release on the basis of a generic Save As companion.
#[cfg(unix)]
fn raw_digest(path: &Path, meta: &fs::Metadata) -> io::Result<String> {
    use sha2::{Digest, Sha256};
    let mut f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let same = |m: fs::Metadata| {
        m.is_file()
            && m.ino() == meta.ino()
            && m.dev() == meta.dev()
            && modified(&m) == modified(meta)
            && m.len() == meta.len()
    };
    if !same(f.metadata()?) {
        return Err(io::Error::other("录制文件身份已变化"));
    }
    let mut hash = Sha256::new();
    if io::copy(&mut f, &mut hash)? != meta.len() || !same(f.metadata()?) {
        return Err(io::Error::other("录制文件内容已变化"));
    }
    Ok(format!("{:x}", hash.finalize()))
}

#[cfg(target_os = "macos")]
pub(crate) fn write_managed(
    raw: &Path,
    meta: &fs::Metadata,
    id: &str,
    frames: u64,
    marks: &[u64],
    kernel_dropped: Option<u64>,
) -> io::Result<()> {
    let library = LibraryIdentity {
        id: id.to_owned(),
        sha256: raw_digest(raw, meta)?,
    };
    write_record(
        &raw.with_file_name("markers.json"),
        meta,
        (meta.dev(), meta.ino()),
        Some(frames),
        Some(true),
        marks,
        kernel_dropped,
        Some(library),
    )
}

#[cfg(unix)]
pub(crate) fn managed_frames(dir: &Path, id: &str, verify_bytes: bool) -> io::Result<(u64, bool)> {
    let invalid = || io::Error::other("无法验证单文件录制");
    let raw = dir.join("capture.pcapng");
    let meta = fs::symlink_metadata(&raw)?;
    let record = read(&dir.join("markers.json"), &meta, (meta.dev(), meta.ino()))
        .ok_or_else(invalid)?;
    let library = record.library.ok_or_else(invalid)?;
    if !meta.is_file()
        || meta.len() == 0
        || meta.nlink() != 1
        || record.modified.is_none()
        || record.complete != Some(true)
        || library.id != id
        || library.sha256.len() != 64
        || !library.sha256.bytes().all(|c| c.is_ascii_hexdigit())
        || (verify_bytes && raw_digest(&raw, &meta)? != library.sha256)
    {
        return Err(invalid());
    }
    let frames = record
        .frames
        .filter(|v| *v > 0 && *v <= meta.len() / 12)
        .ok_or_else(invalid)?;
    Ok((frames, !record.markers_ns.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::background_save_tests::TestDirectory;

    #[test]
    fn renamed_save_preserves_marks_without_covering_a_neighbour_or_following_a_symlink() {
        let temp = TestDirectory::new();
        let raw = temp.0.join("review.pcapng");
        let other = temp.0.join("other.pcapng");
        fs::write(&raw, b"one").unwrap();
        fs::write(&other, b"two").unwrap();
        save_as(&raw, 3, &[10, 20], None).unwrap();
        assert_eq!(open(&raw).markers_ns, vec![10, 20]);
        assert!(save_as(&raw, 3, &[11, 22], None).is_err());
        fs::copy(companion_path(&raw), companion_path(&other)).unwrap();
        assert!(open(&other).markers_ns.is_empty());
        #[cfg(unix)]
        {
            fs::remove_file(companion_path(&raw)).unwrap();
            std::os::unix::fs::symlink(companion_path(&other), companion_path(&raw)).unwrap();
            assert!(open(&raw).markers_ns.is_empty());
            assert!(save_as(&raw, 3, &[13], None).is_err());
        }
        assert_eq!(fs::read(&raw).unwrap(), b"one");
    }
    #[test]
    fn terminal_loss_is_not_transferred_to_a_different_file_or_prefix() {
        let temp = TestDirectory::new();
        for dropped in [0, 23] {
            let raw = temp.0.join(format!("capture-{dropped}.pcapng"));
            fs::write(&raw, b"abc").unwrap();
            save_as(&raw, 3, &[], Some(dropped)).unwrap();
            assert_eq!(open(&raw).kernel_dropped, Some(dropped));
            let copy = temp.0.join(format!("copy-{dropped}.pcapng"));
            fs::copy(&raw, &copy).unwrap();
            fs::copy(companion_path(&raw), companion_path(&copy)).unwrap();
            assert_eq!(open(&copy), Annotations::default());
            fs::remove_file(companion_path(&copy)).unwrap();
            let copy_meta = fs::metadata(&copy).unwrap();
            let copy_id = file_identity(&copy, &copy_meta).unwrap();
            write_record(
                &companion_path(&copy),
                &copy_meta,
                copy_id,
                Some(1),
                Some(false),
                &[1],
                Some(dropped),
                None,
            )
            .unwrap();
            assert_eq!(
                open(&copy),
                Annotations {
                    markers_ns: vec![1],
                    kernel_dropped: None
                }
            );
        }
    }
    #[test]
    fn clean_save_writes_no_companion() {
        let temp = TestDirectory::new();
        let raw = temp.0.join("report.pcap");
        fs::write(&raw, b"abc").unwrap();
        save_as(&raw, 3, &[], None).unwrap();
        assert!(!companion_path(&raw).exists());
        assert!(save_as(&raw, 2, &[10], None).is_err());
    }

    #[test]
    fn atomic_write_preserves_existing_file_and_cleans_up_temp_siblings() {
        let temp = TestDirectory::new();
        let raw = temp.0.join("sealed.pcapng");
        fs::write(&raw, b"payload").unwrap();
        save_as(&raw, 7, &[100, 200], Some(0)).unwrap();

        let companion = companion_path(&raw);
        let original_bytes = fs::read(&companion).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&companion).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // Second write must fail without clobbering existing companion or leaking temp files.
        let err = save_as(&raw, 7, &[999], None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&companion).unwrap(), original_bytes);

        let entries: Vec<_> = fs::read_dir(&temp.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !entries.iter().any(|name| name.contains(".tmp.")),
            "no temporary sibling files may remain: {entries:?}"
        );
    }
}
