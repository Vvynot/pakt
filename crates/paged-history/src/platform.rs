//! Cross-platform OS primitives for paged-history storage and caching.
//!
//! Centralizes positional reads, private file/directory creation and permission
//! checks, advisory file locking, directory durability sync, SQLite path
//! encoding, and file identity metadata across Unix (macOS / Linux) and Windows.

use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io,
    path::Path,
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

#[cfg(unix)]
fn current_uid() -> u32 {
    extern "C" {
        fn getuid() -> u32;
    }
    unsafe { getuid() }
}

#[cfg(unix)]
pub(crate) fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt;
    file.read_at(buf, offset)
}

#[cfg(unix)]
pub(crate) fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(windows)]
pub(crate) fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

#[cfg(windows)]
pub(crate) fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        let pos = offset
            .checked_add(done as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow"))?;
        match file.seek_read(&mut buf[done..], pos) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "failed to fill whole buffer",
                ));
            }
            Ok(n) => done += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::io::{Read, Seek, SeekFrom};
    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(offset))?;
    cloned.read(buf)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    let mut cloned = file.try_clone()?;
    cloned.seek(SeekFrom::Start(offset))?;
    cloned.read_exact(buf)
}

/// Opens a new read handle to the same underlying file with an independent OS
/// file pointer on Windows (via `ReOpenFile`), so positional `seek_read` calls
/// on the original handle never disturb sequential reads on the reopened one.
#[cfg(windows)]
pub(crate) fn reopen_independent_read(file: &File) -> io::Result<File> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    const INVALID_HANDLE_VALUE: RawHandle = (-1isize) as RawHandle;
    #[link(name = "kernel32")]
    extern "system" {
        fn ReOpenFile(
            hOriginalFile: RawHandle,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            dwFlagsAndAttributes: u32,
        ) -> RawHandle;
    }
    let handle = unsafe {
        ReOpenFile(
            file.as_raw_handle(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            0,
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

#[cfg(not(windows))]
pub(crate) fn reopen_independent_read(file: &File) -> io::Result<File> {
    file.try_clone()
}

pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::DirBuilder::new().create(path)
    }
}

pub(crate) fn create_private_dir_all(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

pub(crate) fn open_private_create_new(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(path)
}

pub(crate) fn open_private_lock_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(path)
}

pub(crate) fn set_readonly_file(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o400))
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms)
    }
}

pub(crate) fn sync_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

// Windows uses a one-byte lease on the lock file. Both calls must use
// precisely the same range. Avoid the overflowing end of a u64-wide lock
// on compatibility layers. Existing whole-file locks still overlap byte 0.
#[cfg(windows)]
#[path="windows_leases.rs"]
mod windows_leases;
#[cfg(windows)]
pub(crate) use windows_leases::*;

#[cfg(not(windows))]
pub(crate) fn lock_exclusive(file: &File) -> io::Result<()> {
    file.lock()
}

#[cfg(not(windows))]
pub(crate) fn try_lock_exclusive(file: &File) -> io::Result<bool> {
    match file.try_lock() {
        Ok(()) => Ok(true),
        Err(fs::TryLockError::WouldBlock) => Ok(false),
        Err(fs::TryLockError::Error(err)) => Err(err),
    }
}

#[cfg(not(windows))]
pub(crate) fn try_lock_shared(file: &File) -> io::Result<bool> {
    match file.try_lock_shared() {
        Ok(()) => Ok(true),
        Err(fs::TryLockError::WouldBlock) => Ok(false),
        Err(fs::TryLockError::Error(err)) => Err(err),
    }
}

#[cfg(not(windows))]
pub(crate) fn unlock(file: &File) -> io::Result<()> {
    file.unlock()
}

pub(crate) fn verify_private_dir(path: &Path, metadata: &fs::Metadata) -> Result<(), String> {
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(format!(
            "cache root must be an owned, private, nonsymlink directory: {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        if metadata.uid() != current_uid() || metadata.permissions().mode() & 0o777 != 0o700 {
            return Err(format!(
                "cache root must be an owned, private, nonsymlink directory: {}",
                path.display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn verify_private_file(metadata: &fs::Metadata, message: &str) -> Result<(), String> {
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(message.to_owned());
    }
    #[cfg(unix)]
    {
        if metadata.permissions().mode() & 0o777 != 0o600 {
            return Err(message.to_owned());
        }
    }
    Ok(())
}

pub(crate) fn verify_sealed_recording_permissions(metadata: &fs::Metadata) -> Result<(), String> {
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err("canonical recording is not a regular file".to_owned());
    }
    #[cfg(unix)]
    {
        if metadata.nlink() != 1 || metadata.permissions().mode() & 0o777 != 0o400 {
            return Err("canonical recording permissions or link count changed".to_owned());
        }
    }
    #[cfg(not(unix))]
    {
        if !metadata.permissions().readonly() {
            return Err("canonical recording is not read-only".to_owned());
        }
    }
    Ok(())
}

pub(crate) fn path_to_sqlite_cstr(path: &Path) -> Result<CString, String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        CString::new(path.as_os_str().as_bytes())
            .map_err(|error| format!("path contains interior NUL byte: {error}"))
    }
    #[cfg(not(unix))]
    {
        let text = path
            .to_str()
            .ok_or_else(|| "path must be valid UTF-8 for SQLite".to_owned())?;
        CString::new(text).map_err(|error| format!("path contains interior NUL byte: {error}"))
    }
}

pub(crate) fn metadata_identity(metadata: &fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    #[cfg(unix)]
    {
        (
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        )
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (
            0,
            0,
            metadata.file_size(),
            metadata.last_write_time() as i64,
            0,
            metadata.creation_time() as i64,
            metadata.file_attributes() as i64,
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mtime = metadata
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| (d.as_secs() as i64, d.subsec_nanos() as i64))
            .unwrap_or((0, 0));
        (0, 0, metadata.len(), mtime.0, mtime.1, 0, 0)
    }
}

#[cfg(any(windows, test))]
fn remove_file_restoring_readonly(
    path: &Path,
    remove: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let orig_perms = fs::symlink_metadata(path).ok().and_then(|meta| {
        if meta.file_type().is_symlink() {
            return None;
        }
        let orig = meta.permissions();
        if !orig.readonly() {
            return None;
        }
        let mut writable = orig.clone();
        writable.set_readonly(false);
        fs::set_permissions(path, writable).ok().map(|()| orig)
    });
    match remove(path) {
        Ok(()) => Ok(()),
        Err(err) => {
            if let Some(perms) = orig_perms {
                let _ = fs::set_permissions(path, perms);
            }
            Err(err)
        }
    }
}

pub(crate) fn remove_file(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        remove_file_restoring_readonly(path, |p| fs::remove_file(p))
    }
    #[cfg(not(windows))]
    {
        fs::remove_file(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        create_private_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn failed_readonly_removal_restores_readonly_permissions() {
        let dir = unique_temp_dir("pa-platform-ro-restore");
        let file_path = dir.join("recording");
        fs::write(&file_path, b"sealed-bytes").unwrap();
        set_readonly_file(&file_path).unwrap();
        assert!(fs::symlink_metadata(&file_path)
            .unwrap()
            .permissions()
            .readonly());

        // Simulate a failed remove_file (e.g. Windows ERROR_SHARING_VIOLATION).
        let mut saw_writable_during_remove = false;
        let err = remove_file_restoring_readonly(&file_path, |p| {
            saw_writable_during_remove = !fs::symlink_metadata(p).unwrap().permissions().readonly();
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "simulated sharing violation",
            ))
        })
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(saw_writable_during_remove);

        // Read-only attribute and sealed permissions must be restored!
        let restored = fs::symlink_metadata(&file_path).unwrap();
        assert!(restored.permissions().readonly());
        verify_sealed_recording_permissions(&restored).unwrap();

        // Successful removal deletes the read-only file cleanly.
        remove_file_restoring_readonly(&file_path, |p| fs::remove_file(p)).unwrap();
        assert!(!file_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_and_exclusive_try_locks_coordinate_independent_handles() {
        let dir = unique_temp_dir("pa-platform-locks");
        let lock_path = dir.join("slot.lock");

        let reader1 = open_private_lock_file(&lock_path).unwrap();
        let reader2 = open_private_lock_file(&lock_path).unwrap();
        let evictor = open_private_lock_file(&lock_path).unwrap();

        assert!(try_lock_shared(&reader1).unwrap());
        assert!(try_lock_shared(&reader2).unwrap());
        // Exclusive lock must fail with WouldBlock (Ok(false)) while readers hold shared leases.
        assert!(!try_lock_exclusive(&evictor).unwrap());

        unlock(&reader1).unwrap();
        assert!(!try_lock_exclusive(&evictor).unwrap());

        unlock(&reader2).unwrap();
        assert!(try_lock_exclusive(&evictor).unwrap());
        // Shared lock fails while exclusive lock is held.
        assert!(!try_lock_shared(&reader1).unwrap());

        unlock(&evictor).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
