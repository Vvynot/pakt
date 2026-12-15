use std::{fs::File, io, os::windows::io::AsRawHandle};
use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
use windows_sys::Win32::Storage::FileSystem::{
    LockFileEx, UnlockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

fn acquire(file: &File, flags: u32) -> io::Result<bool> {
    let mut offset = OVERLAPPED::default();
    // SAFETY: Our lock handles use synchronous OpenOptions. file and offset
    // outlive the entire call; the zeroed offset selects the first byte.
    if unsafe { LockFileEx(file.as_raw_handle(), flags, 0, 1, 0, &mut offset) } != 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if flags & LOCKFILE_FAIL_IMMEDIATELY != 0
        && error.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32)
    {
        return Ok(false);
    }
    Err(error)
}
pub(crate) fn lock_exclusive(file: &File) -> io::Result<()> {
    acquire(file, LOCKFILE_EXCLUSIVE_LOCK).map(|_| ())
}
pub(crate) fn try_lock_exclusive(file: &File) -> io::Result<bool> {
    acquire(file, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY)
}
pub(crate) fn try_lock_shared(file: &File) -> io::Result<bool> {
    acquire(file, LOCKFILE_FAIL_IMMEDIATELY)
}
pub(crate) fn unlock(file: &File) -> io::Result<()> {
    let mut offset = OVERLAPPED::default();
    // SAFETY: Same live handle, byte and offset as acquire. No async I/O.
    if unsafe { UnlockFileEx(file.as_raw_handle(), 0, 1, 0, &mut offset) } != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
