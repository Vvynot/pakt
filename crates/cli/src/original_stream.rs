//! Validate a private snapshot before publishing an exact, no-clobber copy.
use protocol_analyzer_core::{Capture, FileCaptureStream, FileStreamError};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, BufReader, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Snapshot {
    path: PathBuf,
    directory: PathBuf,
}
impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_dir(&self.directory);
    }
}

fn snapshot(destination: &Path) -> io::Result<(Snapshot, File)> {
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    for _ in 0..100 {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!(
            ".pa-export-{}-{}-{}.tmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos(),
            n
        );
        let directory = parent.join(name);
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        match builder.create(&directory) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Err(error) =
                        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                    {
                        let _ = fs::remove_dir(&directory);
                        return Err(error);
                    }
                }
                let path = directory.join("capture");
                // Keep in-progress packet bytes hidden by the 0700 directory.
                // The file mode itself remains umask-derived, as with the old
                // create_new export, so the published hard link keeps that mode.
                match OpenOptions::new()
                    .write(true)
                    .read(true)
                    .create_new(true)
                    .open(&path)
                {
                    Ok(file) => return Ok((Snapshot { path, directory }, file)),
                    Err(error) => {
                        let _ = fs::remove_dir(&directory);
                        return Err(error);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot reserve export snapshot",
    ))
}

fn ensure_source_unchanged(source: &File, before: &Metadata, copied: u64) -> io::Result<()> {
    let after = source.metadata()?;
    let changed = copied != before.len()
        || after.len() != before.len()
        || before.modified()? != after.modified()?;
    #[cfg(unix)]
    let changed = {
        use std::os::unix::fs::MetadataExt;
        changed || (before.ctime(), before.ctime_nsec()) != (after.ctime(), after.ctime_nsec())
    };
    // Size detects append/truncate; mtime plus Unix ctime detects ordinary
    // in-place rewrites. Filesystems/platforms with coarse or unreliable time
    // metadata cannot prove that same-length bytes stayed unchanged.
    if changed {
        return Err(io::Error::other("source capture changed while copying"));
    }
    Ok(())
}

fn should_fallback_hard_link(error: &io::Error) -> bool {
    if matches!(
        error.kind(),
        io::ErrorKind::Unsupported
            | io::ErrorKind::PermissionDenied
            | io::ErrorKind::CrossesDevices
    ) {
        return true;
    }
    match error.raw_os_error() {
        #[cfg(target_os = "linux")]
        Some(1 | 18 | 38 | 95) => true, // EPERM, EXDEV, ENOSYS, EOPNOTSUPP/ENOTSUP
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        Some(1 | 18 | 45 | 78) => true, // EPERM, EXDEV, ENOTSUP, ENOSYS
        #[cfg(windows)]
        Some(1 | 5 | 17 | 50) => true, // ERROR_INVALID_FUNCTION, ERROR_ACCESS_DENIED, ERROR_NOT_SAME_DEVICE, ERROR_NOT_SUPPORTED
        _ => false,
    }
}

fn publish_copy_fallback(source_path: &Path, output: &Path) -> io::Result<()> {
    let mut source = File::open(source_path)?;
    let mut dest = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    let result = (|| -> io::Result<()> {
        io::copy(&mut source, &mut dest)?;
        dest.flush()?;
        dest.sync_all()?;
        Ok(())
    })();
    if let Err(error) = result {
        drop(dest);
        let _ = fs::remove_file(output);
        return Err(error);
    }
    drop(source);
    let _ = fs::remove_file(source_path);
    Ok(())
}

fn publish_snapshot(snapshot: &Snapshot, output: &Path) -> io::Result<()> {
    match fs::hard_link(&snapshot.path, output) {
        Ok(()) => Ok(()),
        Err(error) if should_fallback_hard_link(&error) => {
            publish_copy_fallback(&snapshot.path, output)
        }
        Err(error) => Err(error),
    }
}

pub fn export(input: &str, output: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut input = File::open(input)?;
    let before = input.metadata()?;
    let output = Path::new(output);
    let (snapshot, mut file) = snapshot(output)?;
    let copied = io::copy(&mut input, &mut file)?;
    ensure_source_unchanged(&input, &before, copied)?;
    file.flush()?;
    file.seek(SeekFrom::Start(0))?;
    let mut reader = FileCaptureStream::new(BufReader::new(file))?;
    let mut fallback = false;
    loop {
        match reader.next_frame() {
            Ok(Some(frame)) => {
                if frame.observation.data.len() > frame.observation.original_len as usize {
                    return Err("captured length exceeds original length".into());
                }
            }
            Ok(None) => break,
            Err(FileStreamError::Unsupported(_)) => {
                fallback = true;
                break;
            }
            Err(error) => return Err(error.into()),
        }
    }
    drop(reader);
    if fallback {
        // Rare PCAPNG inputs outside the streaming reader (e.g. Simple/Obsolete Packet Blocks)
        // retain full-decoder validation compatibility.
        drop(Capture::open(&snapshot.path)?);
    }
    // The snapshot and destination share a directory/filesystem. hard_link is
    // atomic and fails if the destination exists, including a dangling link.
    // On filesystems without hard links (FAT32/exFAT/SMB), fall back to a
    // create_new copy + sync_all without ever clobbering an existing file.
    publish_snapshot(&snapshot, output)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_bytes_and_rejects_invalid_or_existing_destinations() {
        let root = std::env::temp_dir().join(format!("pa-cli-export-test-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let input = root.join("input");
        let output = root.join("output");
        let data = include_bytes!("../../../fixtures/demo_traffic.pcap");
        fs::write(&input, data).unwrap();
        let paths = || (input.to_str().unwrap(), output.to_str().unwrap());
        assert!(export(paths().0, paths().0).is_err());
        assert_eq!(fs::read(&input).unwrap(), data);
        export(paths().0, paths().1).unwrap();
        assert_eq!(fs::read(&output).unwrap(), data);
        assert!(export(paths().0, paths().1).is_err());
        assert_eq!(fs::read(&output).unwrap(), data);
        fs::remove_file(&output).unwrap();
        fs::write(&input, &data[..data.len() - 1]).unwrap();
        assert!(export(paths().0, paths().1).is_err());
        assert!(!output.exists());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        let pcapng = include_bytes!("../../../fixtures/timeline_edge_cases.pcapng");
        fs::write(&input, pcapng).unwrap();
        export(paths().0, paths().1).unwrap();
        assert_eq!(fs::read(&input).unwrap(), fs::read(&output).unwrap());
        fs::remove_file(&output).unwrap();
        // Truncated PCAPNG must be rejected by the streaming validator without publishing output.
        fs::write(&input, &pcapng[..pcapng.len() - 4]).unwrap();
        assert!(export(paths().0, paths().1).is_err());
        assert!(!output.exists());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_source_mutation_and_removes_private_snapshot() {
        let root =
            std::env::temp_dir().join(format!("pa-cli-export-mutation-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let input = root.join("input.pcap");
        let output = root.join("output.pcap");
        fs::write(
            &input,
            include_bytes!("../../../fixtures/demo_traffic.pcap"),
        )
        .unwrap();
        let source = File::open(&input).unwrap();
        let before = source.metadata().unwrap();
        let mut changed = OpenOptions::new().append(true).open(&input).unwrap();
        changed.write_all(b"changed").unwrap();
        drop(changed);
        assert!(ensure_source_unchanged(&source, &before, before.len()).is_err());

        assert!(export(input.to_str().unwrap(), output.to_str().unwrap()).is_err());
        assert!(!output.exists());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_directory_is_private_and_cleanup_removes_it() {
        use std::os::unix::fs::PermissionsExt;
        let root =
            std::env::temp_dir().join(format!("pa-cli-export-private-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let destination = root.join("output.pcap");
        let (snapshot, _file) = super::snapshot(&destination).unwrap();
        assert_eq!(
            fs::metadata(&snapshot.directory)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        drop(snapshot);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn copy_fallback_preserves_bytes_removes_temp_and_refuses_clobber() {
        let root =
            std::env::temp_dir().join(format!("pa-cli-export-fallback-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let output = root.join("output.pcap");
        let data = include_bytes!("../../../fixtures/demo_traffic.pcap");

        let (snapshot, mut file) = super::snapshot(&output).unwrap();
        file.write_all(data).unwrap();
        file.flush().unwrap();
        drop(file);
        publish_copy_fallback(&snapshot.path, &output).unwrap();
        assert!(!snapshot.path.exists());
        assert_eq!(fs::read(&output).unwrap(), data);
        drop(snapshot);

        // Must never overwrite an existing destination file.
        let (snapshot2, mut file2) = super::snapshot(&output).unwrap();
        file2.write_all(b"other").unwrap();
        file2.flush().unwrap();
        drop(file2);
        let err = publish_copy_fallback(&snapshot2.path, &output).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&output).unwrap(), data);
        drop(snapshot2);

        assert!(should_fallback_hard_link(&io::Error::from(
            io::ErrorKind::Unsupported
        )));
        assert!(should_fallback_hard_link(&io::Error::from(
            io::ErrorKind::PermissionDenied
        )));
        assert!(should_fallback_hard_link(&io::Error::from(
            io::ErrorKind::CrossesDevices
        )));
        assert!(!should_fallback_hard_link(&io::Error::from(
            io::ErrorKind::AlreadyExists
        )));

        fs::remove_dir_all(root).unwrap();
    }
}
