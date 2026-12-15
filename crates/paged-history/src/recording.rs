use crate::{
    platform,
    sqlite::{Result, Row, Value},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, Metadata},
    io::{self, Read},
    path::{Path, PathBuf},
};

pub const CANONICAL_SEGMENT: i64 = 0;
pub const RECORDING_FILE: &str = "recording";
const RECORDING_CHANGED: &str = "canonical recording differs from the committed source segment";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Identity {
    dev: u64,
    inode: u64,
    len: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl Identity {
    pub fn of(file: &File) -> Result<Self> {
        Self::from_metadata(&file.metadata()?)
    }

    fn from_metadata(metadata: &Metadata) -> Result<Self> {
        if !metadata.is_file() {
            return Err("source segment is not a regular file".into());
        }
        let (dev, inode, len, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec) =
            platform::metadata_identity(metadata);
        Ok(Self {
            dev,
            inode,
            len,
            modified: (mtime_sec, mtime_nsec),
            changed: (ctime_sec, ctime_nsec),
        })
    }

    pub fn read(row: &Row<'_>) -> Result<Self> {
        Ok(Self {
            dev: row.int(0)? as u64,
            inode: row.int(1)? as u64,
            len: u64::try_from(row.int(2)?)?,
            modified: (row.int(3)?, row.int(4)?),
            changed: (row.int(5)?, row.int(6)?),
        })
    }

    pub fn values(self) -> Result<[Value<'static>; 7]> {
        Ok([
            Value::Int(self.dev as i64),
            Value::Int(self.inode as i64),
            Value::Int(i64::try_from(self.len)?),
            Value::Int(self.modified.0),
            Value::Int(self.modified.1),
            Value::Int(self.changed.0),
            Value::Int(self.changed.1),
        ])
    }

    pub fn len(self) -> u64 {
        self.len
    }

    pub fn is_empty(self) -> bool {
        self.len == 0
    }
}

pub(crate) struct ReaderLease(File);

impl ReaderLease {
    pub(crate) fn new(file: File) -> Self {
        Self(file)
    }
}

impl Drop for ReaderLease {
    fn drop(&mut self) {
        let _ = platform::unlock(&self.0);
    }
}

pub struct Recording {
    file: File,
    path: PathBuf,
    identity: Identity,
}

impl Recording {
    /// Stream an immutable private copy of the original container or the
    /// validated delivered prefix. The index stores locators to this file.
    pub fn copy(
        directory: &Path,
        input: &mut File,
        identity: Identity,
        length: u64,
    ) -> Result<Self> {
        Self::copy_with_progress(directory, input, identity, length, &Default::default())
    }

    pub(crate) fn copy_with_progress(
        directory: &Path,
        input: &mut File,
        identity: Identity,
        length: u64,
        progress: &crate::import::ImportControl,
    ) -> Result<Self> {
        if Identity::of(input)? != identity || length > identity.len {
            return Err("source changed before it could be copied".into());
        }
        let path = directory.join(RECORDING_FILE);
        let mut output = platform::open_private_create_new(&path)?;
        let mut copied = 0;
        while copied < length {
            progress.update(crate::import::ImportPhase::Copying { bytes: copied, total: length })?;
            let chunk = (length - copied).min(8 * 1024 * 1024);
            let read = io::copy(&mut (&mut *input).take(chunk), &mut output)?;
            copied += read;
            if read != chunk {
                break;
            }
        }
        if copied != length || Identity::of(input)? != identity {
            return Err("source changed while it was being copied".into());
        }
        platform::set_readonly_file(&path)?;
        output.sync_all()?;
        let identity = Identity::of(&output)?;
        drop(output);
        platform::sync_dir(directory)?;
        Self::open(directory, identity)
    }

    pub fn open(directory: &Path, identity: Identity) -> Result<Self> {
        let path = directory.join(RECORDING_FILE);
        let file = File::open(&path)?;
        let recording = Self {
            file,
            path,
            identity,
        };
        recording.validate()?;
        Ok(recording)
    }

    pub fn identity(&self) -> Identity {
        self.identity
    }

    pub fn validate(&self) -> Result<()> {
        let path_metadata = fs::symlink_metadata(&self.path)
            .map_err(|error| format!("{RECORDING_CHANGED}: {error}"))?;
        if platform::verify_sealed_recording_permissions(&path_metadata).is_err()
            || Identity::from_metadata(&path_metadata)? != self.identity
            || Identity::of(&self.file)? != self.identity
        {
            return Err(RECORDING_CHANGED.into());
        }
        Ok(())
    }

    pub fn stream_handle(&self) -> Result<File> {
        self.validate()?;
        let file = File::open(&self.path)?;
        if Identity::of(&file)? != self.identity {
            return Err(RECORDING_CHANGED.into());
        }
        Ok(file)
    }

    pub fn read_at(&self, offset: u64, count: usize) -> Result<Vec<u8>> {
        self.validate()?;
        let end = offset
            .checked_add(u64::try_from(count)?)
            .ok_or("frame locator offset overflow")?;
        if end > self.identity.len {
            return Err("frame locator exceeds the committed source segment".into());
        }
        let mut bytes = vec![0; count];
        platform::read_exact_at(&self.file, &mut bytes, offset)?;
        // Do not expose bytes read across a concurrent source mutation.
        self.validate()?;
        Ok(bytes)
    }
}
