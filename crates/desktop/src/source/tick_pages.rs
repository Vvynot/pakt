//! Transient exact-timestamp column for streamed imports. The original file is
//! authoritative; this sidecar is discarded with the private frame spool.
use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Mutex;

use super::recording_index::read_exact_at;

const ROW_BYTES: usize = 16;
const PAGE_ROWS: usize = 256;

struct Reader {
    file: File,
    first: usize,
    rows: usize,
    page: Box<[u8; ROW_BYTES * PAGE_ROWS]>,
}

pub(super) struct TickPageStore {
    reader: Mutex<Reader>,
    count: usize,
}

impl TickPageStore {
    pub(super) fn create(directory: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(directory.join("frame-ticks"))?;
        Ok(Self {
            reader: Mutex::new(Reader {
                file,
                first: 0,
                rows: 0,
                page: Box::new([0; ROW_BYTES * PAGE_ROWS]),
            }),
            count: 0,
        })
    }

    pub(super) fn append(&mut self, ticks: impl Iterator<Item = Option<u64>>) -> io::Result<()> {
        let mut bytes = Vec::new();
        for value in ticks {
            let value = value.unwrap_or_default();
            bytes.extend_from_slice(&value.to_le_bytes());
            bytes.extend_from_slice(&(!value).to_le_bytes());
        }
        let original = self
            .count
            .checked_mul(ROW_BYTES)
            .ok_or_else(|| io::Error::other("timestamp store offset overflow"))?;
        let new_count = self
            .count
            .checked_add(bytes.len() / ROW_BYTES)
            .ok_or_else(|| io::Error::other("timestamp store count overflow"))?;
        let reader = self
            .reader
            .get_mut()
            .map_err(|_| io::Error::other("timestamp store lock poisoned"))?;
        let result = (|| {
            reader.file.seek(SeekFrom::Start(original as u64))?;
            reader.file.write_all(&bytes)
        })();
        if let Err(error) = result {
            return match reader.file.set_len(original as u64) {
                Ok(()) => Err(error),
                Err(rollback) => Err(io::Error::other(format!(
                    "{error}; timestamp rollback failed: {rollback}"
                ))),
            };
        }
        reader.rows = 0;
        self.count = new_count;
        Ok(())
    }

    pub(super) fn get(&self, id: usize) -> io::Result<u64> {
        if id >= self.count {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "timestamp index out of range",
            ));
        }
        let mut reader = self
            .reader
            .lock()
            .map_err(|_| io::Error::other("timestamp store lock poisoned"))?;
        if id < reader.first || id - reader.first >= reader.rows {
            let first = id / PAGE_ROWS * PAGE_ROWS;
            let rows = PAGE_ROWS.min(self.count - first);
            reader.rows = 0;
            let Reader { file, page, .. } = &mut *reader;
            read_exact_at(
                file,
                &mut page[..rows * ROW_BYTES],
                (first * ROW_BYTES) as u64,
            )?;
            reader.first = first;
            reader.rows = rows;
        }
        let offset = (id - reader.first) * ROW_BYTES;
        let value = u64::from_le_bytes(reader.page[offset..offset + 8].try_into().unwrap());
        let inverse = u64::from_le_bytes(reader.page[offset + 8..offset + 16].try_into().unwrap());
        if inverse != !value {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "timestamp store row checksum mismatch",
            ));
        }
        Ok(value)
    }
}
