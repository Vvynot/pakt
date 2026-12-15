//! Store an identity per raw segment, never per packet. A cached answer is
//! unusable once a backing file disappears, shrinks or is substituted. This
//! is an integrity gate for ordinary file movement, not a content hash.
use super::{segment_path, IndexedRecord, Reader, StoreError};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::Path;

struct Segment {
    sequence: u64,
    end: u64,
    #[cfg(unix)]
    identity: (u64, u64),
}

#[derive(Default)]
pub(crate) struct Segments(Vec<Segment>);
impl Segments {
    pub(crate) fn observe(
        &mut self,
        stream: &Reader,
        record: IndexedRecord,
    ) -> Result<(), StoreError> {
        let entry = record.entry;
        let end = entry
            .offset
            .checked_add(16 + u64::from(entry.caplen))
            .ok_or(StoreError::Invalid("invalid record end"))?;
        if let Some(tail) = self.0.last_mut() {
            if entry.segment == tail.sequence {
                if entry.offset < tail.end {
                    return Err(StoreError::Invalid("overlapping segment offsets"));
                }
                tail.end = end;
                return Ok(());
            }
            if entry.segment < tail.sequence {
                return Err(StoreError::Invalid("non-monotone segments"));
            }
        }
        let (number, raw) = stream
            .active
            .as_ref()
            .ok_or(StoreError::Invalid("segment is not open"))?;
        if *number != entry.segment {
            return Err(StoreError::Invalid("unrelated segment"));
        }
        let meta = raw.metadata()?;
        if !meta.is_file() || meta.len() < end {
            return Err(StoreError::Invalid("raw prefix unavailable"));
        }
        self.0.push(Segment {
            sequence: entry.segment,
            end,
            #[cfg(unix)]
            identity: (meta.dev(), meta.ino()),
        });
        Ok(())
    }

    pub(crate) fn check(&self, path: &Path) -> Result<(), StoreError> {
        for pin in &self.0 {
            let m = std::fs::symlink_metadata(segment_path(path, pin.sequence))?;
            if !m.is_file() || m.len() < pin.end {
                return Err(StoreError::Invalid("segment no longer covers recording"));
            }
            #[cfg(unix)]
            if (m.dev(), m.ino()) != pin.identity {
                return Err(StoreError::Invalid("raw segment replaced"));
            }
        }
        Ok(())
    }
}
