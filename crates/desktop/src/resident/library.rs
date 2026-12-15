//! A PKTAP stream already contains the original bytes and timestamps. In a
//! managed library keep it once and treat its range database as a disposable
//! cache. Old managed BPF and indexed captures keep their existing format.
use crate::{
    local_viewport::{ActiveRecording, ActiveWindow},
    recording_library::{self as library, auto},
    recording_marks,
    recording_staging::{
        new_private_file, ManagedCaptureKind, RecordingStorageConfig, ReservedCapture,
    },
    recording_storage_preferences as preferences,
};
#[cfg(test)]
use std::fs;
use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
};

#[derive(Clone)]
pub(super) struct Target {
    pub reservation: ReservedCapture,
    settings: RecordingStorageConfig,
}

impl Target {
    pub(super) fn create(selected: &Path) -> Result<Self, String> {
        let preferences = preferences::application_path()
            .and_then(|p| preferences::load(&p))
            .map_err(|e| format!("无法读取录制设置。{e}"))?;
        let settings = preferences
            .filter(|config| config.selected_parent == selected)
            .ok_or("录制位置已更改，请重新打开设置确认。")?;
        Self::reserve(settings).map_err(|e| format!("无法使用选定的录制目录。{e}"))
    }

    pub(super) fn reserve(settings: RecordingStorageConfig) -> io::Result<Self> {
        let reservation = settings.reserve(ManagedCaptureKind::Pktap)?;
        Ok(Self {
            reservation,
            settings,
        })
    }

    pub(super) fn recovery_root(&self) -> PathBuf {
        self.settings
            .selected_parent
            .join("Protocol Analyzer Recovery")
    }

    /// Invoked only after a complete terminal prefix. Incomplete, unknown,
    /// marked or still-open records never become reclaimable here.
    pub(super) fn publish(
        &self,
        recording: &ActiveRecording,
        window: &ActiveWindow,
        marks: &[u64],
        protect: bool,
        kernel_dropped: Option<u64>,
    ) -> Result<(PathBuf, Option<String>), String> {
        let r = &self.reservation;
        let path = &r.capture_pcapng;
        let publish = || -> io::Result<()> {
            if !window.prefix.is_finished()
                || recording.location().map_err(io::Error::other)?.original != *path
            {
                return Err(io::Error::other("原始录制尚未完整封存"));
            }
            if r.directory.join(library::RECORD_MARKER).try_exists()? {
                ReservedCapture::validate_sealed_directory(&r.directory)?;
            } else {
                r.validate_active()?;
            }
            let raw = File::open(path)?;
            let metadata = raw.metadata()?;
            if metadata.len() != window.prefix.bytes()
                || !window.prefix.identifies(&raw).map_err(io::Error::other)?
            {
                return Err(io::Error::other("原始录制内容已变化"));
            }
            raw.sync_all()?;
            let companion = r.directory.join("markers.json");
            if !companion.try_exists()? {
                recording_marks::write_managed(
                    path,
                    &metadata,
                    &r.id,
                    window.prefix.frames(),
                    marks,
                    kernel_dropped,
                )?;
            } else if recording_marks::managed_frames(&r.directory, &r.id, true)?.0
                != window.prefix.frames()
                || recording_marks::open(path)
                    != (recording_marks::Annotations {
                        markers_ns: marks.to_vec(),
                        kernel_dropped,
                    })
            {
                return Err(io::Error::other("已有标记文件无法验证"));
            }
            let keep = r.directory.join(library::KEEP_MARKER);
            if (protect || !marks.is_empty()) && !keep.try_exists()? {
                new_private_file(&keep, &library::keep_marker(&r.id)?)?;
            }
            let seal = r.directory.join(library::RECORD_MARKER);
            if !seal.try_exists()? {
                new_private_file(
                    &seal,
                    &library::sealed_marker(&r.id, super::now_ns() / 1_000_000_000)?,
                )?;
            }
            ReservedCapture::validate_sealed_directory(&r.directory)?;
            let handle = File::open(&r.directory)?;
            handle.sync_all()?;
            r.finish_published()?;
            Ok(())
        };
        publish().map_err(|e| format!("未能封存，原始录制仍在 {}。{e}", path.display()))?;
        // Changing or disabling retention during a session cannot authorize
        // a new deletion. An explicit rule is required at both ends.
        let status = if self.settings.automatic_retention {
            self.run_retention()
                .err()
                .map(|e| format!("已保存录制，自动清理暂停。{e}"))
        } else {
            None
        };
        Ok((path.clone(), status))
    }

    fn run_retention(&self) -> io::Result<()> {
        let s = &self.settings;
        let applied = preferences::load(&preferences::application_path()?)?;
        if !applied.is_some_and(|p| {
            p.automatic_retention
                && p.selected_parent == s.selected_parent
                && p.retention == s.retention
        }) {
            return Ok(());
        }
        let guard = auto::LibraryMutationGuard::try_acquire(&s.selected_parent)?;
        let policy = auto::AutoPolicy {
            automatic: auto::AutomaticRetention::AfterSuccessfulSeal,
            retain_seconds: s.retention.retain_days.map(|v| u64::from(v.get()) * 86_400),
            max_recognized_bytes: s.retention.max_bytes.map(|v| v.get()),
            max_records: 16,
        };
        let receipt = crate::source::ManagedSealReceipt {
            path: self.reservation.directory.clone(),
            #[cfg(test)]
            authoritative_capture: true,
            #[cfg(test)]
            reconstructed_input_bytes: 0,
            #[cfg(test)]
            capture_bytes: fs::metadata(&self.reservation.capture_pcapng)?.len(),
        };
        let report =
            auto::run_after_seal(&guard, policy, super::now_ns() / 1_000_000_000, &receipt)?;
        if let Some(e) = report.stopped_error {
            return Err(io::Error::other(e));
        }
        if report.incomplete.is_some() {
            return Err(io::Error::other("部分录制尚未完成清理"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_viewport::Recording;
    use crate::source::background_save_tests::TestDirectory;
    use protocol_analyzer_core::{FileCaptureStream, SourceMetadata};
    use std::{io::Write, sync::Arc};

    fn fixture(parent: &Path) -> (Target, Arc<ActiveRecording>, ActiveWindow) {
        let original = include_bytes!("../../../../fixtures/coursework_attribution.pcapng");
        let settings = RecordingStorageConfig {
            selected_parent: parent.to_owned(),
            retention: Default::default(),
            automatic_retention: false,
        };
        let target = Target::reserve(settings).unwrap();
        let (guard, mut writer) =
            crate::platform::pktap::managed_recording(&target.reservation).unwrap();
        writer.write_all(original).unwrap();
        let summary = crate::resident::Snapshot {
            session: target.reservation.id.clone(),
            interface: "lo0".into(),
            ..Default::default()
        };
        let meta = SourceMetadata {
            backend: "fixture".into(),
            interface: Some("lo0".into()),
            clock: None,
        };
        let (owner, mut index) =
            ActiveRecording::prepare(guard, writer, summary.id(), meta).unwrap();
        let mut stream = FileCaptureStream::new(std::io::Cursor::new(original.as_slice())).unwrap();
        let mut batch = Vec::new();
        while let Some(f) = stream.next_frame().unwrap() {
            batch.push(f);
        }
        index.commit(batch).unwrap();
        let window = ActiveWindow::new(index.finish(&stream.metadata().unwrap()).unwrap()).unwrap();
        (target, owner, window)
    }

    #[test]
    fn one_original_survives_shutdown_and_reopens_with_marks_and_no_spool_copy() {
        let temp = TestDirectory::new();
        let (target, owner, window) = fixture(&temp.0);
        let (attached, _) =
            ActiveRecording::rejoin(&owner.location().unwrap(), owner.source.clone()).unwrap();
        let (raw, status) = target
            .publish(&owner, &window, &[25, 50], false, Some(123))
            .unwrap();
        assert!(status.is_none());
        let (second, _) =
            ActiveRecording::rejoin(&owner.location().unwrap(), owner.source.clone()).unwrap();
        drop((attached, second, window, owner));
        let row = library::inventory(&temp.0).unwrap().records.pop().unwrap();
        assert!(row.kept && !row.release_eligible && row.authoritative_capture);
        assert_eq!(row.frames, 7);
        assert!(!row.directory.join("frames").exists());
        assert!(!row.directory.join("frame-index").exists());
        assert_eq!(
            recording_marks::open(&raw),
            recording_marks::Annotations {
                markers_ns: vec![25, 50],
                kernel_dropped: Some(123)
            }
        );
        assert_eq!(
            fs::read(raw).unwrap(),
            include_bytes!("../../../../fixtures/coursework_attribution.pcapng")
        );
    }

    #[test]
    fn releasing_an_unmarked_managed_file_needs_a_closed_reader_and_a_fresh_review() {
        let temp = TestDirectory::new();
        let (target, owner, window) = fixture(&temp.0);
        let (raw, _) = target.publish(&owner, &window, &[], false, None).unwrap();
        let row = library::inventory(&temp.0).unwrap().records.pop().unwrap();
        assert!(row.release_eligible && !row.kept);
        let review = || library::release::review(&temp.0, &row).unwrap();
        assert!(library::release::release(review()).is_err());
        drop((owner, window));
        let replay = Recording::open_cached(&raw, None).ok().unwrap();
        assert_eq!(replay.frames, 7);
        assert!(library::release::release(review()).is_err());
        drop(replay);
        assert!(matches!(
            library::release::release(review()).unwrap(),
            library::release::ReleaseOutcome::Released { .. }
        ));
        assert!(!raw.exists());
        assert!(library::inventory(&temp.0).unwrap().records.is_empty());
    }

    #[test]
    fn explicit_save_protects_the_managed_original_and_foreign_files_block_cleanup() {
        let temp = TestDirectory::new();
        let (target, owner, window) = fixture(&temp.0);
        target.publish(&owner, &window, &[], true, None).unwrap();
        drop((owner, window));
        let row = library::inventory(&temp.0).unwrap().records.pop().unwrap();
        assert!(row.kept && !row.release_eligible);
        let foreign = row.directory.join("notes.txt");
        fs::write(&foreign, b"notes").unwrap();
        assert_eq!(library::inventory(&temp.0).unwrap().unrecognized_entries, 1);
        assert!(library::release::review(&temp.0, &row).is_err());
        assert_eq!(fs::read(foreign).unwrap(), b"notes");
    }
}
