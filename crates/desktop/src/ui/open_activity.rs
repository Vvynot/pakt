//! The same activity and cancellation target in the empty workspace and footer.
use super::{workbench_bar as bar, *};
use crate::theme::metrics::Size;
use egui::{Label, RichText, Ui};
use protocol_analyzer_paged_history::import::{ImportControl, ImportPhase};

#[derive(Default)]
pub(super) struct Opening {
    pub progress: Arc<ImportControl>,
    name: String,
}

impl Opening {
    /// Only explicit QA scenarios may capture an in-progress import.
    /// Normal screenshot checks must still wait for the complete query.
    #[cfg(feature = "qa-resident")]
    pub fn sample_phase(&self, scenario: &str) -> Option<bool> {
        match scenario {
            "read-paged" | "replace-paged" => Some(matches!(
                self.progress.phase(),
                ImportPhase::Reading { bytes, total, .. } if total > 0 && bytes > total / 4
            )),
            "index-paged" => Some(self.progress.phase() == ImportPhase::Addresses),
            _ => None,
        }
    }

    pub fn new(name: String) -> Self {
        Self {
            name,
            ..Self::default()
        }
    }

    /// Only used after the window is closing. Esc and the cancel button never
    /// wait for SQLite to finish its current external sort or WAL rollback.
    pub fn cancel_for_exit(&self) -> Duration {
        self.progress.cancel();
        shutdown_grace(self.progress.phase())
    }

    pub fn show(&self, ui: &mut Ui, footer: bool) {
        // Index building does not need a spinning 60 Hz workspace. The worker
        // also wakes the UI immediately when its reply is ready.
        ui.ctx().request_repaint_after(Duration::from_millis(150));
        let lang = crate::i18n::current(ui.ctx());
        let cancelled = self.progress.is_cancelled();
        let activity = activity_localized(lang, self.progress.phase(), cancelled);
        if !footer {
            ui.add(Label::new(RichText::new(&self.name).color(theme::INK).size(21.)).truncate())
                .on_hover_text(&self.name);
            ui.add_space(16.);
        }
        let cancel_label = crate::i18n::t(lang, "Cancel", "取消");
        let end = bar::action_width(ui, cancel_label);
        let mut row = bar::CompactBar::sized(ui, "open-progress", end, Size::Compact);
        let zone = &mut row.leading;
        zone.spacing_mut().item_spacing.x = bar::GAP;
        let meter = bar::text_width(zone, "<0.1%").max(bar::text_width(zone, "99.9%")) + bar::TIGHT;
        if footer && zone.available_width() > meter + 240. {
            let name_width = bar::text_width(zone, &self.name).min(zone.available_width() * 0.4);
            bar::caption_slot(zone, name_width, &self.name, false).on_hover_text(&self.name);
        }
        let main_width = (zone.available_width() - meter - bar::GAP).max(0.);
        bar::caption_slot(zone, main_width, &activity.label, false)
            .on_hover_text(format!("{}\n{}", self.name, activity.label));
        bar::caption_slot(zone, meter, &activity.readout, true);
        if bar::action(&mut row.trailing, cancel_label, !cancelled)
            .on_hover_text(crate::i18n::t(lang, "Cancel opening  Esc", "取消打开  Esc"))
            .clicked()
        {
            self.progress.cancel();
            ui.ctx().request_repaint();
        }
        if let Some(fraction) = activity.fraction {
            let span = row.leading.max_rect();
            let line = Rect::from_min_max(egui::pos2(span.left(), span.bottom() - 2.), span.max);
            let painter = row.leading.painter();
            painter.rect_filled(line, 1., theme::HAIRLINE);
            if fraction > 0. {
                let fill = Rect::from_min_size(line.min, Vec2::new(line.width() * fraction, 2.));
                painter.rect_filled(fill, 1., theme::ACCENT);
            }
        }
    }
}

#[derive(Default)]
struct Activity {
    label: String,
    readout: String,
    fraction: Option<f32>,
}

fn shutdown_grace(phase: ImportPhase) -> Duration {
    match phase {
        // No worker can publish an interrupted build. A timeout leaves the
        // private staging area to the next owner of the cache lock.
        ImportPhase::Addresses
        | ImportPhase::Time
        | ImportPhase::Protocol
        | ImportPhase::Verifying => Duration::from_millis(2500),
        _ => Duration::from_millis(500),
    }
}

#[cfg(test)]
fn activity(phase: ImportPhase, cancelled: bool) -> Activity {
    activity_localized(crate::i18n::Language::ZhCn, phase, cancelled)
}

fn activity_localized(
    lang: crate::i18n::Language,
    phase: ImportPhase,
    cancelled: bool,
) -> Activity {
    use ImportPhase::*;
    if cancelled {
        return Activity {
            label: crate::i18n::t(lang, "Cancelling…", "正在取消…").into(),
            ..Activity::default()
        };
    }
    let measured = |label: String, bytes: u64, total: u64| {
        if total == 0 {
            return Activity {
                label,
                ..Activity::default()
            };
        }
        let bytes = bytes.min(total);
        let tenths = u128::from(bytes) * 1000 / u128::from(total);
        let readout = match tenths {
            0 if bytes > 0 => "<0.1%".into(),
            n if n % 10 == 0 => format!("{}%", n / 10),
            n => format!("{}.{}%", n / 10, n % 10),
        };
        Activity {
            label,
            readout,
            fraction: Some((bytes as f64 / total as f64) as f32),
        }
    };
    let (stage, readout) = match phase {
        Preparing => (crate::i18n::t(lang, "Opening recording…", "正在打开录制…"), ""),
        WaitingForCache => (
            crate::i18n::t(
                lang,
                "Waiting for another file to finish indexing…",
                "正在等待其他文件完成索引…",
            ),
            "",
        ),
        Copying { bytes, total } => {
            return measured(
                crate::i18n::t(lang, "Copying recording", "正在复制录制").into(),
                bytes,
                total,
            )
        }
        Reading {
            frames,
            bytes,
            total,
        } => {
            let label = if lang.is_en() {
                format!("Read {} frames", theme::grouped_u64(frames))
            } else {
                format!("已读 {} 帧", theme::grouped_u64(frames))
            };
            return measured(label, bytes, total);
        }
        Addresses => (
            crate::i18n::t(lang, "Building address index", "正在整理地址索引"),
            "1/3",
        ),
        Time => (
            crate::i18n::t(lang, "Building time index", "正在整理时间索引"),
            "2/3",
        ),
        Protocol => (
            crate::i18n::t(lang, "Building protocol index", "正在整理协议索引"),
            "3/3",
        ),
        Verifying => (
            crate::i18n::t(lang, "Verifying recording…", "正在核对录制…"),
            "",
        ),
    };
    Activity {
        label: stage.into(),
        readout: readout.into(),
        fraction: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shutdown_cancels_first_and_allows_only_sealing_a_longer_cleanup() {
        let open = Opening::default();
        let early = open.cancel_for_exit();
        assert!(open.progress.is_cancelled());
        assert_eq!(early, Duration::from_millis(500));
        assert_eq!(shutdown_grace(ImportPhase::WaitingForCache), early);
        for phase in [
            ImportPhase::Addresses,
            ImportPhase::Time,
            ImportPhase::Protocol,
            ImportPhase::Verifying,
        ] {
            let grace = shutdown_grace(phase);
            assert!(grace > early && grace <= Duration::from_secs(3));
        }
    }

    #[test]
    fn file_progress_is_local_to_a_step_and_zero_length_is_unknown() {
        let sample = ImportPhase::Reading {
            frames: 1_048_576,
            bytes: 500,
            total: 2000,
        };
        let reading = activity(sample, false);
        assert!(reading.label.contains("1,048,576"));
        assert_eq!(reading.readout, "25%");
        assert_eq!(reading.fraction, Some(0.25));
        assert_eq!(
            activity(ImportPhase::Copying { bytes: 0, total: 0 }, false).fraction,
            None
        );
        assert_eq!(activity(ImportPhase::Addresses, false).fraction, None);
        assert_eq!(activity(ImportPhase::Addresses, false).readout, "1/3");
        assert_eq!(activity(sample, true).fraction, None);
    }

    #[test]
    fn first_batch_is_visible_and_rounding_never_predicts_completion() {
        let report = |bytes, total| {
            activity(
                ImportPhase::Reading {
                    frames: 16384,
                    bytes,
                    total,
                },
                false,
            )
            .readout
        };
        assert_eq!(report(0, 10), "0%");
        assert_eq!(report(1, u64::MAX), "<0.1%");
        assert_eq!(report(16384, 2000000), "0.8%");
        assert_eq!(report(u64::MAX - 1, u64::MAX), "99.9%");
        assert_eq!(report(u64::MAX, u64::MAX), "100%");
    }
}
