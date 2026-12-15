//! Local recording storage settings UI.
//! Storage work is delegated through intents and background inventory jobs.
use super::recording_staging::{RecordingStorageConfig, RetentionPolicy};
use eframe::egui;
use std::{
    num::{NonZeroU32, NonZeroU64},
    path::PathBuf,
    sync::mpsc::{self, Receiver},
};

const BYTES_PER_GB: f64 = 1_000_000_000.0;
const MAX_VISIBLE_RECORDINGS: usize = 12;

#[derive(Clone, Debug)]
pub(super) struct ManagedRecordingRow {
    /// Exact backend inventory snapshot. Never reconstructed from displayed labels.
    pub record: crate::recording_library::SealedRecord,
    pub closed_local: String,
    pub frames: u64,
    pub bytes: u64,
}

#[derive(Clone, Debug, Default)]
pub(super) struct RecordingStorageDraft {
    /// None means use the existing temporary recording workflow.
    pub enabled: bool,
    pub selected_parent: Option<PathBuf>,
    pub retain_days_enabled: bool,
    pub retain_days_text: String,
    pub max_bytes_enabled: bool,
    pub max_gb_text: String,
    pub automatic_retention: bool,
    pub automatic_confirmation_pending: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct RecordingStorageStatus {
    /// Config path used to produce this inventory snapshot.
    pub source_parent: Option<PathBuf>,
    /// Recognized managed-record bytes; absent means not queried.
    pub recognized_bytes: Option<u64>,
    /// False means the inventory cannot claim complete directory usage.
    pub total_usage_known: bool,
    /// Formatted by the caller to avoid exposing internal timestamp formats.
    pub earliest_available_label: Option<String>,
    pub note: Option<String>,
    /// Most recently completed, fully recognized records, newest first.
    pub recordings: Vec<ManagedRecordingRow>,
    pub hidden_recording_count: usize,
}

#[derive(Clone, Debug, Default)]
pub(super) struct ReclaimPreviewSummary {
    pub candidate_count: usize,
    pub candidate_bytes: u64,
    pub oldest_before_label: Option<String>,
    pub oldest_after_label: Option<String>,
    pub completeness_note: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct RecordingStorageCapabilities {
    /// False until a read-only preview API is wired. In that state no preview
    /// button or pretend result is shown.
    pub preview_available: bool,
}

pub(super) type InspectionReceiver =
    Receiver<Result<(RecordingStorageStatus, Option<ReclaimPreviewSummary>), String>>;
pub(super) type ReleaseReviewReceiver =
    Receiver<Result<crate::recording_library::release::ReviewedRecord, String>>;
pub(super) type ReleaseExecutionReceiver =
    Receiver<Result<crate::recording_library::release::ReleaseOutcome, String>>;
pub(super) type KeepUpdateReceiver = Receiver<Result<(), String>>;

/// Inventory and advisory planning can touch many historical files, so it
/// always runs away from the egui update thread.
pub(super) fn inspect_async(
    ctx: egui::Context,
    config: RecordingStorageConfig,
    include_preview: bool,
) -> InspectionReceiver {
    let lang = crate::i18n::current(&ctx);
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let result = (|| {
            let inventory = crate::recording_library::inventory(&config.selected_parent)
                .map_err(|error| error.to_string())?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|error| error.to_string())?
                .as_secs();
            let oldest = inventory
                .records
                .first()
                .map(|record| age_label(lang, now, record.closed_unix_seconds));
            let status = RecordingStorageStatus {
                source_parent: Some(config.selected_parent.clone()),
                recognized_bytes: Some(inventory.recognized_bytes),
                total_usage_known: inventory.unrecognized_entries == 0,
                earliest_available_label: oldest,
                note: (inventory.unrecognized_entries > 0).then(|| {
                    if lang.is_en() {
                        format!(
                            "{} unrecognized items were excluded from the usage above.",
                            inventory.unrecognized_entries
                        )
                    } else {
                        format!(
                            "有 {} 项内容无法识别，未计入上述用量。",
                            inventory.unrecognized_entries
                        )
                    }
                }),
                recordings: inventory
                    .records
                    .iter()
                    .rev()
                    .take(MAX_VISIBLE_RECORDINGS)
                    .map(|record| {
                        let timestamp_ns = i128::from(record.closed_unix_seconds) * 1_000_000_000;
                        ManagedRecordingRow {
                            record: record.clone(),
                            closed_local: crate::capture_clock::format_local(
                                Some(timestamp_ns),
                                0,
                                true,
                            )
                            .unwrap_or_else(|| {
                                crate::i18n::t(lang, "Local time unavailable", "本地时间不可用")
                                    .into()
                            }),
                            frames: record.frames,
                            bytes: record.bytes,
                        }
                    })
                    .collect(),
                hidden_recording_count: inventory
                    .records
                    .len()
                    .saturating_sub(MAX_VISIBLE_RECORDINGS),
            };
            let preview = if include_preview {
                let retain_seconds = config
                    .retention
                    .retain_days
                    .map(|days| u64::from(days.get()).saturating_mul(86_400));
                let plan = crate::recording_library::plan_reclaim(
                    &inventory,
                    crate::recording_library::RetentionPolicy {
                        retain_seconds,
                        max_recognized_bytes: config.retention.max_bytes.map(|bytes| bytes.get()),
                    },
                    now,
                    &std::collections::BTreeSet::new(),
                );
                let candidate_ids: std::collections::BTreeSet<&str> = plan
                    .candidates
                    .iter()
                    .map(|candidate| candidate.id.as_str())
                    .collect();
                let oldest_after = inventory
                    .records
                    .iter()
                    .find(|record| !candidate_ids.contains(record.id.as_str()))
                    .map(|record| age_label(lang, now, record.closed_unix_seconds));
                let candidate_bytes = plan
                    .candidates
                    .iter()
                    .fold(0u64, |sum, item| sum.saturating_add(item.bytes));
                Some(ReclaimPreviewSummary {
                    candidate_count: plan.candidates.len(),
                    candidate_bytes,
                    oldest_before_label: status.earliest_available_label.clone(),
                    oldest_after_label: oldest_after,
                    completeness_note: Some(
                        crate::i18n::t(
                            lang,
                            "Estimated from recognized completed recordings only; active locks are not wired yet.",
                            "仅根据已识别的已完成记录计算；使用锁尚未接入。",
                        )
                        .into(),
                    ),
                })
            } else {
                None
            };
            Ok((status, preview))
        })();
        let _ = tx.send(result);
        ctx.request_repaint();
    });
    rx
}

fn age_label(lang: crate::i18n::Language, now: u64, timestamp: u64) -> String {
    let days = now.saturating_sub(timestamp) / 86_400;
    if days == 0 {
        crate::i18n::t(lang, "< 1 day ago", "不到 1 天前").into()
    } else if lang.is_en() {
        format!("{days}d ago")
    } else {
        format!("{days} 天前")
    }
}

#[derive(Clone, Debug)]
pub(super) enum RecordingStorageIntent {
    ChooseParent,
    ClearParent,
    Apply(Option<RecordingStorageConfig>),
    ConfirmAutomaticRetention,
    CancelAutomaticRetention,
    Preview,
    /// Open only a fully inventoried, sealed record. The backend identity and
    /// path are carried to the controller; neither is displayed in the UI.
    Open {
        id: String,
        directory: PathBuf,
    },
    ReviewRelease(crate::recording_library::SealedRecord),
    SetKept {
        parent: PathBuf,
        record: crate::recording_library::SealedRecord,
        desired: bool,
    },
    ConfirmRelease,
    CancelRelease,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum InputError {
    DaysMustBePositiveInteger,
    GigabytesMustBePositiveFiniteNumber,
    GigabytesOutOfRange,
    GigabytesBelowByteResolution,
    ParentRequired,
    AutomaticNeedsRule,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeepRowAction {
    Keep,
    Unkeep,
    Repair,
    None,
}

fn keep_row_action(record: &crate::recording_library::SealedRecord) -> KeepRowAction {
    if record.keep_needs_attention {
        KeepRowAction::Repair
    } else if record.kept {
        KeepRowAction::Unkeep
    } else if record.release_eligible {
        KeepRowAction::Keep
    } else {
        KeepRowAction::None
    }
}

fn release_row_enabled(
    record: &crate::recording_library::SealedRecord,
    snapshot_current: bool,
    controls_locked: bool,
) -> bool {
    snapshot_current
        && !controls_locked
        && record.release_eligible
        && !record.kept
        && !record.keep_needs_attention
}

pub(super) fn current_inventory_contains_record(
    applied: Option<&RecordingStorageConfig>,
    status: Option<&RecordingStorageStatus>,
    parent: &std::path::Path,
    record: &crate::recording_library::SealedRecord,
) -> bool {
    applied.is_some_and(|config| config.selected_parent == parent)
        && status.is_some_and(|status| {
            status.source_parent.as_deref() == Some(parent)
                && status.recordings.iter().any(|row| row.record == *record)
        })
}

impl RecordingStorageDraft {
    /// Build an explicit configuration only after validating all enabled
    /// optional bounds. Unchecked/blank values never become invented defaults.
    pub(super) fn configuration(&self) -> Result<Option<RecordingStorageConfig>, InputError> {
        if !self.enabled {
            return Ok(None);
        }
        let selected_parent = self
            .selected_parent
            .clone()
            .ok_or(InputError::ParentRequired)?;
        let retain_days = if self.retain_days_enabled {
            let days = self
                .retain_days_text
                .trim()
                .parse::<u32>()
                .ok()
                .and_then(NonZeroU32::new)
                .ok_or(InputError::DaysMustBePositiveInteger)?;
            Some(days)
        } else {
            None
        };
        let max_bytes = if self.max_bytes_enabled {
            Some(parse_max_bytes_gb(&self.max_gb_text)?)
        } else {
            None
        };
        if self.automatic_retention && retain_days.is_none() && max_bytes.is_none() {
            return Err(InputError::AutomaticNeedsRule);
        }
        Ok(Some(RecordingStorageConfig {
            selected_parent,
            retention: RetentionPolicy {
                retain_days,
                max_bytes,
            },
            automatic_retention: self.automatic_retention,
        }))
    }
}

fn parse_max_bytes_gb(value: &str) -> Result<NonZeroU64, InputError> {
    let gigabytes = value
        .trim()
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite() && *value > 0.0)
        .ok_or(InputError::GigabytesMustBePositiveFiniteNumber)?;
    let bytes = gigabytes * BYTES_PER_GB;
    // Reject values that round at or beyond u64::MAX as f64 (2^64).
    if !bytes.is_finite() || bytes >= u64::MAX as f64 {
        return Err(InputError::GigabytesOutOfRange);
    }
    NonZeroU64::new(bytes.round() as u64).ok_or(InputError::GigabytesBelowByteResolution)
}

fn row_divider(ui: &mut egui::Ui) {
    ui.add_space(4.0);
    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width().max(1.0), 1.0),
        egui::Sense::hover(),
    );
    if ui.is_rect_visible(rect) {
        ui.painter().hline(
            rect.x_range(),
            rect.center().y,
            egui::Stroke::new(1.0_f32, crate::theme::SUBTLE_BORDER),
        );
    }
    ui.add_space(4.0);
}

fn callout_frame(fill: egui::Color32, border: egui::Color32) -> egui::Frame {
    egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0_f32, border))
        .corner_radius(8.0)
        .inner_margin(egui::Margin::symmetric(10, 6))
}

fn status_badge(
    ui: &mut egui::Ui,
    label: &str,
    fg: egui::Color32,
    fill: egui::Color32,
    border: egui::Color32,
) {
    egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0_f32, border))
        .corner_radius(8.0)
        .inner_margin(egui::Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new(label)
                    .size(crate::theme::CAPTION_TEXT_SIZE - 1.0)
                    .color(fg),
            );
        });
}

/// Render the storage section and emit at most one intent. Folder picking,
/// configuration persistence, preview IO and capture changes belong to caller.
pub(super) fn show_recording_storage(
    ui: &mut egui::Ui,
    draft: &mut RecordingStorageDraft,
    status: Option<&RecordingStorageStatus>,
    preview: Option<&ReclaimPreviewSummary>,
    capabilities: &RecordingStorageCapabilities,
    capture_busy: bool,
    release_busy: bool,
    pending_release: Option<&crate::recording_library::release::ReviewedRecord>,
    release_notice: Option<&str>,
    release_allowed: bool,
    keep_busy_record: Option<&str>,
    has_saved_location_or_error: bool,
) -> Option<RecordingStorageIntent> {
    let ctx = ui.ctx().clone();
    let lang = crate::i18n::current(&ctx);
    let mut intent = None;
    let controls_locked = capture_busy
        || release_busy
        || pending_release.is_some()
        || draft.automatic_confirmation_pending;
    if let Some(notice) = release_notice {
        callout_frame(crate::theme::BANNER_BG, crate::theme::BANNER_BORDER).show(ui, |ui| {
            ui.set_width(ui.available_width().max(1.0));
            ui.add(
                egui::Label::new(
                    egui::RichText::new(notice)
                        .size(crate::theme::CAPTION_TEXT_SIZE)
                        .color(crate::theme::ACCENT_STRONG),
                )
                .wrap(),
            );
        });
        ui.add_space(4.0);
    }

    crate::theme::surfaces::grouped_card(
        ui,
        Some(crate::i18n::t(lang, "Recording Storage", "录制存储")),
        |ui| {
            crate::theme::setting_row(ui, crate::i18n::t(lang, "Save Mode", "保存方式"), |ui| {
                let save_label = crate::i18n::t(lang, "Save to selected folder", "保存到所选位置");
                let toggle = ui.add_enabled(
                    !controls_locked,
                    egui::Checkbox::new(&mut draft.enabled, save_label),
                );
                toggle.widget_info(|| {
                    egui::WidgetInfo::selected(
                        egui::WidgetType::Checkbox,
                        !controls_locked,
                        draft.enabled,
                        save_label,
                    )
                });
                crate::theme::caption(
                    ui,
                    if draft.enabled {
                        crate::i18n::t(
                            lang,
                            "Applies to future local recordings.",
                            "设置用于之后开始的本机录制。",
                        )
                    } else {
                        crate::i18n::t(lang, "Currently using temporary storage.", "目前使用临时存储。")
                    },
                );
            });
            if draft.enabled {
                row_divider(ui);
                crate::theme::setting_row(
                    ui,
                    crate::i18n::t(lang, "Folder", "保存位置"),
                    |ui| {
                        let has_parent = draft.selected_parent.is_some();
                        let value = draft
                            .selected_parent
                            .as_deref()
                            .map(|path| path.display().to_string())
                            .unwrap_or_else(|| {
                                crate::i18n::t(lang, "Not selected", "尚未选择").to_owned()
                            });
                        let path_response = ui.add(
                            egui::Label::new(egui::RichText::new(&value).color(if has_parent {
                                crate::theme::INK
                            } else {
                                crate::theme::MUTED
                            }))
                            .wrap(),
                        );
                        path_response.widget_info(|| {
                            egui::WidgetInfo::labeled(
                                egui::WidgetType::Label,
                                true,
                                crate::i18n::t(lang, "Recording save folder", "录制保存位置"),
                            )
                        });
                        ui.add_space(2.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                            let choose = ui.add_enabled(
                                !controls_locked,
                                crate::theme::control_button(crate::i18n::t(
                                    lang,
                                    "Choose Folder",
                                    "选择文件夹",
                                )),
                            );
                            choose.widget_info(|| {
                                egui::WidgetInfo::labeled(
                                    egui::WidgetType::Button,
                                    !controls_locked,
                                    crate::i18n::t(
                                        lang,
                                        "Choose recording folder",
                                        "选择录制保存文件夹",
                                    ),
                                )
                            });
                            if choose.clicked() {
                                intent = Some(RecordingStorageIntent::ChooseParent);
                            }
                            if has_parent {
                                let clear = ui.add_enabled(
                                    !controls_locked,
                                    crate::theme::control_button(crate::i18n::t(
                                        lang,
                                        "Clear Folder",
                                        "清除位置",
                                    )),
                                );
                                clear.widget_info(|| {
                                    egui::WidgetInfo::labeled(
                                        egui::WidgetType::Button,
                                        !controls_locked,
                                        crate::i18n::t(
                                            lang,
                                            "Clear recording folder",
                                            "清除录制保存位置",
                                        ),
                                    )
                                });
                                if clear.clicked() {
                                    intent = Some(RecordingStorageIntent::ClearParent);
                                }
                            }
                        });
                    },
                );
                row_divider(ui);
                if let Some(status) = status {
                    if status.recognized_bytes.is_some()
                        || status.earliest_available_label.is_some()
                    {
                        ui.horizontal_wrapped(|ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                            if let Some(used) = status.recognized_bytes {
                                let used_text = if lang.is_en() {
                                    format!("Recognized usage {}", format_bytes(used))
                                } else {
                                    format!("可识别记录已用 {}", format_bytes(used))
                                };
                                ui.label(
                                    egui::RichText::new(used_text)
                                        .size(crate::theme::CAPTION_TEXT_SIZE)
                                        .color(crate::theme::INK),
                                );
                            }
                            if let Some(oldest) = &status.earliest_available_label {
                                if status.recognized_bytes.is_some() {
                                    ui.label(
                                        egui::RichText::new("·")
                                            .size(crate::theme::CAPTION_TEXT_SIZE)
                                            .color(crate::theme::MUTED),
                                    );
                                }
                                let oldest_text = if lang.is_en() {
                                    format!("Oldest available {oldest}")
                                } else {
                                    format!("最早可用记录 {oldest}")
                                };
                                ui.label(
                                    egui::RichText::new(oldest_text)
                                        .size(crate::theme::CAPTION_TEXT_SIZE)
                                        .color(crate::theme::MUTED),
                                );
                            }
                        });
                    }
                    if !status.total_usage_known {
                        let note = if status.recognized_bytes.is_some() {
                            crate::i18n::t(
                                lang,
                                "Some entries are unrecognized; usage above does not reflect the full folder size.",
                                "部分内容无法识别；以上用量不代表该目录全部占用。",
                            )
                        } else {
                            crate::i18n::t(
                                lang,
                                "Unable to verify total folder usage yet.",
                                "尚不能确认该目录的完整占用。",
                            )
                        };
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(note)
                                    .size(crate::theme::CAPTION_TEXT_SIZE)
                                    .color(crate::theme::ALERT),
                            )
                            .wrap(),
                        );
                    }
                    if let Some(note) = &status.note {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(note)
                                    .size(crate::theme::CAPTION_TEXT_SIZE)
                                    .color(crate::theme::MUTED),
                            )
                            .wrap(),
                        );
                    }
                } else {
                    crate::theme::caption(
                        ui,
                        crate::i18n::t(lang, "Storage status not available yet", "尚无可用的存储状态"),
                    );
                }
            }
        },
    );

    if draft.enabled {
        if let Some(status) = status {
            ui.add_space(4.0);
            crate::theme::surfaces::grouped_card(
                ui,
                Some(crate::i18n::t(
                    lang,
                    "Recent Completed Local Recordings",
                    "最近完成的本机录制",
                )),
                |ui| {
                    if status.recordings.is_empty() {
                        crate::theme::caption(
                            ui,
                            crate::i18n::t(
                                lang,
                                "No completed local recordings yet.",
                                "暂无已完成的本机录制。",
                            ),
                        );
                    } else {
                        egui::ScrollArea::vertical()
                            .id_salt("recording-storage-library")
                            .max_height(210.0)
                            .show(ui, |ui| {
                                for (index, record) in status.recordings.iter().enumerate() {
                                    if index > 0 {
                                        row_divider(ui);
                                    }
                                    let row_fill = if record.record.keep_needs_attention {
                                        crate::theme::CANVAS
                                            .lerp_to_gamma(crate::theme::ALERT, 0.06)
                                    } else if record.record.kept {
                                        crate::theme::CANVAS
                                            .lerp_to_gamma(crate::theme::ACTIVE, 0.05)
                                    } else {
                                        egui::Color32::TRANSPARENT
                                    };
                                    egui::Frame::new()
                                        .fill(row_fill)
                                        .stroke(egui::Stroke::NONE)
                                        .corner_radius(8.0)
                                        .inner_margin(egui::Margin::symmetric(6, 5))
                                        .show(ui, |ui| {
                                            ui.set_width(ui.available_width().max(1.0));
                                            ui.horizontal_wrapped(|ui| {
                                                ui.style_mut().wrap_mode =
                                                    Some(egui::TextWrapMode::Extend);
                                                ui.label(
                                                    egui::RichText::new(&record.closed_local)
                                                        .color(crate::theme::INK)
                                                        .strong(),
                                                );
                                                let meta = if lang.is_en() {
                                                    format!(
                                                        "{} frames · {}",
                                                        crate::theme::grouped_u64(record.frames),
                                                        format_bytes(record.bytes),
                                                    )
                                                } else {
                                                    format!(
                                                        "{} 帧 · {}",
                                                        crate::theme::grouped_u64(record.frames),
                                                        format_bytes(record.bytes),
                                                    )
                                                };
                                                ui.label(
                                                    egui::RichText::new(meta)
                                                        .size(crate::theme::CAPTION_TEXT_SIZE)
                                                        .color(crate::theme::MUTED),
                                                );
                                                if keep_busy_record
                                                    == Some(record.record.id.as_str())
                                                {
                                                    status_badge(
                                                        ui,
                                                        crate::i18n::t(
                                                            lang,
                                                            "Updating keep state…",
                                                            "正在更新保留状态…",
                                                        ),
                                                        crate::theme::ACCENT_STRONG,
                                                        crate::theme::SELECTION,
                                                        crate::theme::with_alpha(
                                                            crate::theme::ACCENT,
                                                            64,
                                                        ),
                                                    );
                                                } else if record.record.keep_needs_attention {
                                                    status_badge(
                                                        ui,
                                                        crate::i18n::t(
                                                            lang,
                                                            "Keep state needs repair",
                                                            "保留状态待恢复",
                                                        ),
                                                        crate::theme::ALERT,
                                                        crate::theme::CANVAS
                                                            .lerp_to_gamma(crate::theme::ALERT, 0.12),
                                                        crate::theme::with_alpha(
                                                            crate::theme::ALERT,
                                                            64,
                                                        ),
                                                    );
                                                } else if record.record.kept {
                                                    status_badge(
                                                        ui,
                                                        crate::i18n::t(lang, "Kept", "已保留"),
                                                        crate::theme::ACTIVE,
                                                        crate::theme::CANVAS.lerp_to_gamma(
                                                            crate::theme::ACTIVE,
                                                            0.12,
                                                        ),
                                                        crate::theme::with_alpha(
                                                            crate::theme::ACTIVE,
                                                            64,
                                                        ),
                                                    );
                                                } else if !record.record.release_eligible {
                                                    status_badge(
                                                        ui,
                                                        crate::i18n::t(
                                                            lang,
                                                            "Recording not sealed yet",
                                                            "记录尚未封存完成",
                                                        ),
                                                        crate::theme::MUTED,
                                                        crate::theme::PAPER,
                                                        crate::theme::HAIRLINE,
                                                    );
                                                }
                                            });
                                            ui.add_space(3.0);
                                            ui.horizontal_wrapped(|ui| {
                                                ui.style_mut().wrap_mode =
                                                    Some(egui::TextWrapMode::Extend);
                                                crate::theme::controls::compact_row(ui);
                                                let open = ui.add_enabled(
                                                    !controls_locked,
                                                    crate::theme::compact_button(crate::i18n::t(
                                                        lang, "Open", "打开",
                                                    )),
                                                );
                                                open.widget_info(|| {
                                                    egui::WidgetInfo::labeled(
                                                        egui::WidgetType::Button,
                                                        !controls_locked,
                                                        crate::i18n::t(
                                                            lang,
                                                            "Open completed local recording",
                                                            "打开这条已完成的本机录制",
                                                        ),
                                                    )
                                                });
                                                if open.clicked() {
                                                    intent = Some(RecordingStorageIntent::Open {
                                                        id: record.record.id.clone(),
                                                        directory: record.record.directory.clone(),
                                                    });
                                                }
                                                if keep_busy_record
                                                    != Some(record.record.id.as_str())
                                                {
                                                    let keep_action =
                                                        keep_row_action(&record.record);
                                                    let (label, desired) = match keep_action {
                                                        KeepRowAction::Keep => (
                                                            Some(crate::i18n::t(
                                                                lang, "Keep", "保留",
                                                            )),
                                                            Some(true),
                                                        ),
                                                        KeepRowAction::Unkeep => (
                                                            Some(crate::i18n::t(
                                                                lang, "Unkeep", "取消保留",
                                                            )),
                                                            Some(false),
                                                        ),
                                                        KeepRowAction::Repair => (
                                                            Some(crate::i18n::t(
                                                                lang, "Retry Keep", "重试保留",
                                                            )),
                                                            Some(true),
                                                        ),
                                                        KeepRowAction::None => (None, None),
                                                    };
                                                    if let (Some(label), Some(desired)) =
                                                        (label, desired)
                                                    {
                                                        let keep_enabled =
                                                            release_allowed && !controls_locked;
                                                        let keep = ui.add_enabled(
                                                            keep_enabled,
                                                            crate::theme::compact_button(label),
                                                        );
                                                        keep.widget_info(|| {
                                                            egui::WidgetInfo::labeled(
                                                                egui::WidgetType::Button,
                                                                keep_enabled,
                                                                label,
                                                            )
                                                        });
                                                        if keep.clicked() {
                                                            if let Some(parent) =
                                                                status.source_parent.clone()
                                                            {
                                                                intent = Some(
                                                                    RecordingStorageIntent::SetKept {
                                                                        parent,
                                                                        record: record
                                                                            .record
                                                                            .clone(),
                                                                        desired,
                                                                    },
                                                                );
                                                            }
                                                        }
                                                    }
                                                }
                                                let release_enabled = release_row_enabled(
                                                    &record.record,
                                                    release_allowed,
                                                    controls_locked,
                                                );
                                                let release = ui
                                                    .add_enabled(
                                                        release_enabled,
                                                        crate::theme::compact_button(
                                                            egui::RichText::new(crate::i18n::t(
                                                                lang, "Release", "释放",
                                                            ))
                                                            .color(if release_enabled {
                                                                crate::theme::ERROR
                                                            } else {
                                                                crate::theme::MUTED
                                                            }),
                                                        ),
                                                    )
                                                    .on_hover_text(crate::i18n::t(
                                                        lang,
                                                        "Reclaim disk space used by this completed recording",
                                                        "释放这条已完成录制占用的磁盘空间",
                                                    ));
                                                release.widget_info(|| {
                                                    egui::WidgetInfo::labeled(
                                                        egui::WidgetType::Button,
                                                        release_enabled,
                                                        crate::i18n::t(
                                                            lang,
                                                            "Release space for completed recording",
                                                            "释放这条已完成的本机录制空间",
                                                        ),
                                                    )
                                                });
                                                if release.clicked() {
                                                    intent = Some(
                                                        RecordingStorageIntent::ReviewRelease(
                                                            record.record.clone(),
                                                        ),
                                                    );
                                                }
                                            });
                                        });
                                }
                            });
                        if status.hidden_recording_count > 0 {
                            ui.add_space(4.0);
                            let more = if lang.is_en() {
                                format!(
                                    "{} older completed recordings not shown.",
                                    status.hidden_recording_count
                                )
                            } else {
                                format!(
                                    "另有 {} 条较早的已完成录制未显示。",
                                    status.hidden_recording_count
                                )
                            };
                            crate::theme::caption(ui, &more);
                        }
                    }
                },
            );
        }

        ui.add_space(4.0);
        crate::theme::surfaces::grouped_card(
            ui,
            Some(crate::i18n::t(lang, "Retention Rules", "清理条件")),
            |ui| {
                ui.add_enabled_ui(!controls_locked, |ui| {
                    for (index, (title, enabled, input, unit, id, example, accessible)) in [
                        (
                            crate::i18n::t(lang, "Max Size", "最大占用"),
                            &mut draft.max_bytes_enabled,
                            &mut draft.max_gb_text,
                            "GB",
                            "recording-storage-max-gb",
                            "100",
                            crate::i18n::t(lang, "Max size in GB", "最大占用，单位 GB"),
                        ),
                        (
                            crate::i18n::t(lang, "Keep For", "保留时长"),
                            &mut draft.retain_days_enabled,
                            &mut draft.retain_days_text,
                            crate::i18n::t(lang, "days", "天"),
                            "recording-storage-retain-days",
                            "30",
                            crate::i18n::t(lang, "Retention days", "保留天数"),
                        ),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        if index > 0 {
                            row_divider(ui);
                        }
                        ui.push_id(id, |ui| {
                            crate::theme::setting_row(ui, title, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                                    let limit_label = crate::i18n::t(lang, "Limit", "限制");
                                    let toggle = ui.checkbox(enabled, limit_label);
                                    toggle.widget_info(|| {
                                        egui::WidgetInfo::selected(
                                            egui::WidgetType::Checkbox,
                                            ui.is_enabled(),
                                            *enabled,
                                            if lang.is_en() {
                                                format!("Limit {title}")
                                            } else {
                                                format!("限制{title}")
                                            },
                                        )
                                    });
                                    let edit = ui.add_enabled(
                                        *enabled,
                                        crate::theme::metrics::Size::Regular
                                            .field(input)
                                            .id_source(id)
                                            .desired_width(68.0)
                                            .hint_text(example),
                                    );
                                    edit.widget_info(|| {
                                        egui::WidgetInfo::labeled(
                                            egui::WidgetType::TextEdit,
                                            *enabled && ui.is_enabled(),
                                            accessible,
                                        )
                                    });
                                    ui.label(unit);
                                });
                            });
                        });
                    }
                });

                row_divider(ui);
                let has_retention_rule = draft.max_bytes_enabled || draft.retain_days_enabled;
                crate::theme::setting_row(
                    ui,
                    crate::i18n::t(lang, "Cleanup Mode", "清理方式"),
                    |ui| {
                        let auto = ui.add_enabled(
                            !controls_locked && (has_retention_rule || draft.automatic_retention),
                            egui::Checkbox::new(
                                &mut draft.automatic_retention,
                                crate::i18n::t(
                                    lang,
                                    "Auto-clean after each recording",
                                    "每次录制完成后自动清理",
                                ),
                            ),
                        );
                        auto.widget_info(|| {
                            egui::WidgetInfo::selected(
                                egui::WidgetType::Checkbox,
                                !controls_locked
                                    && (has_retention_rule || draft.automatic_retention),
                                draft.automatic_retention,
                                crate::i18n::t(
                                    lang,
                                    "Auto-clean after recordings",
                                    "录制完成后自动清理",
                                ),
                            )
                        });
                        let (hint, color) = if draft.automatic_retention {
                            (
                                crate::i18n::t(
                                    lang,
                                    "Applies only to future local recordings, pruning completed records beyond age or size limits. Confirmation is required when applying; kept records are skipped.",
                                    "仅作用于之后开始的本机录制，并按已设置的期限或占用上限清理已完成记录。应用时需确认，持有中的记录会跳过。",
                                ),
                                crate::theme::MUTED,
                            )
                        } else if has_retention_rule {
                            (
                                crate::i18n::t(
                                    lang,
                                    "Age and size limits are currently preview-only; automatic cleanup is off by default.",
                                    "期限和占用上限目前仅用于预览；自动清理默认关闭。",
                                ),
                                crate::theme::ALERT,
                            )
                        } else {
                            (
                                crate::i18n::t(
                                    lang,
                                    "Without limits, recordings are managed manually.",
                                    "未设置限制时由你手动管理录制。",
                                ),
                                crate::theme::MUTED,
                            )
                        };
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(hint)
                                    .size(crate::theme::CAPTION_TEXT_SIZE)
                                    .color(color),
                            )
                            .wrap(),
                        );
                    },
                );

                draft.error = match draft.configuration() {
                    Ok(_) => None,
                    Err(error) => Some(error_label(lang, &error).to_owned()),
                };
                if let Some(error) = &draft.error {
                    ui.add_space(6.0);
                    callout_frame(
                        crate::theme::ERROR_SURFACE,
                        crate::theme::with_alpha(crate::theme::ERROR, 64),
                    )
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width().max(1.0));
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(error)
                                    .size(crate::theme::CAPTION_TEXT_SIZE)
                                    .color(crate::theme::ERROR),
                            )
                            .wrap(),
                        );
                    });
                }

                if capabilities.preview_available {
                    row_divider(ui);
                    let preview_enabled =
                        !controls_locked && draft.enabled && draft.configuration().is_ok();
                    let preview_button = ui.add_enabled(
                        preview_enabled,
                        crate::theme::control_button(crate::i18n::t(
                            lang,
                            "Preview Reclaimable",
                            "预览可清理记录",
                        )),
                    );
                    preview_button.widget_info(|| {
                        egui::WidgetInfo::labeled(
                            egui::WidgetType::Button,
                            preview_enabled,
                            crate::i18n::t(
                                lang,
                                "Read-only preview of reclaimable recordings",
                                "只读预览可清理记录",
                            ),
                        )
                    });
                    if preview_button.clicked() {
                        intent = Some(RecordingStorageIntent::Preview);
                    }
                    if let Some(preview) = preview {
                        ui.add_space(6.0);
                        callout_frame(crate::theme::PAPER, crate::theme::SUBTLE_BORDER).show(
                            ui,
                            |ui| {
                                ui.set_width(ui.available_width().max(1.0));
                                let est = if lang.is_en() {
                                    format!(
                                        "Estimated {} reclaimable, freeing ~{}",
                                        preview.candidate_count,
                                        format_bytes(preview.candidate_bytes),
                                    )
                                } else {
                                    format!(
                                        "预计可清理 {} 条，释放约 {}",
                                        preview.candidate_count,
                                        format_bytes(preview.candidate_bytes),
                                    )
                                };
                                ui.label(
                                    egui::RichText::new(est)
                                        .color(crate::theme::INK)
                                        .strong(),
                                );
                                if preview.oldest_before_label.is_some()
                                    || preview.oldest_after_label.is_some()
                                {
                                    let none = crate::i18n::t(lang, "None", "无");
                                    let oldest_line = if lang.is_en() {
                                        format!(
                                            "Oldest available: {} → {}",
                                            preview.oldest_before_label.as_deref().unwrap_or(none),
                                            preview.oldest_after_label.as_deref().unwrap_or(none)
                                        )
                                    } else {
                                        format!(
                                            "最早可用记录：{} → {}",
                                            preview.oldest_before_label.as_deref().unwrap_or(none),
                                            preview.oldest_after_label.as_deref().unwrap_or(none)
                                        )
                                    };
                                    ui.label(
                                        egui::RichText::new(oldest_line)
                                            .size(crate::theme::CAPTION_TEXT_SIZE)
                                            .color(crate::theme::INK),
                                    );
                                }
                                if let Some(note) = &preview.completeness_note {
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(note)
                                                .size(crate::theme::CAPTION_TEXT_SIZE)
                                                .color(crate::theme::MUTED),
                                        )
                                        .wrap(),
                                    );
                                }
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(crate::i18n::t(
                                            lang,
                                            "Read-only preview; no files will be deleted.",
                                            "这是只读预览，不会删除文件。",
                                        ))
                                        .size(crate::theme::CAPTION_TEXT_SIZE)
                                        .color(crate::theme::ALERT),
                                    )
                                    .wrap(),
                                );
                            },
                        );
                    }
                }
            },
        );
    } else {
        draft.error = None;
    }

    if draft.enabled || has_saved_location_or_error {
        ui.add_space(6.0);
        let can_apply = !controls_locked && draft.configuration().is_ok();
        let apply = crate::theme::prominent_action(
            ui,
            crate::i18n::t(lang, "Apply to Future Recordings", "应用到之后的录制"),
            can_apply,
            crate::theme::ACCENT,
        );
        apply.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::WidgetType::Button,
                can_apply,
                crate::i18n::t(lang, "Apply recording storage settings", "应用录制存储设置"),
            )
        });
        if apply.clicked() {
            intent = Some(RecordingStorageIntent::Apply(
                draft.configuration().ok().flatten(),
            ));
        }
    }
    intent
}

pub(super) fn show_confirmations(
    ctx: &egui::Context,
    draft: &RecordingStorageDraft,
    pending_release: Option<&crate::recording_library::release::ReviewedRecord>,
    capture_busy: bool,
    release_busy: bool,
) -> Option<RecordingStorageIntent> {
    let lang = crate::i18n::current(ctx);
    let mut intent = None;
    if let Some(reviewed) = pending_release {
        let width = (ctx.screen_rect().width() - 64.0).clamp(220.0, 380.0);
        let modal =
            crate::theme::surfaces::modal(ctx, "recording-release-confirmation").show(ctx, |ui| {
                crate::theme::surfaces::dialog_header(
                    ui,
                    width,
                    crate::i18n::t(lang, "Confirm Release", "确认释放录制空间"),
                );
                let record = reviewed.record();
                crate::theme::surfaces::grouped_card(ui, None, |ui| {
                    let closed = crate::capture_clock::format_local(
                        Some(i128::from(record.closed_unix_seconds) * 1_000_000_000),
                        0,
                        true,
                    )
                    .unwrap_or_else(|| {
                        crate::i18n::t(lang, "Local time unavailable", "本地时间不可用").into()
                    });
                    let title = if lang.is_en() {
                        format!("Release recording closed at {closed}.")
                    } else {
                        format!("将释放于 {closed} 关闭的录制。")
                    };
                    ui.label(egui::RichText::new(title).color(crate::theme::INK).strong());
                    let details = if lang.is_en() {
                        format!(
                            "Size: {} bytes ({} frames). Only this completed recording is affected.",
                            record.bytes, record.frames
                        )
                    } else {
                        format!(
                            "记录大小：{} 字节（{} 帧）。此操作只针对这一条已完成录制。",
                            record.bytes, record.frames
                        )
                    };
                    ui.label(
                        egui::RichText::new(details)
                            .size(crate::theme::CAPTION_TEXT_SIZE)
                            .color(crate::theme::MUTED),
                    );
                });
                ui.add_space(4.0);
                callout_frame(
                    crate::theme::ERROR_SURFACE,
                    crate::theme::with_alpha(crate::theme::ERROR, 64),
                )
                .show(ui, |ui| {
                    ui.set_width(ui.available_width().max(1.0));
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(crate::i18n::t(
                                lang,
                                "Released recordings cannot be restored inside the app. Confirm you want to remove this record.",
                                "释放后不能从应用内恢复。请确认这是要移除的记录。",
                            ))
                            .size(crate::theme::CAPTION_TEXT_SIZE)
                            .color(crate::theme::ERROR),
                        )
                        .wrap(),
                    );
                });
                crate::theme::surfaces::actions(ui, |ui| {
                    if ui
                        .add(crate::theme::control_button(crate::i18n::t(
                            lang, "Cancel", "取消",
                        )))
                        .clicked()
                        || ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
                    {
                        intent = Some(RecordingStorageIntent::CancelRelease);
                    }
                    if crate::theme::prominent_action(
                        ui,
                        crate::i18n::t(lang, "Release Recording", "确认释放这条录制"),
                        !capture_busy && !release_busy,
                        crate::theme::ERROR,
                    )
                    .clicked()
                    {
                        intent = Some(RecordingStorageIntent::ConfirmRelease);
                    }
                });
            });
        if intent.is_none() && modal.should_close() {
            intent = Some(RecordingStorageIntent::CancelRelease);
        }
    } else if draft.automatic_confirmation_pending {
        let width = (ctx.screen_rect().width() - 64.0).clamp(220.0, 380.0);
        let modal =
            crate::theme::surfaces::modal(ctx, "recording-auto-confirmation").show(ctx, |ui| {
                crate::theme::surfaces::dialog_header(
                    ui,
                    width,
                    crate::i18n::t(lang, "Confirm Auto-Cleanup", "确认启用自动清理"),
                );
                crate::theme::surfaces::grouped_card(ui, None, |ui| {
                    ui.label(
                        egui::RichText::new(crate::i18n::t(
                            lang,
                            "After each future local recording seals, completed records will be checked against:",
                            "之后每次本机录制成功封存时，会按下列规则检查已完成记录：",
                        ))
                        .color(crate::theme::INK)
                        .strong(),
                    );
                    if draft.retain_days_enabled {
                        let line = if lang.is_en() {
                            format!("Retention: {} days", draft.retain_days_text.trim())
                        } else {
                            format!("保留天数：{} 天", draft.retain_days_text.trim())
                        };
                        ui.label(line);
                    }
                    if draft.max_bytes_enabled {
                        let line = if lang.is_en() {
                            format!("Max size: {} GB", draft.max_gb_text.trim())
                        } else {
                            format!("最大占用：{} GB", draft.max_gb_text.trim())
                        };
                        ui.label(line);
                    }
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(crate::i18n::t(
                                lang,
                                "Only recognized, unkept completed records are pruned; kept or active records are skipped.",
                                "只处理可识别且未保留的已完成记录；持有中、变化中的记录会跳过，每次处理有数量上限。",
                            ))
                            .size(crate::theme::CAPTION_TEXT_SIZE)
                            .color(crate::theme::MUTED),
                        )
                        .wrap(),
                    );
                });
                ui.add_space(4.0);
                callout_frame(
                    crate::theme::CANVAS.lerp_to_gamma(crate::theme::ALERT, 0.10),
                    crate::theme::with_alpha(crate::theme::ALERT, 64),
                )
                .show(ui, |ui| {
                    ui.set_width(ui.available_width().max(1.0));
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(crate::i18n::t(
                                lang,
                                "Eligible older recordings will be deleted after future captures finish. The current recording is unaffected.",
                                "这会在后续录制结束后实际释放符合规则的旧记录。当前录制不受影响。",
                            ))
                            .size(crate::theme::CAPTION_TEXT_SIZE)
                            .color(crate::theme::ALERT),
                        )
                        .wrap(),
                    );
                });
                crate::theme::surfaces::actions(ui, |ui| {
                    if ui
                        .add(crate::theme::control_button(crate::i18n::t(
                            lang, "Cancel", "取消",
                        )))
                        .clicked()
                        || ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
                    {
                        intent = Some(RecordingStorageIntent::CancelAutomaticRetention);
                    }
                    if crate::theme::prominent_action(
                        ui,
                        crate::i18n::t(lang, "Confirm & Apply", "确认并应用"),
                        !capture_busy && !release_busy,
                        crate::theme::ACCENT,
                    )
                    .clicked()
                    {
                        intent = Some(RecordingStorageIntent::ConfirmAutomaticRetention);
                    }
                });
            });
        if intent.is_none() && modal.should_close() {
            intent = Some(RecordingStorageIntent::CancelAutomaticRetention);
        }
    }
    intent
}

fn format_bytes(bytes: u64) -> String {
    const GB: f64 = 1_000_000_000.0;
    if bytes < 1_000_000_000 {
        format!("{bytes} B")
    } else {
        format!("{:.2} GB", bytes as f64 / GB)
    }
}

fn error_label(lang: crate::i18n::Language, error: &InputError) -> &'static str {
    match error {
        InputError::DaysMustBePositiveInteger => crate::i18n::t(
            lang,
            "Retention days must be a positive integer.",
            "保留天数必须是大于 0 的整数。",
        ),
        InputError::GigabytesMustBePositiveFiniteNumber => crate::i18n::t(
            lang,
            "Max size must be a positive finite GB value.",
            "最大占用必须是有限且大于 0 的 GB 数。",
        ),
        InputError::GigabytesOutOfRange => crate::i18n::t(
            lang,
            "Max size exceeds representable range.",
            "最大占用超出可表示范围。",
        ),
        InputError::GigabytesBelowByteResolution => crate::i18n::t(
            lang,
            "Max size must be at least 1 byte.",
            "最大占用至少需要 1 字节。",
        ),
        InputError::ParentRequired => crate::i18n::t(
            lang,
            "Choose a folder first, or turn off \"Save to selected folder\".",
            "请先选择保存文件夹，或关闭“保存到所选位置”。",
        ),
        InputError::AutomaticNeedsRule => crate::i18n::t(
            lang,
            "Set a retention age or max size before enabling auto-cleanup.",
            "启用自动清理前，请先设置保留天数或占用上限。",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabling_a_saved_location_can_apply_temporary_storage() {
        let ctx = egui::Context::default();
        let mut draft = RecordingStorageDraft::default();
        let mut intent = None;
        let mut draw = |events| {
            ctx.run(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        intent = show_recording_storage(
                            ui,
                            &mut draft,
                            None,
                            None,
                            &RecordingStorageCapabilities::default(),
                            false,
                            false,
                            None,
                            None,
                            false,
                            None,
                            true,
                        );
                    });
                },
            )
        };
        let output = draw(vec![]);
        let point = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == "应用到之后的录制" => {
                    Some(egui::Rect::from_min_size(text.pos, text.galley.size()).center())
                }
                _ => None,
            })
            .expect("pending switch to temporary storage has an apply action");
        for pressed in [true, false] {
            let _ = draw(vec![
                egui::Event::PointerMoved(point),
                egui::Event::PointerButton {
                    pos: point,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ]);
        }
        assert!(matches!(intent, Some(RecordingStorageIntent::Apply(None))));
    }

    #[test]
    fn automatic_retention_requires_a_rule_and_keeps_limits_independent() {
        let mut draft = RecordingStorageDraft {
            enabled: true,
            selected_parent: Some(PathBuf::from("/tmp/recordings")),
            automatic_retention: true,
            ..Default::default()
        };
        assert!(matches!(
            draft.configuration(),
            Err(InputError::AutomaticNeedsRule)
        ));

        draft.retain_days_enabled = true;
        draft.retain_days_text = "14".into();
        let config = draft.configuration().unwrap().unwrap();
        assert!(config.automatic_retention);
        assert_eq!(config.retention.retain_days.unwrap().get(), 14);
        assert!(config.retention.max_bytes.is_none());

        draft.retain_days_enabled = false;
        draft.max_bytes_enabled = true;
        draft.max_gb_text = "3.5".into();
        let config = draft.configuration().unwrap().unwrap();
        assert!(config.retention.retain_days.is_none());
        assert_eq!(config.retention.max_bytes.unwrap().get(), 3_500_000_000);
    }

    fn row(
        release_eligible: bool,
        kept: bool,
        attention: bool,
    ) -> crate::recording_library::SealedRecord {
        crate::recording_library::SealedRecord {
            id: "capture-test".into(),
            directory: PathBuf::from("/tmp/library/capture-test"),
            closed_unix_seconds: 1,
            bytes: 42,
            frames: 1,
            authoritative_capture: false,
            release_eligible,
            kept,
            keep_needs_attention: attention,
        }
    }

    #[test]
    fn keep_actions_and_release_enablement_fail_closed_for_held_or_incomplete_rows() {
        let unkept = row(true, false, false);
        assert_eq!(keep_row_action(&unkept), KeepRowAction::Keep);
        assert!(release_row_enabled(&unkept, true, false));
        assert!(!release_row_enabled(&unkept, false, false));
        assert!(!release_row_enabled(&unkept, true, true));

        let kept = row(false, true, false);
        assert_eq!(keep_row_action(&kept), KeepRowAction::Unkeep);
        assert!(!release_row_enabled(&kept, true, false));

        let interrupted = row(false, true, true);
        assert_eq!(keep_row_action(&interrupted), KeepRowAction::Repair);
        assert!(!release_row_enabled(&interrupted, true, false));

        let incomplete = row(false, false, false);
        assert_eq!(keep_row_action(&incomplete), KeepRowAction::None);
        assert!(!release_row_enabled(&incomplete, true, false));
    }

    #[test]
    fn keep_intent_must_match_applied_folder_and_full_current_record_snapshot() {
        let parent = PathBuf::from("/tmp/recordings");
        let config = RecordingStorageConfig {
            selected_parent: parent.clone(),
            retention: RetentionPolicy::default(),
            automatic_retention: false,
        };
        let record = row(true, false, false);
        let status = RecordingStorageStatus {
            source_parent: Some(parent.clone()),
            recordings: vec![ManagedRecordingRow {
                record: record.clone(),
                closed_local: "local time".into(),
                frames: record.frames,
                bytes: record.bytes,
            }],
            ..Default::default()
        };
        assert!(current_inventory_contains_record(
            Some(&config),
            Some(&status),
            &parent,
            &record
        ));
        assert!(!current_inventory_contains_record(
            Some(&config),
            Some(&status),
            std::path::Path::new("/tmp/another-folder"),
            &record
        ));
        let changed_record = row(false, false, false);
        assert!(!current_inventory_contains_record(
            Some(&config),
            Some(&status),
            &parent,
            &changed_record
        ));
    }

    #[test]
    fn input_validation_requires_explicit_directory_and_positive_independent_limits() {
        let mut draft = RecordingStorageDraft {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(
            draft.configuration().unwrap_err(),
            InputError::ParentRequired
        );
        draft.selected_parent = Some(PathBuf::from("/tmp/recordings"));
        assert!(draft
            .configuration()
            .unwrap()
            .unwrap()
            .retention
            .retain_days
            .is_none());
        draft.retain_days_enabled = true;
        draft.retain_days_text = "0".into();
        assert_eq!(
            draft.configuration().unwrap_err(),
            InputError::DaysMustBePositiveInteger
        );
        draft.retain_days_text = "7".into();
        draft.max_bytes_enabled = true;
        draft.max_gb_text = "NaN".into();
        assert_eq!(
            draft.configuration().unwrap_err(),
            InputError::GigabytesMustBePositiveFiniteNumber
        );
        draft.max_gb_text = "2.5".into();
        let config = draft.configuration().unwrap().unwrap();
        assert_eq!(config.retention.retain_days.unwrap().get(), 7);
        assert_eq!(config.retention.max_bytes.unwrap().get(), 2_500_000_000);
        draft.enabled = false;
        assert!(draft.configuration().unwrap().is_none());
    }

    #[test]
    fn grouped_storage_library_renders_kept_badge_and_emits_row_and_confirm_intents() {
        let ctx = egui::Context::default();
        ctx.style_mut(crate::theme::configure);
        let parent = PathBuf::from("/tmp/recordings");
        let kept_record = row(false, true, false);
        let mut unkept_record = row(true, false, false);
        unkept_record.id = "capture-unkept".into();
        let status = RecordingStorageStatus {
            source_parent: Some(parent.clone()),
            recognized_bytes: Some(84),
            total_usage_known: true,
            earliest_available_label: Some("不到 1 天前".into()),
            recordings: vec![
                ManagedRecordingRow {
                    record: kept_record,
                    closed_local: "2026-12-14 10:00".into(),
                    frames: 12,
                    bytes: 42,
                },
                ManagedRecordingRow {
                    record: unkept_record.clone(),
                    closed_local: "2026-12-14 10:05".into(),
                    frames: 24,
                    bytes: 42,
                },
            ],
            ..Default::default()
        };
        let mut draft = RecordingStorageDraft {
            enabled: true,
            selected_parent: Some(parent.clone()),
            retain_days_enabled: true,
            retain_days_text: "14".into(),
            ..Default::default()
        };
        let draw = |draft: &mut RecordingStorageDraft, events| {
            let mut intent = None;
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(520.0, 680.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        intent = show_recording_storage(
                            ui,
                            draft,
                            Some(&status),
                            None,
                            &RecordingStorageCapabilities {
                                preview_available: true,
                            },
                            false,
                            false,
                            None,
                            None,
                            true,
                            None,
                            true,
                        );
                    });
                },
            );
            (output, intent)
        };
        let _ = draw(&mut draft, vec![]);
        let (output, _) = draw(&mut draft, vec![]);
        let find_center = |out: &egui::FullOutput, label: &str| {
            out.shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) if text.galley.text() == label => {
                        Some(egui::Rect::from_min_size(text.pos, text.galley.size()).center())
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing label {label}"))
        };
        let _ = find_center(&output, "已保留");
        let keep_pos = find_center(&output, "保留");
        let mut last_intent = None;
        for pressed in [true, false] {
            let (_, emitted) = draw(
                &mut draft,
                vec![
                    egui::Event::PointerMoved(keep_pos),
                    egui::Event::PointerButton {
                        pos: keep_pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
            if emitted.is_some() {
                last_intent = emitted;
            }
        }
        assert!(matches!(
            last_intent,
            Some(RecordingStorageIntent::SetKept { desired: true, ref record, .. })
                if record.id == unkept_record.id
        ));

        let release_positions: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == "释放" => {
                    Some(egui::Rect::from_min_size(text.pos, text.galley.size()).center())
                }
                _ => None,
            })
            .collect();
        assert_eq!(release_positions.len(), 2);
        // Kept row's release action is disabled; unkept row's release action emits ReviewRelease.
        let mut kept_release_intent = None;
        for pressed in [true, false] {
            let (_, emitted) = draw(
                &mut draft,
                vec![
                    egui::Event::PointerMoved(release_positions[0]),
                    egui::Event::PointerButton {
                        pos: release_positions[0],
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
            if emitted.is_some() {
                kept_release_intent = emitted;
            }
        }
        assert!(kept_release_intent.is_none());

        last_intent = None;
        for pressed in [true, false] {
            let (_, emitted) = draw(
                &mut draft,
                vec![
                    egui::Event::PointerMoved(release_positions[1]),
                    egui::Event::PointerButton {
                        pos: release_positions[1],
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
            if emitted.is_some() {
                last_intent = emitted;
            }
        }
        assert!(matches!(
            last_intent,
            Some(RecordingStorageIntent::ReviewRelease(ref record))
                if record.id == unkept_record.id
        ));

        draft.automatic_retention = true;
        draft.automatic_confirmation_pending = true;
        let draw_confirm = |events| {
            let mut confirm_intent = None;
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(520.0, 480.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    confirm_intent = show_confirmations(ctx, &draft, None, false, false);
                },
            );
            (output, confirm_intent)
        };
        let _ = draw_confirm(vec![]);
        let (confirm_out, _) = draw_confirm(vec![]);
        let confirm_pos = find_center(&confirm_out, "确认并应用");
        let mut confirm_intent = None;
        for pressed in [true, false] {
            let (_, emitted) = draw_confirm(vec![
                egui::Event::PointerMoved(confirm_pos),
                egui::Event::PointerButton {
                    pos: confirm_pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: egui::Modifiers::NONE,
                },
            ]);
            if emitted.is_some() {
                confirm_intent = emitted;
            }
        }
        assert!(matches!(
            confirm_intent,
            Some(RecordingStorageIntent::ConfirmAutomaticRetention)
        ));

        // Pressing Escape cancels the auto-cleanup confirmation modal cleanly.
        let (_, esc_intent) = draw_confirm(vec![egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }]);
        assert!(matches!(
            esc_intent,
            Some(RecordingStorageIntent::CancelAutomaticRetention)
        ));
    }
}
