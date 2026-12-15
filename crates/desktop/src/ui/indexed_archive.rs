use crate::{capture_clock, source, theme};
use eframe::egui;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc,
    },
};

const PREVIEW_BYTES: usize = 256;

fn numeric_font(ui: &egui::Ui, size: f32) -> egui::FontId {
    if ui.fonts(|f| f.families().contains(&theme::numeric_family())) {
        theme::numeric(size)
    } else {
        egui::FontId::proportional(size)
    }
}

fn hairline_divider(ui: &mut egui::Ui) {
    ui.add_space(4.0);
    let (div, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), 1.0),
        egui::Sense::hover(),
    );
    ui.painter().hline(
        div.x_range(),
        div.center().y,
        egui::Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
    );
    ui.add_space(4.0);
}

pub(super) struct IndexedArchive {
    recording: Arc<source::IndexedRecording>,
    number: usize,
    frame: Option<FramePreview>,
    error: Option<String>,
    pub(super) workbench: bool,
    page: Option<source::IndexedPage>,
    page_error: Option<String>,
    range: Option<source::IndexedTimeRange>,
    reader: Option<ArchiveReader>,
    reset_page_scroll: bool,
    export: WorkbenchExport,
}

#[derive(Clone, Copy)]
struct ExportBound {
    number: usize,
    section: u32,
    timestamp_ns: i128,
}

#[derive(Default)]
struct WorkbenchExport {
    start: Option<ExportBound>,
    end: Option<ExportBound>,
    receiver: Option<mpsc::Receiver<Result<String, String>>>,
    outcome: Option<Result<String, String>>,
    lang: crate::i18n::Language,
}

impl WorkbenchExport {
    #[cfg(test)]
    fn range(&self) -> Result<source::IndexedTimeRange, &'static str> {
        self.range_localized(crate::i18n::Language::ZhCn)
    }

    fn range_localized(
        &self,
        lang: crate::i18n::Language,
    ) -> Result<source::IndexedTimeRange, &'static str> {
        let (Some(start), Some(end)) = (self.start, self.end) else {
            return Err(crate::i18n::t(
                lang,
                "Set both start and end bounds from the packet preview.",
                "请从报文预览设置起点和终点。",
            ));
        };
        if start.section != end.section {
            return Err(crate::i18n::t(
                lang,
                "Start and end bounds must belong to the same capture section.",
                "起点和终点必须属于同一采集段。",
            ));
        }
        if start.timestamp_ns >= end.timestamp_ns {
            return Err(crate::i18n::t(
                lang,
                "End timestamp must be later than start.",
                "终点时间须晚于起点。",
            ));
        }
        Ok(source::IndexedTimeRange {
            section: start.section,
            start_ns: start.timestamp_ns,
            end_ns: end.timestamp_ns,
        })
    }
}

#[derive(Clone, Copy)]
enum ReadRequest {
    Page {
        offset: usize,
        range: Option<source::IndexedTimeRange>,
    },
    Frame(usize),
}

enum ReadResult {
    Page(source::IndexedPage),
    Frame(FramePreview),
}

struct ReadCommand {
    request: ReadRequest,
    send: mpsc::SyncSender<Result<ReadResult, String>>,
    cancel: Arc<AtomicBool>,
    wake: egui::Context,
}

struct ActiveRead {
    request: ReadRequest,
    result: mpsc::Receiver<Result<ReadResult, String>>,
    cancel: Arc<AtomicBool>,
}

impl Drop for ActiveRead {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

struct ArchiveReader {
    commands: mpsc::SyncSender<ReadCommand>,
    active: Option<ActiveRead>,
    pending: Option<(ReadRequest, egui::Context)>,
    lang: crate::i18n::Language,
}

impl ArchiveReader {
    fn spawn(recording: Arc<source::IndexedRecording>, lang: crate::i18n::Language) -> std::io::Result<Self> {
        let (commands, receive) = mpsc::sync_channel::<ReadCommand>(1);
        std::thread::Builder::new()
            .name("read-indexed-archive".into())
            .spawn(move || {
                // A reader owns exactly one recording and one completed range.
                let mut pages: Option<source::IndexedRangePages<'_>> = None;
                while let Ok(command) = receive.recv() {
                    let cancelled = || command.cancel.load(Ordering::Relaxed);
                    let result = match command.request {
                        ReadRequest::Page { offset, range } => {
                            read_page(&recording, &mut pages, offset, range, cancelled)
                                .map(ReadResult::Page)
                        }
                        ReadRequest::Frame(number) => {
                            read_preview(&recording, number).map(ReadResult::Frame)
                        }
                    };
                    if !cancelled() {
                        let _ = command.send.send(result);
                    }
                    drop(command.send);
                    command.wake.request_repaint();
                }
            })?;
        Ok(Self {
            commands,
            active: None,
            pending: None,
            lang,
        })
    }

    fn request(&mut self, request: ReadRequest, ctx: egui::Context) -> Result<(), String> {
        self.lang = crate::i18n::current(&ctx);
        if let Some(active) = &self.active {
            active.cancel.store(true, Ordering::Relaxed);
            self.pending = Some((request, ctx));
            return Ok(());
        }
        let (send, result) = mpsc::sync_channel(1);
        let cancel = Arc::new(AtomicBool::new(false));
        self.commands
            .try_send(ReadCommand {
                request,
                send,
                cancel: Arc::clone(&cancel),
                wake: ctx,
            })
            .map_err(|_| crate::i18n::t(self.lang, "Index read interrupted.", "索引读取已中断。"))?;
        self.active = Some(ActiveRead {
            request,
            result,
            cancel,
        });
        Ok(())
    }

    fn poll(&mut self) -> Option<(ReadRequest, Result<ReadResult, String>)> {
        let active = self.active.as_ref()?;
        let result = match active.result.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return None,
            Err(mpsc::TryRecvError::Disconnected) => {
                Err(crate::i18n::t(self.lang, "Index read interrupted.", "索引读取已中断。").into())
            }
        };
        let request = active.request;
        self.active = None;
        // A result may have arrived before cancellation reached the worker.
        if let Some((next, ctx)) = self.pending.take() {
            return self
                .request(next, ctx)
                .err()
                .map(|error| (next, Err(error)));
        }
        Some((request, result))
    }

    fn requested(&self) -> Option<ReadRequest> {
        self.pending
            .as_ref()
            .map(|(request, _)| *request)
            .or_else(|| self.active.as_ref().map(|active| active.request))
    }
}

fn read_page<'a>(
    recording: &'a source::IndexedRecording,
    pages: &mut Option<source::IndexedRangePages<'a>>,
    offset: usize,
    range: Option<source::IndexedTimeRange>,
    cancelled: impl Fn() -> bool,
) -> Result<source::IndexedPage, String> {
    if pages.as_ref().map(source::IndexedRangePages::range) != range {
        *pages = None;
    }
    let Some(range) = range else {
        return recording.page(offset, None, cancelled);
    };
    if pages.is_none() {
        *pages = Some(recording.range_pages(range, cancelled)?);
    }
    pages.as_mut().unwrap().page(offset)
}

fn read_preview(
    recording: &source::IndexedRecording,
    number: usize,
) -> Result<FramePreview, String> {
    let frame = recording.read_frame_preview(number - 1, PREVIEW_BYTES)?;
    let locator = frame.locator;
    Ok(FramePreview {
        number,
        length: locator.captured_len,
        original_length: locator.original_len,
        location: (locator.section, locator.interface, locator.linktype),
        timestamp_ns: source::locator_time(locator),
        bytes: frame.bytes.into_boxed_slice(),
    })
}

pub(super) enum ArchiveAction {
    Keep,
    Close,
    OpenCapture,
    OpenWorkbench,
}

pub(super) struct FramePreview {
    pub(super) number: usize,
    pub(super) length: u32,
    original_length: u32,
    location: (u32, u32, u32),
    timestamp_ns: Option<i128>,
    pub(super) bytes: Box<[u8]>,
}

impl IndexedArchive {
    pub(super) fn new(recording: source::IndexedRecording) -> Self {
        Self {
            recording: Arc::new(recording),
            number: 1,
            frame: None,
            error: None,
            workbench: false,
            page: None,
            page_error: None,
            range: None,
            reader: None,
            reset_page_scroll: false,
            export: WorkbenchExport::default(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.recording.len()
    }

    #[cfg(test)]
    pub(super) fn capture_path(&self) -> Option<&std::path::Path> {
        self.recording.capture_path()
    }

    /// Keep the recording lease alive while an asynchronous capture import starts.
    pub(super) fn capture_with_owner(&self) -> Option<(PathBuf, Arc<source::IndexedRecording>)> {
        Some((
            self.recording.capture_path()?.to_owned(),
            Arc::clone(&self.recording),
        ))
    }

    pub(super) fn capture_scope(&self) -> Option<source::SavedCapture> {
        self.recording.saved_capture()
    }

    pub(crate) fn export_in_progress(&self) -> bool {
        self.export.receiver.is_some()
    }

    pub(super) fn request_frame(&mut self, number: usize, ctx: &egui::Context) {
        if !(1..=self.len()).contains(&number) {
            return;
        }
        self.frame = None;
        self.error = self.request(ReadRequest::Frame(number), ctx).err();
    }

    fn request_page(&mut self, offset: usize, ctx: &egui::Context) {
        self.frame = None;
        self.error = None;
        self.request_page_only(offset, ctx);
    }

    fn request_page_only(&mut self, offset: usize, ctx: &egui::Context) {
        self.page = None;
        self.page_error = self
            .request(
                ReadRequest::Page {
                    offset,
                    range: self.range,
                },
                ctx,
            )
            .err();
    }

    fn request(&mut self, request: ReadRequest, ctx: &egui::Context) -> Result<(), String> {
        let lang = crate::i18n::current(ctx);
        if self.reader.is_none() {
            self.reader = Some(ArchiveReader::spawn(self.recording.clone(), lang).map_err(
                |error| {
                    if lang.is_en() {
                        format!("Unable to start reader task: {error}")
                    } else {
                        format!("无法启动读取任务：{error}")
                    }
                },
            )?);
        }
        self.reader.as_mut().unwrap().request(request, ctx.clone())
    }

    fn requested(&self) -> Option<ReadRequest> {
        self.reader.as_ref().and_then(ArchiveReader::requested)
    }

    fn poll_read(&mut self) {
        match self.reader.as_mut().and_then(ArchiveReader::poll) {
            Some((_, Ok(ReadResult::Page(page)))) => {
                self.page = Some(page);
                self.reset_page_scroll = true;
            }
            Some((_, Ok(ReadResult::Frame(frame)))) => self.frame = Some(frame),
            Some((ReadRequest::Page { .. }, Err(error))) => {
                self.page_error = Some(error);
            }
            Some((ReadRequest::Frame(_), Err(error))) => self.error = Some(error),
            None => {}
        }
    }

    #[cfg(test)]
    pub(super) fn poll_frame(&mut self) -> Option<&FramePreview> {
        self.poll_read();
        self.frame.as_ref()
    }

    pub(super) fn show_workbench(
        &mut self,
        ctx: &egui::Context,
        can_open_capture: bool,
    ) -> ArchiveAction {
        self.show_workbench_with(ctx, can_open_capture, || {
            rfd::FileDialog::new()
                .add_filter("PCAPNG", &["pcapng"])
                .set_file_name("indexed-range.pcapng")
                .save_file()
        })
    }

    fn show_workbench_with(
        &mut self,
        ctx: &egui::Context,
        can_open_capture: bool,
        choose_destination: impl FnOnce() -> Option<PathBuf>,
    ) -> ArchiveAction {
        self.poll_read();
        self.poll_export();
        if self.page.is_none() && self.requested().is_none() && self.page_error.is_none() {
            self.request_page_only(0, ctx);
        }
        let lang = crate::i18n::current(ctx);
        let mut action = ArchiveAction::Keep;
        let can_export = self.capture_scope() == Some(source::SavedCapture::DeliveredSession);
        let exporting = self.export.receiver.is_some();
        egui::SidePanel::right("indexed-workbench-preview")
            .exact_width(ctx.available_rect().width() * 0.382)
            .frame(
                egui::Frame::new()
                    .fill(theme::PAPER)
                    .inner_margin(egui::Margin::symmetric(10, 8)),
            )
            .show(ctx, |ui| {
                theme::section_title(ui, crate::i18n::t(lang, "Packet Preview", "报文预览"));
                ui.add_space(6.0);
                theme::surfaces::grouped_card(ui, None, |ui| {
                    self.show_bounds(ui);
                });
                ui.add_space(6.0);
                self.preview(ui, false);
            });
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(theme::PAPER)
                    .inner_margin(egui::Margin::symmetric(12, 8)),
            )
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    theme::control_row(ui);
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                    let heading = if lang.is_en() {
                        format!("Captured Packet Index · {} frames", self.len())
                    } else {
                        format!("实收报文索引 · {} 条", self.len())
                    };
                    theme::section_title(ui, &heading);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                !exporting,
                                theme::control_button(crate::i18n::t(
                                    lang,
                                    "Exit Index Workbench",
                                    "退出索引工作台",
                                )),
                            )
                            .clicked()
                        {
                            action = ArchiveAction::Close;
                        }
                        if let Some(scope) = self.capture_scope() {
                            let label = if scope == source::SavedCapture::AuthoritativePcapng {
                                crate::i18n::t(lang, "Open Full Capture", "打开完整抓包")
                            } else {
                                crate::i18n::t(lang, "Open Saved Capture", "打开已保存抓包")
                            };
                            if theme::prominent_action(
                                ui,
                                label,
                                can_open_capture && !exporting,
                                theme::ACCENT,
                            )
                            .clicked()
                            {
                                action = ArchiveAction::OpenCapture;
                            }
                        }
                    });
                });
                ui.add_space(6.0);
                if self.show_time_range(ui, can_export, ctx) {
                    if let Some(destination) = choose_destination() {
                        self.start_range_export(destination, ctx);
                    }
                }
                if let Some(error) = &self.page_error {
                    ui.add_space(4.0);
                    egui::Frame::new()
                        .fill(theme::ERROR_SURFACE)
                        .stroke(egui::Stroke::new(
                            1.0_f32,
                            theme::with_alpha(theme::ERROR, 72),
                        ))
                        .corner_radius(theme::controls::RADIUS)
                        .inner_margin(egui::Margin::symmetric(10, 5))
                        .show(ui, |ui| {
                            ui.label(
                                egui::RichText::new(error)
                                    .size(theme::CAPTION_TEXT_SIZE)
                                    .color(theme::ERROR),
                            );
                        });
                }
                if let Some(ReadRequest::Page { offset, range }) = self.requested() {
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(if range.is_some() && offset == 0 {
                            crate::i18n::t(lang, "Searching packets in range…", "正在查找时段报文…")
                        } else {
                            crate::i18n::t(lang, "Reading index…", "正在读取索引…")
                        })
                        .size(theme::CAPTION_TEXT_SIZE)
                        .color(theme::MUTED),
                    );
                }
                let Some(page) = &self.page else {
                    return;
                };
                let mut next_offset = None;
                let mut read_frame = None;
                ui.add_space(6.0);
                egui::Frame::new()
                    .fill(theme::CANVAS)
                    .stroke(egui::Stroke::new(1.0_f32, theme::HAIRLINE))
                    .corner_radius(10.0)
                    .inner_margin(egui::Margin::symmetric(10, 6))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width().max(1.0));
                        ui.horizontal_wrapped(|ui| {
                            theme::controls::compact_row(ui);
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                            if ui
                                .add_enabled(
                                    page.offset > 0,
                                    theme::compact_button(crate::i18n::t(
                                        lang,
                                        "Previous",
                                        "上一页",
                                    )),
                                )
                                .clicked()
                            {
                                next_offset =
                                    Some(page.offset.saturating_sub(source::INDEX_PAGE_ROWS));
                            }
                            if ui
                                .add_enabled(
                                    page.offset.saturating_add(page.rows.len()) < page.total,
                                    theme::compact_button(crate::i18n::t(lang, "Next", "下一页")),
                                )
                                .clicked()
                            {
                                next_offset = Some(page.offset + source::INDEX_PAGE_ROWS);
                            }
                            let order_text = if self.range.is_some() {
                                if lang.is_en() {
                                    format!("Capture order · {} in range", page.total)
                                } else {
                                    format!("实收顺序 · 时段内 {} 条", page.total)
                                }
                            } else if lang.is_en() {
                                format!("Capture order · {} total", page.total)
                            } else {
                                format!("实收顺序 · 共 {} 条", page.total)
                            };
                            ui.label(
                                egui::RichText::new(order_text)
                                    .font(numeric_font(ui, theme::CAPTION_TEXT_SIZE))
                                    .color(theme::MUTED),
                            );
                        });
                        hairline_divider(ui);
                        if self.range.is_some() && page.total == 0 {
                            theme::surfaces::empty_state(
                                ui,
                                crate::i18n::t(
                                    lang,
                                    "No matching packets in this range.",
                                    "时段内没有匹配报文。",
                                ),
                                None,
                            );
                        }
                        let mut scroll =
                            egui::ScrollArea::vertical().id_salt("indexed-workbench-rows");
                        if std::mem::take(&mut self.reset_page_scroll) {
                            scroll = scroll.vertical_scroll_offset(0.0);
                        }
                        scroll.show_rows(
                            ui,
                            crate::packet_list::ROW_HEIGHT,
                            page.rows.len(),
                            |ui, visible| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                for row in &page.rows[visible] {
                                    let clock =
                                        capture_clock::format_local(row.timestamp_ns, 9, true)
                                            .unwrap_or_else(|| {
                                                crate::i18n::t(
                                                    lang,
                                                    "Capture time unknown",
                                                    "采集时间未知",
                                                )
                                                .to_owned()
                                            });
                                    let selected = self
                                        .frame
                                        .as_ref()
                                        .is_some_and(|frame| frame.number == row.id + 1);
                                    let label = if lang.is_en() {
                                        format!(
                                            "#{} · Sec {} · {} B · {clock}",
                                            row.id + 1,
                                            row.section,
                                            row.captured_len
                                        )
                                    } else {
                                        format!(
                                            "#{} · 段 {} · {} 字节 · {clock}",
                                            row.id + 1,
                                            row.section,
                                            row.captured_len
                                        )
                                    };
                                    let (rect, response) = ui.allocate_exact_size(
                                        egui::vec2(
                                            ui.available_width().max(1.0),
                                            crate::packet_list::ROW_HEIGHT,
                                        ),
                                        egui::Sense::click(),
                                    );
                                    if ui.is_rect_visible(rect) {
                                        let p = ui.painter();
                                        let radius = f32::from(theme::controls::RADIUS);
                                        if selected {
                                            p.rect(
                                                rect,
                                                radius,
                                                theme::SELECTION,
                                                egui::Stroke::new(
                                                    1.0_f32,
                                                    theme::with_alpha(theme::ACCENT, 96),
                                                ),
                                                egui::StrokeKind::Inside,
                                            );
                                        } else if response.hovered() {
                                            p.rect_filled(rect, radius, theme::ROLL_OVER);
                                        }
                                        if response.has_focus() {
                                            theme::focus(p, rect);
                                        }
                                        theme::line(
                                            p,
                                            rect.shrink2(egui::vec2(8.0, 0.0)),
                                            &label,
                                            numeric_font(ui, theme::CAPTION_TEXT_SIZE),
                                            if selected {
                                                theme::ACCENT_STRONG
                                            } else {
                                                theme::INK
                                            },
                                            egui::Align::Min,
                                        );
                                    }
                                    if response
                                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                                        .on_hover_text(label)
                                        .clicked()
                                    {
                                        read_frame = Some(row.id + 1);
                                    }
                                }
                            },
                        );
                    });
                if let Some(offset) = next_offset {
                    self.request_page(offset, ctx);
                }
                if let Some(number) = read_frame {
                    self.request_frame(number, ctx);
                }
            });
        action
    }

    fn show_bounds(&mut self, ui: &mut egui::Ui) {
        let lang = crate::i18n::current(ui.ctx());
        let candidate = self.frame.as_ref().and_then(|frame| {
            Some(ExportBound {
                number: frame.number,
                section: frame.location.0,
                timestamp_ns: frame.timestamp_ns?,
            })
        });
        let busy = self.export.receiver.is_some();
        let (start, end) = (self.export.start, self.export.end);
        let mut changed = false;
        ui.horizontal_wrapped(|ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            for (label, bound, other) in [
                (
                    crate::i18n::t(lang, "Set Start", "设为起点"),
                    &mut self.export.start,
                    end,
                ),
                (
                    crate::i18n::t(lang, "Set End", "设为终点"),
                    &mut self.export.end,
                    start,
                ),
            ] {
                let disabled = match candidate {
                    _ if busy => Some(crate::i18n::t(
                        lang,
                        "Exporting captured packets.",
                        "正在导出实收报文。",
                    )),
                    None => Some(crate::i18n::t(
                        lang,
                        "Select a packet with a known capture timestamp.",
                        "请选择一条采集时间已知的报文。",
                    )),
                    Some(value) if other.is_some_and(|other| other.section != value.section) => {
                        Some(crate::i18n::t(
                            lang,
                            "Select a packet in the same section, or clear bounds.",
                            "请选择同一采集段的报文，或清除当前边界。",
                        ))
                    }
                    _ => None,
                };
                let button =
                    ui.add_enabled(disabled.is_none(), crate::theme::compact_button(label));
                if let Some(reason) = disabled {
                    button.on_disabled_hover_text(reason);
                } else if button.clicked() {
                    *bound = candidate;
                    changed = true;
                }
            }
        });
        if changed {
            self.export.outcome = None;
        }
    }

    fn show_time_range(
        &mut self,
        ui: &mut egui::Ui,
        can_export: bool,
        ctx: &egui::Context,
    ) -> bool {
        let lang = crate::i18n::current(ctx);
        theme::surfaces::grouped_card(ui, None, |ui| {
            ui.label(
                egui::RichText::new(crate::i18n::t(
                    lang,
                    "Time Range · Half-Open [start, end) · Local Time",
                    "时段 · 左闭右开 · 本地时间",
                ))
                .size(theme::CAPTION_TEXT_SIZE)
                .color(theme::INK)
                .strong(),
            );
            ui.add_space(2.0);
            ui.horizontal_wrapped(|ui| {
                let font = numeric_font(ui, 12.0);
                for (label, bound) in [
                    (crate::i18n::t(lang, "Start", "起点"), self.export.start),
                    (crate::i18n::t(lang, "End", "终点"), self.export.end),
                ] {
                    if let Some(bound) = bound {
                        let time = capture_clock::format_local(Some(bound.timestamp_ns), 9, true)
                            .unwrap_or_else(|| format!("Unix {} ns", bound.timestamp_ns));
                        let bound_text = if lang.is_en() {
                            format!("{label} #{} · Sec {} · {time}", bound.number, bound.section)
                        } else {
                            format!("{label} #{} · 段 {} · {time}", bound.number, bound.section)
                        };
                        ui.label(
                            egui::RichText::new(bound_text)
                                .font(font.clone())
                                .color(theme::INK),
                        );
                    } else {
                        ui.label(
                            egui::RichText::new(format!("{label} —"))
                                .size(12.0)
                                .color(theme::MUTED),
                        );
                    }
                }
            });
            ui.add_space(4.0);
            let range = self.export.range_localized(lang);
            let busy = self.export.receiver.is_some();
            let has_bounds = self.export.start.is_some() || self.export.end.is_some();
            let clicked = ui
                .horizontal_wrapped(|ui| {
                    theme::controls::compact_row(ui);
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                    let view = ui.add_enabled(
                        range.is_ok_and(|range| {
                            Some(range) != self.range || self.page_error.is_some()
                        }),
                        theme::compact_button(crate::i18n::t(lang, "View Range", "查看时段")),
                    );
                    match range {
                        Ok(range) if view.clicked() => {
                            self.range = Some(range);
                            self.request_page(0, ctx);
                        }
                        Err(reason) => {
                            view.on_disabled_hover_text(reason);
                        }
                        _ => {}
                    }
                    if self.range.is_some()
                        && ui
                            .add(crate::theme::compact_button(crate::i18n::t(
                                lang,
                                "View All",
                                "查看全部",
                            )))
                            .clicked()
                    {
                        self.range = None;
                        self.request_page(0, ctx);
                    }
                    let mut export_clicked = false;
                    if can_export {
                        let export = ui.add_enabled(
                            !busy && range.is_ok(),
                            theme::compact_button(crate::i18n::t(
                                lang,
                                "Export PCAPNG…",
                                "导出 PCAPNG…",
                            )),
                        );
                        export_clicked = export.clicked();
                        if let Err(reason) = range {
                            export.on_disabled_hover_text(reason);
                        }
                    }
                    if ui
                        .add_enabled(
                            !busy && has_bounds,
                            crate::theme::compact_button(crate::i18n::t(
                                lang,
                                "Clear Bounds",
                                "清除边界",
                            )),
                        )
                        .clicked()
                    {
                        self.export.start = None;
                        self.export.end = None;
                        self.export.outcome = None;
                        if self.range.take().is_some() {
                            self.request_page(0, ctx);
                        }
                    }
                    export_clicked
                })
                .inner;
            if let Some(active) = self.range.filter(|active| Some(*active) != range.ok()) {
                let clock = |time| {
                    capture_clock::format_local(Some(time), 9, true)
                        .unwrap_or_else(|| format!("Unix {time} ns"))
                };
                ui.add_space(2.0);
                let viewing_text = if lang.is_en() {
                    format!(
                        "Viewing · Sec {} · {} – {}",
                        active.section,
                        clock(active.start_ns),
                        clock(active.end_ns),
                    )
                } else {
                    format!(
                        "当前查看 · 段 {} · {} – {}",
                        active.section,
                        clock(active.start_ns),
                        clock(active.end_ns),
                    )
                };
                ui.label(
                    egui::RichText::new(viewing_text)
                        .font(numeric_font(ui, 12.0))
                        .color(theme::MUTED),
                );
            }
            if busy {
                ui.add_space(2.0);
                ui.label(
                    egui::RichText::new(crate::i18n::t(
                        lang,
                        "Exporting captured packets…",
                        "正在导出实收报文…",
                    ))
                    .size(theme::CAPTION_TEXT_SIZE)
                    .color(theme::MUTED),
                );
            } else if let Err(reason) = range {
                if self.export.start.is_some() && self.export.end.is_some() {
                    ui.add_space(2.0);
                    ui.colored_label(theme::ERROR, reason);
                }
            }
            if let Some(outcome) = &self.export.outcome {
                ui.add_space(2.0);
                let (message, color) = match outcome {
                    Ok(message) => (message, theme::ACTIVE),
                    Err(message) => (message, theme::ERROR),
                };
                let label = ui.add(
                    egui::Label::new(
                        egui::RichText::new(message)
                            .size(theme::CAPTION_TEXT_SIZE)
                            .color(color),
                    )
                    .truncate(),
                );
                crate::packet_list::hover_card::show(&label, || Some(message.clone()));
            }
            clicked
        })
    }

    fn start_range_export(&mut self, destination: PathBuf, ctx: &egui::Context) {
        let lang = crate::i18n::current(ctx);
        if self.capture_scope() != Some(source::SavedCapture::DeliveredSession)
            || self.export.receiver.is_some()
        {
            return;
        }
        let Ok(range) = self.export.range_localized(lang) else {
            return;
        };
        let destination = match destination.extension() {
            None => destination.with_extension("pcapng"),
            Some(extension) if extension.eq_ignore_ascii_case("pcapng") => destination,
            Some(_) => {
                self.export.outcome = Some(Err(crate::i18n::t(
                    lang,
                    "Please choose a .pcapng filename.",
                    "请选择 .pcapng 文件名。",
                )
                .into()));
                return;
            }
        };
        let recording = self.recording.clone();
        let wake = ctx.clone();
        let (send, receive) = mpsc::sync_channel(1);
        self.export.outcome = None;
        self.export.lang = lang;
        match std::thread::Builder::new()
            .name("export-indexed-range".into())
            .spawn(move || {
                let result = recording
                    .export_time_range_new(&destination, range)
                    .map(|count| {
                        if lang.is_en() {
                            format!("Exported {count} packets to {}", destination.display())
                        } else {
                            format!("已导出 {count} 条实收报文至 {}", destination.display())
                        }
                    })
                    .map_err(|error| {
                        if lang.is_en() {
                            format!("Unable to export time range: {error}")
                        } else {
                            format!("无法导出时段：{error}")
                        }
                    });
                let _ = send.send(result);
                wake.request_repaint();
            }) {
            Ok(_) => self.export.receiver = Some(receive),
            Err(error) => {
                self.export.outcome = Some(Err(if lang.is_en() {
                    format!("Unable to start range export: {error}")
                } else {
                    format!("无法启动时段导出：{error}")
                }));
            }
        }
    }

    pub(super) fn poll_export(&mut self) {
        let Some(receive) = &self.export.receiver else {
            return;
        };
        self.export.outcome = Some(match receive.try_recv() {
            Ok(outcome) => outcome,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => Err(crate::i18n::t(
                self.export.lang,
                "Range export interrupted.",
                "导出时段已中断。",
            )
            .into()),
        });
        self.export.receiver = None;
    }

    fn preview(&self, ui: &mut egui::Ui, titled: bool) {
        let lang = crate::i18n::current(ui.ctx());
        let title = crate::i18n::t(lang, "Packet Preview", "报文预览");
        if matches!(self.requested(), Some(ReadRequest::Frame(_))) {
            theme::surfaces::grouped_card(ui, titled.then_some(title), |ui| {
                ui.label(
                    egui::RichText::new(crate::i18n::t(lang, "Reading packet…", "正在读取报文…"))
                        .size(theme::CAPTION_TEXT_SIZE)
                        .color(theme::MUTED),
                );
            });
        } else if let Some(error) = &self.error {
            egui::Frame::new()
                .fill(theme::ERROR_SURFACE)
                .stroke(egui::Stroke::new(
                    1.0_f32,
                    theme::with_alpha(theme::ERROR, 72),
                ))
                .corner_radius(10.0)
                .inner_margin(egui::Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width().max(1.0));
                    ui.label(
                        egui::RichText::new(error)
                            .size(theme::CAPTION_TEXT_SIZE)
                            .color(theme::ERROR),
                    );
                });
        } else if let Some(frame) = &self.frame {
            theme::surfaces::grouped_card(ui, titled.then_some(title), |ui| {
                frame.show(ui);
            });
        } else if !titled {
            theme::surfaces::grouped_card(ui, None, |ui| {
                theme::surfaces::empty_state(
                    ui,
                    crate::i18n::t(lang, "No Packet Selected", "未选择报文"),
                    Some(crate::i18n::t(
                        lang,
                        "Click any packet on the left to preview its metadata and bytes",
                        "点击左侧列表中的任意报文以预览详情与字节",
                    )),
                );
            });
        }
    }

    pub(super) fn show(&mut self, ctx: &egui::Context, can_open_capture: bool) -> ArchiveAction {
        let lang = crate::i18n::current(ctx);
        self.poll_read();
        let mut open = true;
        let mut action = ArchiveAction::Keep;
        let scope = self.capture_scope();
        crate::theme::surfaces::window(
            ctx,
            if scope.is_some() {
                crate::i18n::t(lang, "Indexed Session", "索引会话")
            } else {
                crate::i18n::t(lang, "Recovery Index Cache", "恢复索引缓存")
            },
        )
        .id(egui::Id::new("indexed-archive"))
        .collapsible(true)
        .open(&mut open)
        .default_width(430.0)
        .show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("opened-index-body")
                .max_height((ctx.screen_rect().height() - 120.0).max(160.0))
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    let len = self.len();
                    let (headline, detail, capture_button) = match scope {
                        Some(source::SavedCapture::AuthoritativePcapng) => (
                            if lang.is_en() {
                                format!("Captured Packet Index ({len})")
                            } else {
                                format!("实收报文索引 {len} 条")
                            },
                            crate::i18n::t(
                                lang,
                                "Original capture saved alongside this index",
                                "目录另存有原始抓包",
                            ),
                            Some(crate::i18n::t(lang, "Open Full Capture", "打开完整抓包")),
                        ),
                        Some(source::SavedCapture::DeliveredSession) => (
                            if lang.is_en() {
                                format!("Captured Packet Index ({len})")
                            } else {
                                format!("实收报文索引 {len} 条")
                            },
                            crate::i18n::t(
                                lang,
                                "Capture contains only delivered packets",
                                "抓包只包含已接收的报文",
                            ),
                            Some(crate::i18n::t(
                                lang,
                                "Open Saved Capture",
                                "打开已保存抓包",
                            )),
                        ),
                        None => (
                            if lang.is_en() {
                                format!("Committed Captured Packets ({len})")
                            } else {
                                format!("已提交的实收报文 {len} 条")
                            },
                            crate::i18n::t(
                                lang,
                                "Read-only cache showing the range committed when opened.",
                                "只读缓存，每次打开显示当时已提交的范围。",
                            ),
                            None,
                        ),
                    };
                    theme::surfaces::grouped_card(
                        ui,
                        Some(crate::i18n::t(lang, "Session Overview", "会话概览")),
                        |ui| {
                            ui.label(
                                egui::RichText::new(headline)
                                    .size(14.5)
                                    .color(theme::INK)
                                    .strong(),
                            );
                            ui.add_space(2.0);
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(detail)
                                        .size(theme::CAPTION_TEXT_SIZE)
                                        .color(theme::MUTED),
                                )
                                .wrap(),
                            );
                        },
                    );
                    ui.add_space(4.0);
                    theme::surfaces::grouped_card(
                        ui,
                        Some(crate::i18n::t(lang, "Sample Packet", "报文抽检")),
                        |ui| {
                            ui.horizontal_wrapped(|ui| {
                                theme::control_row(ui);
                                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                                let can_read = self.requested().is_none() && len > 0;
                                ui.label(
                                    egui::RichText::new(crate::i18n::t(
                                        lang,
                                        "Packet #",
                                        "实收编号",
                                    ))
                                    .size(theme::CAPTION_TEXT_SIZE)
                                    .color(theme::MUTED),
                                );
                                ui.add_enabled(
                                    can_read,
                                    egui::DragValue::new(&mut self.number).range(1..=len.max(1)),
                                );
                                if ui
                                    .add_enabled(
                                        can_read,
                                        theme::control_button(crate::i18n::t(
                                            lang,
                                            "Read Packet",
                                            "读取报文",
                                        )),
                                    )
                                    .clicked()
                                {
                                    self.request_frame(self.number, ctx);
                                }
                            });
                        },
                    );
                    let open_workbench_label = crate::i18n::t(
                        lang,
                        "Open in Paged Workbench",
                        "在工作台分页查看",
                    );
                    theme::surfaces::actions(ui, |ui| {
                        if let Some(label) = capture_button {
                            if ui
                                .add_enabled(
                                    can_open_capture,
                                    theme::control_button(open_workbench_label),
                                )
                                .clicked()
                            {
                                action = ArchiveAction::OpenWorkbench;
                            }
                            if theme::prominent_action(ui, label, can_open_capture, theme::ACCENT)
                                .clicked()
                            {
                                action = ArchiveAction::OpenCapture;
                            }
                        } else if theme::prominent_action(
                            ui,
                            open_workbench_label,
                            can_open_capture,
                            theme::ACCENT,
                        )
                        .clicked()
                        {
                            action = ArchiveAction::OpenWorkbench;
                        }
                    });
                    if self.frame.is_some()
                        || self.error.is_some()
                        || matches!(self.requested(), Some(ReadRequest::Frame(_)))
                    {
                        ui.add_space(6.0);
                        self.preview(ui, true);
                    }
                });
        });
        if open {
            action
        } else {
            ArchiveAction::Close
        }
    }
}

impl FramePreview {
    fn show(&self, ui: &mut egui::Ui) {
        let lang = crate::i18n::current(ui.ctx());
        let header = if lang.is_en() {
            format!("Packet #{} · {} / {} B", self.number, self.length, self.original_length)
        } else {
            format!("实收 #{} · {} / {} 字节", self.number, self.length, self.original_length)
        };
        ui.label(
            egui::RichText::new(header)
                .font(numeric_font(ui, 13.5))
                .color(theme::INK)
                .strong(),
        );
        ui.add_space(2.0);
        ui.label(
            egui::RichText::new(
                capture_clock::format_local(self.timestamp_ns, 9, true).unwrap_or_else(|| {
                    crate::i18n::t(lang, "Capture time unknown", "采集时间未知").into()
                }),
            )
            .font(numeric_font(ui, theme::CAPTION_TEXT_SIZE))
            .color(theme::MUTED),
        );
        let (section, interface, linktype) = self.location;
        let loc_text = if lang.is_en() {
            format!("Sec {section} · Iface {interface} · LinkType {linktype}")
        } else {
            format!("段 {section} · 接口 {interface} · 链路类型 {linktype}")
        };
        ui.label(
            egui::RichText::new(loc_text)
                .size(theme::CAPTION_TEXT_SIZE)
                .color(theme::MUTED),
        );
        hairline_divider(ui);
        let prefix_text = if lang.is_en() {
            format!("First {} bytes", self.bytes.len())
        } else {
            format!("前 {} 字节", self.bytes.len())
        };
        ui.label(
            egui::RichText::new(prefix_text)
                .size(theme::CAPTION_TEXT_SIZE)
                .color(theme::MUTED),
        );
        ui.add_space(4.0);
        egui::Frame::new()
            .fill(theme::PAPER)
            .stroke(egui::Stroke::new(1.0_f32, theme::SUBTLE_BORDER))
            .corner_radius(8.0)
            .inner_margin(egui::Margin::symmetric(8, 6))
            .show(ui, |ui| {
                ui.set_width(ui.available_width().max(1.0));
                egui::ScrollArea::both().max_height(180.0).show(ui, |ui| {
                    let mut text = String::new();
                    use std::fmt::Write as _;
                    for (row, bytes) in self.bytes.chunks(16).enumerate() {
                        let _ = write!(text, "{:04X}", row * 16);
                        for byte in bytes {
                            let _ = write!(text, " {byte:02X}");
                        }
                        text.push('\n');
                    }
                    ui.monospace(text.trim_end());
                });
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_analyzer_core::{Capture, Knowledge, Observation, SourceMetadata, StopReason};
    use std::{
        cell::Cell,
        time::{Duration, Instant, SystemTime},
    };

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let unique = SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("pa-v31-workbench-{}-{unique}", std::process::id()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn wait(mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready() {
            assert!(
                Instant::now() < deadline,
                "the background task did not finish"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn label(frame: &egui::FullOutput, expected: &str) -> egui::Rect {
        frame
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text().starts_with(expected) => {
                    let bounds = text.galley.rect.translate(text.pos.to_vec2());
                    shape
                        .clip_rect
                        .expand(0.5)
                        .contains_rect(bounds)
                        .then_some(bounds)
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing visible label {expected:?}"))
    }

    #[test]
    fn v31_workbench_picks_both_bounds_across_pages_and_exports_asynchronously() {
        const ORIGIN_MS: u64 = 1_700_000_000_321;
        let raw = source::sample().raw(0).unwrap();
        let mut session = source::Session::new_live_indexed(SourceMetadata {
            backend: "synthetic index workbench".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                (0..66)
                    .map(|index| {
                        let mut data = raw.clone();
                        *data.last_mut().unwrap() = index;
                        Observation {
                            timestamp_ticks: Some(ORIGIN_MS + u64::from(index)),
                            ticks_per_second: Some(1000),
                            timestamp_offset_seconds: Some(0),
                            section: 0,
                            interface_id: 0,
                            linktype: 1,
                            original_len: data.len() as u32,
                            data,
                        }
                    })
                    .collect(),
            )
            .unwrap();
        session.finish_live(
            StopReason::UserStopped,
            Knowledge::Unknown,
            Knowledge::Known(0),
            Knowledge::Unknown,
        );
        wait(|| session.indexed_checkpoint_status() == source::IndexedCheckpointStatus::Ready);
        let files = TestDirectory::new();
        let snapshot = files.0.join("fixture.paindex");
        session.save_indexed_snapshot_new(&snapshot).unwrap();
        drop(session);
        let mut archive = IndexedArchive::new(source::IndexedRecording::open(&snapshot).unwrap());
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        crate::theme::configure(&mut style);
        crate::platform::configure_fonts(
            &eframe::CreationContext::_new_kittest(ctx.clone()),
            &mut style,
        );
        ctx.set_style(style);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(780.0, 560.0));
        let destination = files.0.join("export");
        let chooser_calls = Cell::new(0);
        let render = |archive: &mut IndexedArchive, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    archive.show_workbench_with(ctx, true, || {
                        chooser_calls.set(chooser_calls.get() + 1);
                        Some(destination.clone())
                    });
                },
            )
        };
        let click = |archive: &mut IndexedArchive, pos| {
            let button = |pressed| egui::Event::PointerButton {
                pos,
                pressed,
                button: egui::PointerButton::Primary,
                modifiers: egui::Modifiers::NONE,
            };
            render(archive, vec![egui::Event::PointerMoved(pos), button(true)]);
            render(archive, vec![button(false)])
        };
        render(&mut archive, Vec::new());
        wait(|| {
            archive.poll_read();
            archive.page.is_some()
        });
        let first = render(&mut archive, Vec::new());
        click(&mut archive, label(&first, "设为起点").center());
        assert!(
            archive.export.start.is_none(),
            "unknown preview cannot set a bound"
        );
        click(&mut archive, label(&first, "导出 PCAPNG…").center());
        assert_eq!(chooser_calls.get(), 0);
        click(&mut archive, label(&first, "#1 · 段 0").center());
        wait(|| {
            archive.poll_read();
            archive.frame.is_some()
        });
        let preview = render(&mut archive, Vec::new());
        click(&mut archive, label(&preview, "设为起点").center());
        let start = archive.export.start.unwrap();
        assert_eq!(start.number, 1);
        let preview = render(&mut archive, Vec::new());
        click(&mut archive, label(&preview, "设为终点").center());
        let identical = render(&mut archive, Vec::new());
        label(&identical, "终点时间须晚于起点。");
        click(&mut archive, label(&identical, "导出 PCAPNG…").center());
        assert_eq!(chooser_calls.get(), 0);

        click(&mut archive, label(&identical, "下一页").center());
        wait(|| {
            archive.poll_read();
            archive
                .page
                .as_ref()
                .is_some_and(|page| page.offset == source::INDEX_PAGE_ROWS)
        });
        let second = render(&mut archive, Vec::new());
        assert!(screen.contains_rect(label(&second, "起点 #1")));
        click(&mut archive, label(&second, "#65 · 段 0").center());
        wait(|| {
            archive.poll_read();
            archive
                .frame
                .as_ref()
                .is_some_and(|frame| frame.number == 65)
        });
        let preview = render(&mut archive, Vec::new());
        click(&mut archive, label(&preview, "设为终点").center());
        let selected = render(&mut archive, Vec::new());
        let clock =
            |ms| capture_clock::format_local(Some(i128::from(ms) * 1_000_000), 9, true).unwrap();
        for expected in [
            "时段 · 左闭右开 · 本地时间".to_owned(),
            format!("起点 #1 · 段 0 · {}", clock(ORIGIN_MS)),
            format!("终点 #65 · 段 0 · {}", clock(ORIGIN_MS + 64)),
        ] {
            assert!(screen.contains_rect(label(&selected, &expected)));
        }

        let (send, receive) = mpsc::sync_channel(1);
        archive.export.receiver = Some(receive);
        let exporting = render(&mut archive, Vec::new());
        label(&exporting, "正在导出实收报文…");
        click(&mut archive, label(&exporting, "导出 PCAPNG…").center());
        assert_eq!(chooser_calls.get(), 0);
        send.send(Ok("synthetic pending status finished".into()))
            .unwrap();
        archive.poll_export();
        let selected = render(&mut archive, Vec::new());
        click(&mut archive, label(&selected, "导出 PCAPNG…").center());
        assert_eq!(chooser_calls.get(), 1);
        assert!(
            archive.export.receiver.is_some(),
            "the action starts a worker"
        );
        wait(|| {
            archive.poll_export();
            archive.export.receiver.is_none()
        });
        assert!(
            matches!(&archive.export.outcome, Some(Ok(message)) if message.starts_with("已导出 64 条实收报文"))
        );
        let finished = render(&mut archive, Vec::new());
        assert!(screen.contains_rect(label(&finished, "已导出 64 条实收报文")));
        assert_eq!(archive.page.as_ref().unwrap().offset, 64);
        let result = Capture::open(destination.with_extension("pcapng")).unwrap();
        assert_eq!(result.packets.len(), 64);
        for (index, packet) in result.packets.iter().enumerate() {
            assert_eq!(
                packet.timestamp_ns,
                Some((i128::from(ORIGIN_MS) + index as i128) * 1_000_000)
            );
            assert_eq!(packet.data.last().copied(), Some(index as u8));
        }
        eprintln!("780×560 indexed workbench: clicked #1 → #65 across pages, worker saved 64 frames; right-bound #65 excluded.");

        let second = render(&mut archive, Vec::new());
        click(&mut archive, label(&second, "#66 · 段 0").center());
        wait(|| archive.poll_frame().is_some_and(|frame| frame.number == 66));
        let frame = render(&mut archive, Vec::new());
        click(&mut archive, label(&frame, "设为终点").center());
        let selected = render(&mut archive, Vec::new());
        click(&mut archive, label(&selected, "查看时段").center());
        wait(|| {
            archive.poll_read();
            archive
                .page
                .as_ref()
                .is_some_and(|page| page.total == 65 && page.offset == 0)
        });
        let first = render(&mut archive, Vec::new());
        label(&first, "实收顺序 · 时段内 65 条");
        click(&mut archive, label(&first, "下一页").center());
        wait(|| {
            archive.poll_read();
            archive.page.as_ref().is_some_and(|page| page.offset == 64)
        });
        let filtered_tail = render(&mut archive, Vec::new());
        label(&filtered_tail, "#65 · 段 0");
        assert_eq!(archive.page.as_ref().unwrap().rows.len(), 1);
        click(&mut archive, label(&filtered_tail, "查看全部").center());
        wait(|| {
            archive.poll_read();
            archive
                .page
                .as_ref()
                .is_some_and(|page| page.total == 66 && page.offset == 0)
        });
        assert!(archive.range.is_none());
        assert_eq!(chooser_calls.get(), 1);

        let selection = archive.export.range().unwrap();
        // Supersede two requests before polling. A ready result is stale too.
        archive.range = Some(selection);
        archive.request_page(0, &ctx);
        archive.range = Some(source::IndexedTimeRange {
            section: 7,
            ..selection
        });
        archive.request_page(0, &ctx);
        assert!(archive.page.is_none());
        wait(|| {
            archive.poll_read();
            assert!(archive.page.as_ref().is_none_or(|page| page.total == 0));
            archive.page.is_some()
        });
        label(&render(&mut archive, Vec::new()), "时段内没有匹配报文。");

        // Reopening creates a new worker bound to a new descriptor set.
        archive.range = Some(selection);
        archive.request_page(0, &ctx);
        let previous_recording = Arc::downgrade(&archive.recording);
        drop(archive);
        let mut reopened = IndexedArchive::new(source::IndexedRecording::open(&snapshot).unwrap());
        reopened.request_page(64, &ctx);
        wait(|| {
            reopened.poll_read();
            reopened.page.is_some() && previous_recording.upgrade().is_none()
        });
        assert_eq!(reopened.page.as_ref().unwrap().total, 66);
        assert_eq!(reopened.page.as_ref().unwrap().rows[1].id, 65);
        eprintln!("780×560 indexed workbench: applied 65-row range, paged exact half-open tail, cleared it, rejected a stale result, reopened without a stale page.");
    }

    #[test]
    fn v31_workbench_range_rejects_empty_cross_section_and_reverse_bounds() {
        let mut export = WorkbenchExport::default();
        assert!(export.range().is_err());
        export.start = Some(ExportBound {
            number: 1,
            section: 1,
            timestamp_ns: 2,
        });
        export.end = Some(ExportBound {
            number: 2,
            section: 2,
            timestamp_ns: 3,
        });
        assert!(export.range().is_err());
        export.end = Some(ExportBound {
            number: 2,
            section: 1,
            timestamp_ns: 1,
        });
        assert!(export.range().is_err());
    }

    #[test]
    fn opened_index_window_scrolls_within_compact_scaled_viewport() {
        let raw = source::sample().raw(0).unwrap();
        let mut session = source::Session::new_live_indexed(SourceMetadata {
            backend: "synthetic index window".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![Observation {
                timestamp_ticks: Some(1_700_000_000_000),
                ticks_per_second: Some(1000),
                timestamp_offset_seconds: Some(0),
                section: 0,
                interface_id: 0,
                linktype: 1,
                original_len: raw.len() as u32,
                data: raw,
            }])
            .unwrap();
        session.finish_live(
            StopReason::UserStopped,
            Knowledge::Unknown,
            Knowledge::Known(0),
            Knowledge::Unknown,
        );
        wait(|| session.indexed_checkpoint_status() == source::IndexedCheckpointStatus::Ready);
        let files = TestDirectory::new();
        let snapshot = files.0.join("compact.paindex");
        session.save_indexed_snapshot_new(&snapshot).unwrap();
        drop(session);

        let mut opened = IndexedArchive::new(source::IndexedRecording::open(&snapshot).unwrap());
        opened.frame = Some(FramePreview {
            number: 1,
            length: 256,
            original_length: 256,
            timestamp_ns: Some(1_700_000_000_000_000_000),
            location: (0, 0, 1),
            bytes: (0..=255).collect(),
        });

        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        crate::theme::configure(&mut style);
        crate::platform::configure_fonts(
            &eframe::CreationContext::_new_kittest(ctx.clone()),
            &mut style,
        );
        ctx.set_style(style);

        // 780x560 physical at 110% scale => ~709x509 logical points.
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(780.0 / 1.1, 560.0 / 1.1));
        for _ in 0..3 {
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |ctx| {
                    let _ = opened.show(ctx, true);
                },
            );
        }

        let window_rect = ctx
            .memory(|m| m.area_rect(egui::Id::new("indexed-archive")))
            .expect("opened index window rect");
        assert!(
            window_rect.height() <= screen.height() + 1.0,
            "opened index window height {} must fit inside {}pt viewport",
            window_rect.height(),
            screen.height()
        );
    }

    #[test]
    fn initial_workbench_page_load_preserves_loaded_frame_and_reports_export_in_progress() {
        let raw = source::sample().raw(0).unwrap();
        let mut session = source::Session::new_live_indexed(SourceMetadata {
            backend: "synthetic frame preservation".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![Observation {
                timestamp_ticks: Some(1_700_000_000_000),
                ticks_per_second: Some(1000),
                timestamp_offset_seconds: Some(0),
                section: 0,
                interface_id: 0,
                linktype: 1,
                original_len: raw.len() as u32,
                data: raw,
            }])
            .unwrap();
        session.finish_live(
            StopReason::UserStopped,
            Knowledge::Unknown,
            Knowledge::Known(0),
            Knowledge::Unknown,
        );
        wait(|| session.indexed_checkpoint_status() == source::IndexedCheckpointStatus::Ready);
        let files = TestDirectory::new();
        let snapshot = files.0.join("preserve.paindex");
        session.save_indexed_snapshot_new(&snapshot).unwrap();
        drop(session);

        let mut archive = IndexedArchive::new(source::IndexedRecording::open(&snapshot).unwrap());
        let ctx = egui::Context::default();
        archive.request_frame(1, &ctx);
        wait(|| archive.poll_frame().is_some());
        assert_eq!(archive.frame.as_ref().unwrap().number, 1);
        assert!(!archive.export_in_progress());

        let (send, receive) = mpsc::sync_channel(1);
        archive.export.receiver = Some(receive);
        assert!(archive.export_in_progress());

        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(780.0, 560.0));
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ctx| {
                archive.show_workbench_with(ctx, true, || None);
            },
        );
        assert_eq!(
            archive.frame.as_ref().map(|f| f.number),
            Some(1),
            "auto-loading page 0 must not wipe an already-loaded frame preview"
        );
        wait(|| {
            archive.poll_read();
            archive.page.is_some()
        });
        assert_eq!(archive.frame.as_ref().map(|f| f.number), Some(1));

        let _ = send.send(Ok("done".into()));
        archive.poll_export();
        assert!(!archive.export_in_progress());
    }
}
