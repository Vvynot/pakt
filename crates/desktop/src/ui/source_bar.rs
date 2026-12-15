//! One menu names the recording on screen. Switching workspaces never starts capture.
use super::*;

const SWITCH_WIDTH: f32 = 106.0;

pub(super) fn set_local_recording(ctx: &egui::Context, active: bool) {
    ctx.data_mut(|data| data.insert_temp(egui::Id::new("pa-local-recording"), active));
}

fn switch_width(ctx: &egui::Context) -> f32 {
    if crate::i18n::is_en(ctx) {
        134.0
    } else {
        SWITCH_WIDTH
    }
}

fn source_switch(ui: &mut egui::Ui, remote: bool, background: Option<bool>) -> bool {
    let lang = crate::i18n::current(ui.ctx());
    let segments = theme::controls::Segments::new(ui, switch_width(ui.ctx()), 2);
    let mut choice = remote;
    for (index, label) in [
        crate::i18n::t(lang, "Local", "本机"),
        crate::i18n::t(lang, "Remote", "远端"),
    ]
    .into_iter()
    .enumerate()
    {
        let destination = index == 1;
        let active = remote == destination;
        let response = segments.item(ui, index, label, active);
        let half = response.rect;
        let painter = ui.painter();
        if let Some(confirmed) = background.filter(|_| !active) {
            let dot = egui::pos2(half.left() + 5.0, half.center().y);
            let message = if confirmed {
                painter.circle_filled(dot, 2.7, theme::ACTIVE);
                if destination {
                    crate::i18n::t(lang, "Remote capture active", "远端正在录制")
                } else {
                    crate::i18n::t(lang, "Local capture active", "本机正在录制")
                }
            } else {
                painter.circle_stroke(dot, 2.6, Stroke::new(1.2_f32, theme::MUTED));
                crate::i18n::t(
                    lang,
                    "Remote capture status unconfirmed; switch to inspect",
                    "远端录制状态待确认，切换后可查看",
                )
            };
            response.clone().on_hover_text(message);
        }
        if response.clicked() {
            choice = destination;
        }
    }
    choice
}

struct DocumentMenu {
    title: String,
    hint: String,
    width: f32,
    unsaved: bool,
    live_recording: bool,
    host: Option<Color32>,
}

impl DocumentMenu {
    fn for_view(
        ctx: &egui::Context,
        source: &ViewedSource,
        unsaved: bool,
        live_recording: bool,
        width: f32,
    ) -> Self {
        let lang = crate::i18n::current(ctx);
        let (kind, title) = source.heading_localized(lang);
        let hint = match source {
            ViewedSource::File(path) | ViewedSource::Evidence(path) => {
                path.to_string_lossy().into_owned()
            }
            ViewedSource::Ready => {
                crate::i18n::t(lang, "Open capture file or sample", "打开抓包或样例").to_owned()
            }
            ViewedSource::Remote(_) => format!(
                "{kind} · {title}\n{}",
                crate::i18n::t(lang, "Sessions & Save", "会话与保存")
            ),
            _ => format!(
                "{kind} · {title}\n{}",
                crate::i18n::t(lang, "Open or Save Capture", "打开或另存抓包")
            ),
        };
        let title = match source {
            ViewedSource::Ready => crate::i18n::t(lang, "File", "文件").to_owned(),
            ViewedSource::Remote(name) if name == "尚未选择会话" || name == "No Session Selected" => {
                crate::i18n::t(lang, "Remote Session", "远端会话").to_owned()
            }
            _ => title.into_owned(),
        };
        Self {
            title,
            hint,
            width,
            unsaved,
            live_recording,
            host: None,
        }
    }

    fn show(self, ui: &mut egui::Ui, contents: impl FnOnce(&mut egui::Ui)) {
        let font = egui::FontId::proportional(theme::CONTROL_TEXT_SIZE);
        let measured = ui
            .painter()
            .layout_no_wrap(self.title.clone(), font.clone(), theme::INK);
        let width = (measured.size().x.ceil() + 48.0).clamp(64.0, self.width.max(64.0));
        let button = theme::control_button("")
            .frame(false)
            .min_size(egui::vec2(width, theme::CONTROL_HEIGHT));
        let menu = egui::menu::menu_custom_button(ui, button, contents);
        let response = menu.response;
        let rect = response.rect;
        let p = ui.painter_at(rect);
        let color = if ui.is_enabled() {
            theme::INK
        } else {
            theme::MUTED
        };
        let highlighted = menu.inner.is_some() || response.hovered();
        let pill_fill = if highlighted {
            theme::SELECTION
        } else {
            theme::CANVAS
        };
        let pill_border = if highlighted {
            theme::ACCENT
        } else {
            theme::HAIRLINE
        };
        p.rect(
            rect,
            f32::from(theme::controls::RADIUS),
            pill_fill,
            Stroke::new(1.0_f32, pill_border),
            egui::StrokeKind::Inside,
        );
        if response.has_focus() {
            theme::focus(&p, rect.shrink(0.5));
        }
        let y = rect.center().y;
        if let Some(status) = self.host {
            let center = egui::pos2(rect.left() + 12., y);
            p.circle_filled(center, 7.0, theme::with_alpha(status, 28));
            p.circle_filled(center, 4.0, status);
        } else if self.live_recording {
            let center = egui::pos2(rect.left() + 12., y);
            p.circle_filled(center, 6.8, theme::with_alpha(theme::ACTIVE, 36));
            p.circle_filled(center, 3.6, theme::ACTIVE);
        } else {
            let origin = egui::pos2(rect.left() + 7.0, y - 7.0);
            let point = |x, y| origin + egui::vec2(x, y);
            let stroke = Stroke::new(1.25_f32, theme::MUTED);
            p.add(egui::Shape::closed_line(
                vec![
                    point(0.0, 0.0),
                    point(7.0, 0.0),
                    point(11.0, 4.0),
                    point(11.0, 14.0),
                    point(0.0, 14.0),
                ],
                stroke,
            ));
            p.add(egui::Shape::line(
                vec![point(7.0, 0.0), point(7.0, 4.0), point(11.0, 4.0)],
                stroke,
            ));
            for row in [7.0, 10.0] {
                p.line_segment([point(2.5, row), point(8.5, row)], stroke);
            }
            if self.unsaved {
                p.circle_filled(point(11.0, 13.0), 4.0, pill_fill);
                p.circle_filled(point(11.0, 13.0), 3.0, theme::ACCENT);
            }
        }
        let label = Rect::from_min_max(
            rect.min + egui::vec2(25.0, 0.0),
            rect.max - egui::vec2(20.0, 0.0),
        );
        theme::line(&p, label, &self.title, font, color, egui::Align::Min);
        let icon = Rect::from_center_size(
            egui::pos2(rect.right() - 11., y),
            Vec2::splat(theme::metrics::ICON),
        );
        theme::controls::chevron(ui, icon, theme::MUTED, menu.inner.is_some());
        let lang = crate::i18n::current(ui.ctx());
        let enabled = ui.is_enabled();
        let menu_kind = if self.host.is_some() {
            crate::i18n::t(lang, "Remote host & sessions", "远端主机与会话")
        } else {
            crate::i18n::t(lang, "File menu", "文件菜单")
        };
        let title = &self.title;
        response.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::WidgetType::Button,
                enabled,
                format!("{menu_kind} · {title}"),
            )
        });
        response
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(self.hint);
    }
}

impl Analyzer {
    fn document_actions(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        can_change: bool,
        indexed_workbench: bool,
        menu: DocumentMenu,
    ) {
        let shortcut = egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::O);
        let save_shortcut = egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::S);
        let save_capture = !indexed_workbench
            && (!self.workspace_remote || self.can_save_remote_capture())
            && (!self.session.packets.is_empty()
                || self
                    .viewport_provider
                    .as_ref()
                    .is_some_and(viewport_provider::ViewportProvider::is_local)
                || matches!(
                    self.viewed_source,
                    ViewedSource::File(_) | ViewedSource::Evidence(_) | ViewedSource::Capture(_)
                ));
        let accepts_file_shortcuts = self.pending.is_none()
            && self.pending_selection_export.is_none()
            && !self.show_settings
            && !self.command_palette.open
            && !self.show_custom_tracks
            && !self.remote.open
            && !ctx.wants_keyboard_input()
            && !ctx.data(|d| {
                d.get_temp::<bool>(egui::Id::new("structured-filter-popup-open"))
                    .unwrap_or(false)
            })
            && ctx.memory(|memory| memory.top_modal_layer().is_none() && !memory.any_popup_open());
        if can_change
            && accepts_file_shortcuts
            && ctx.input_mut(|input| input.consume_shortcut(&shortcut))
        {
            self.request_action(Action::Open, ctx);
        }
        let can_save_capture = self.can_start_capture_save();
        if accepts_file_shortcuts
            && can_save_capture
            && save_capture
            && ctx.input_mut(|input| input.consume_shortcut(&save_shortcut))
        {
            self.save_dialog(ctx, None);
        }
        let local_paged = self
            .viewport_provider
            .as_ref()
            .is_some_and(|p| p.is_local());
        let lang = crate::i18n::current(ctx);
        ui.add_enabled_ui(
            can_change || local_paged || (save_capture && can_save_capture),
            |ui| {
                menu.show(ui, |ui| {
                    theme::controls::menu_layout(ui, 12);
                    let open = theme::controls::menu_item(crate::i18n::t(
                        lang,
                        "Open File…",
                        "打开抓包文件…",
                    ))
                    .shortcut_text(ctx.format_shortcut(&shortcut));
                    if ui.add_enabled(can_change, open).clicked() {
                        self.request_action(Action::Open, ctx);
                        ui.close_menu();
                    }
                    if ui
                        .add_enabled(
                            can_change,
                            theme::controls::menu_item(crate::i18n::t(
                                lang,
                                "Open Indexed Session…",
                                "打开索引会话…",
                            )),
                        )
                        .clicked()
                    {
                        self.execute_action(Action::OpenIndex, ctx);
                        ui.close_menu();
                    }
                    if ui
                        .add_enabled(
                            can_change,
                            theme::controls::menu_item(crate::i18n::t(
                                lang,
                                "Recover Index Cache…",
                                "恢复索引缓存…",
                            )),
                        )
                        .clicked()
                    {
                        self.execute_action(Action::RecoverIndex, ctx);
                        ui.close_menu();
                    }
                    let save_index = self.session.indexed_checkpoint_status()
                        == source::IndexedCheckpointStatus::Ready;
                    let show_report_actions = self.has_analysis_report_source();
                    if save_capture || save_index || show_report_actions {
                        ui.separator();
                        if save_capture
                            && ui
                                .add_enabled(
                                    can_save_capture,
                                    theme::controls::menu_item(crate::i18n::t(
                                        lang,
                                        "Save Capture…",
                                        "另存抓包…",
                                    ))
                                    .shortcut_text(ctx.format_shortcut(&save_shortcut)),
                                )
                                .on_hover_text(crate::i18n::t(
                                    lang,
                                    "Save the full capture to a new file",
                                    "将完整抓包另存为新文件",
                                ))
                                .clicked()
                        {
                            self.save_dialog(ctx, None);
                            ui.close_menu();
                        }
                        if save_index
                            && ui
                                .add_enabled(
                                    can_change,
                                    theme::controls::menu_item(crate::i18n::t(
                                        lang,
                                        "Save Indexed Session…",
                                        "另存索引会话…",
                                    )),
                                )
                                .clicked()
                        {
                            self.indexed_save_dialog(ctx);
                            ui.close_menu();
                        }
                        if show_report_actions {
                            let blocker = self.analysis_report_blocker();
                            let export_blocker = blocker.as_deref().or(self
                                .analysis_report_export_pending()
                                .then_some(crate::i18n::t(
                                    lang,
                                    "Exporting Markdown report…",
                                    "正在导出 Markdown 报告…",
                                )));
                            for (label, disabled, action) in [
                                (
                                    crate::i18n::t(lang, "Copy Analysis Summary", "复制分析摘要"),
                                    blocker.as_deref(),
                                    inspector_ui::ReportAction::CopyReportMarkdown,
                                ),
                                (
                                    crate::i18n::t(
                                        lang,
                                        "Export Report…",
                                        "导出分析报告（Markdown）…",
                                    ),
                                    export_blocker,
                                    inspector_ui::ReportAction::ExportReportMarkdown,
                                ),
                            ] {
                                if ui
                                    .add_enabled(
                                        disabled.is_none(),
                                        theme::controls::menu_item(label),
                                    )
                                    .on_disabled_hover_text(disabled.unwrap_or_default())
                                    .clicked()
                                {
                                    self.handle_analysis_report_action(ctx, action);
                                    ui.close_menu();
                                }
                            }
                        }
                    }
                    ui.separator();
                    if ui
                        .add_enabled(
                            can_change,
                            theme::controls::menu_item(crate::i18n::t(
                                lang,
                                "Sample Capture (7 frames)",
                                "课程样例（7 帧）",
                            )),
                        )
                        .clicked()
                    {
                        self.request_action(Action::Coursework, ctx);
                        ui.close_menu();
                    }
                    if ui
                        .add_enabled(
                            can_change,
                            theme::controls::menu_item(crate::i18n::t(
                                lang,
                                "Demo Data",
                                "演示数据",
                            )),
                        )
                        .clicked()
                    {
                        self.request_action(Action::Demo, ctx);
                        ui.close_menu();
                    }
                });
            },
        );
    }

    pub(super) fn source_bar(
        &mut self,
        ctx: &egui::Context,
        indexed_workbench: bool,
        can_change: bool,
    ) {
        let lang = crate::i18n::current(ctx);
        let capture_available = self.capture.capabilities().available;
        egui::TopBottomPanel::top("source-heading")
            .frame(theme::controls::frame(theme::TOOLBAR))
            .show_separator_line(false)
            .show(ctx, |ui| {
                theme::control_row(ui);
                ui.spacing_mut().item_spacing.x = theme::CONTROL_GAP;
                let spacing = ui.spacing().item_spacing.x;
                let capture_width = if self.remote.open {
                    // The remote action includes a compact interface selector.
                    (if lang.is_en() { 244.0 } else { 190.0 }) + spacing
                } else if capture_available {
                    theme::control_width(ui, crate::i18n::t(lang, "Start Capture", "正在处理…"))
                        .max(
                            theme::control_width(
                                ui,
                                crate::i18n::t(lang, "Stop Capture", "停止采集"),
                            ) + 13.0,
                        )
                        + spacing
                } else {
                    0.0
                };
                let settings_label = crate::i18n::t(lang, "Settings", "设置");
                let available = ui.available_width()
                    - capture_width
                    - switch_width(ctx)
                    - theme::control_width(ui, settings_label)
                    - 5.0 * spacing;
                let width = available.clamp(64.0, 560.0);
                let local_recording = if !self.remote.open {
                    let active = self.capture.phase() == platform::CapturePhase::Capturing;
                    set_local_recording(ctx, active);
                    active
                } else {
                    false
                };
                let document = if self.remote.open {
                    self.remote.sync_active_target_os();
                    let (title, status) = self.remote.header_title(ctx);
                    DocumentMenu {
                        title,
                        hint: format!(
                            "{} · {}\n{}",
                            self.remote.configured_host(),
                            self.remote.source_status_localized(lang),
                            crate::i18n::t(lang, "Hosts, Sessions & Save", "主机、会话与保存")
                        ),
                        width,
                        unsaved: false,
                        live_recording: false,
                        host: Some(status),
                    }
                } else {
                    DocumentMenu::for_view(
                        ctx,
                        &self.viewed_source,
                        self.unsaved,
                        local_recording,
                        width,
                    )
                };
                let mut manage_hosts = false;
                ui.horizontal(|ui| {
                    if self.remote.open {
                        let save =
                            egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::S);
                        if (self.can_save_remote_capture() || self.remote.can_save_recording())
                            && self.can_start_capture_save()
                            && self.pending.is_none()
                            && self.pending_selection_export.is_none()
                            && !self.show_settings
                            && !self.command_palette.open
                            && !self.show_custom_tracks
                            && !ctx.wants_keyboard_input()
                            && !ctx.data(|d| {
                                d.get_temp::<bool>(egui::Id::new("structured-filter-popup-open"))
                                    .unwrap_or(false)
                            })
                            && ctx.memory(|memory| {
                                memory.top_modal_layer().is_none() && !memory.any_popup_open()
                            })
                            && ctx.input_mut(|input| input.consume_shortcut(&save))
                        {
                            if self.remote.can_save_recording() {
                                self.remote.save_recording();
                            } else {
                                self.save_dialog(ctx, None);
                            }
                        }
                        document.show(ui, |ui| {
                            theme::controls::compact_row(ui);
                            ui.set_max_width((ctx.screen_rect().width() - 32.0).clamp(
                                180.0,
                                if self.remote.is_connected()
                                    || self.remote.error_message().is_some()
                                {
                                    480.0
                                } else {
                                    244.0
                                },
                            ));
                            ui.set_min_width(178.0);
                            ui.add_enabled_ui(self.capture_save.is_none(), |ui| {
                                manage_hosts = self.remote.host_actions(ui, ctx);
                            });
                            if !self.remote.is_connected() {
                                return;
                            }
                            ui.separator();
                            ui.add_enabled_ui(self.capture_save.is_none(), |ui| {
                                self.remote.session_menu(ui, ctx);
                            });
                            let can_save = self.can_save_remote_capture();
                            if can_save
                                && !self.remote.can_save_recording()
                                && ui
                                    .add_enabled(
                                        can_save && self.can_start_capture_save(),
                                        theme::controls::menu_item(crate::i18n::t(
                                            lang,
                                            "Save Capture…",
                                            "另存抓包…",
                                        )),
                                    )
                                    .on_disabled_hover_text(if self.remote_header_only {
                                        remote_header_only_hint(ctx)
                                    } else {
                                        crate::i18n::t(
                                            lang,
                                            "Click the session name in the top left to save the full recording or browse sealed segments.",
                                            "点左上角的会话名称保存整次录制，或查看已封存片段。",
                                        )
                                    })
                                    .clicked()
                            {
                                self.save_dialog(ctx, None);
                                ui.close_menu();
                            }
                            if self.remote.selected_source().is_some()
                                && ui
                                    .add_enabled(
                                        self.capture_save.is_none(),
                                        theme::controls::menu_item(crate::i18n::t(
                                            lang,
                                            "Reload Current Session",
                                            "重新加载当前会话",
                                        )),
                                    )
                                    .clicked()
                            {
                                ctx.data_mut(|data| {
                                    data.insert_temp(egui::Id::new("remote-reload"), true)
                                });
                                ui.close_menu();
                            }
                        });
                    } else {
                        self.document_actions(ui, ctx, can_change, indexed_workbench, document);
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let settings_resp = ui
                            .scope(|ui| {
                                let widgets = &mut ui.visuals_mut().widgets;
                                widgets.inactive.weak_bg_fill = theme::CANVAS;
                                widgets.inactive.bg_fill = theme::CANVAS;
                                widgets.inactive.bg_stroke = Stroke::new(1.0_f32, theme::HAIRLINE);
                                widgets.hovered.weak_bg_fill = theme::ROLL_OVER;
                                widgets.hovered.bg_fill = theme::ROLL_OVER;
                                widgets.hovered.bg_stroke =
                                    Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 140));
                                ui.add(
                                    theme::control_button(settings_label)
                                        .selected(self.show_settings),
                                )
                            })
                            .inner
                            .on_hover_cursor(egui::CursorIcon::PointingHand);
                        if settings_resp.has_focus() {
                            theme::focus(ui.painter(), settings_resp.rect);
                        }
                        if settings_resp.clicked() {
                            self.show_settings = true;
                        }
                        let background = if self.remote.open {
                            ctx.data(|d| d.get_temp::<bool>(egui::Id::new("pa-local-recording")))
                                .filter(|active| *active)
                        } else {
                            self.remote.background_recording_known()
                        };
                        let remote = source_switch(ui, self.remote.open, background);
                        if self.remote.open {
                            if !self.awaiting_input() {
                                manage_hosts |= self.remote.header_command(ui, ctx);
                            }
                        } else if capture_available && !self.awaiting_input() {
                            self.capture_action(ui, ctx);
                        }
                        if manage_hosts {
                            self.show_settings = true;
                            settings::select_topic(ctx, settings::Topic::Remote);
                        }
                        if remote != self.remote.open {
                            self.show_settings = false;
                            self.clear_pending_storage_confirmations();
                            if remote {
                                self.drawer_open = false;
                            }
                            self.remote.open = remote;
                            ctx.request_repaint();
                        }
                    });
                });
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recording_dot_never_changes_switch_layout_or_switches_the_source() {
        let ctx = egui::Context::default();
        let mut anchor = None;
        for remote in [false, true] {
            for state in [None, Some(true), Some(false)] {
                let _ = ctx.run(egui::RawInput::default(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            assert_eq!(source_switch(ui, remote, state), remote);
                            let pos = ui.next_widget_position();
                            assert_eq!(*anchor.get_or_insert(pos), pos);
                        });
                    });
                });
            }
        }
    }

    #[test]
    fn document_menu_with_accesskit_enabled_does_not_deadlock() {
        let ctx = egui::Context::default();
        ctx.enable_accesskit();
        crate::i18n::set(&ctx, crate::i18n::Language::En);
        for host in [None, Some(theme::ACTIVE)] {
            let out = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let menu = DocumentMenu {
                        title: "sample.pcapng".into(),
                        hint: "Sample capture".into(),
                        width: 240.0,
                        unsaved: false,
                        live_recording: false,
                        host,
                    };
                    menu.show(ui, |ui| {
                        let _ = ui.label("Menu item");
                    });
                });
            });
            assert!(
                out.platform_output.accesskit_update.is_some(),
                "AccessKit tree update must be produced without deadlocking"
            );
        }
    }
}
