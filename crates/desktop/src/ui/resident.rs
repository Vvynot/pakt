//! Workbench side of the menu controller. The parent acknowledges the
//! in-memory restore point before the child releases native drawing resources.
use super::*;
use crate::resident::{Resume, SavedLane, SavedScope};
use presentation::Closing;
use source::packet_filter::codec;

impl Analyzer {
    fn resume_point(&self, ctx: &egui::Context) -> Option<Resume> {
        let provider = self
            .viewport_provider
            .as_ref()
            .filter(|p| p.is_active_recording())?;
        let page = match self.main_view {
            MainView::Packets => "packets",
            MainView::Topology => "topology",
            MainView::Diagnostics => match self.diagnostics_mode {
                inspector_ui::AnalysisMode::Connections => "connections",
                inspector_ui::AnalysisMode::Transactions => "transactions",
                _ => "diagnostics",
            },
        };
        let scope = match &self.track_scope {
            TrackScope::Overall => SavedScope::All,
            TrackScope::Custom(id) => {
                SavedScope::Lane(self.custom_tracks.iter().position(|t| t.id == *id)?)
            }
            TrackScope::App(application) => SavedScope::Process(application.clone()),
            TrackScope::RecordedName(_, name) => SavedScope::ProcessName(name.clone()),
        };
        let lanes = self
            .custom_tracks
            .iter()
            .map(|t| SavedLane {
                name: t.custom_name.clone(),
                rule: codec::encode(&t.filter),
                visible: t.visible,
                pin_to_status_bar: t.pin_to_status_bar,
                connection: t.flow_key.is_some(),
            })
            .collect();
        Some(Resume {
            view: self.view,
            follow: self.follow_live,
            selection: self.selection,
            section: self.session.active_section,
            page: page.into(),
            filter: codec::encode(&self.packet_filters),
            search: self.packet_quick_search.clone(),
            scope,
            lanes,
            expanded: self.timeline_tracks_expanded,
            comparison: self.investigation.comparing,
            baseline: self
                .investigation
                .reference
                .filter(|(section, _)| *section == self.session.active_section)
                .map(|(_, span)| span),
            dimension: self.investigation.dimension,
            previous_view: self.previous_view,
            replay: self.replay_active,
            playhead: self.playhead,
            step: provider
                .exact_step()
                .map(|point| (point.time_ns, point.packet_id)),
            focus: self
                .selected
                .map(|id| id as u64 + 1)
                .filter(|&id| id <= provider.through_id),
            field: self.selected_field,
            inspector: self.drawer_open,
            filter_panel_open: self.filter_panel_open,
            inspector_embedded: self.inspector_embedded,
            timeline_bytes_mode: timeline_ui::byte_mode(ctx),
            show_all: self.show_all_packets(ctx),
            origin: provider.bounds.first_ns,
        })
    }
    fn restore_menu_view(&mut self, ctx: &egui::Context, state: Resume) -> Result<(), String> {
        use crate::remote::range_view::ReplayPoint;
        let filters = codec::decode(&state.filter)?;
        let lanes = state
            .lanes
            .into_iter()
            .map(|v| codec::decode(&v.rule).map(|f| (v, f)))
            .collect::<Result<Vec<_>, _>>()?;
        let provider = self.viewport_provider.as_mut().ok_or_else(|| {
            crate::i18n::tr(ctx, "No recording data received yet", "尚未收到录制数据")
        })?;
        if state.section != self.session.active_section {
            provider.select_local_section(state.section)?;
            self.session.select_section(state.section);
        }
        let delta = (i128::from(state.origin) - i128::from(provider.bounds.first_ns)) as f64 / 1e9;
        let shift = |(l, r): (f64, f64)| (l + delta, r + delta);
        let span = (state.view.1 - state.view.0).max(navigation::MIN_SPAN);
        self.follow_live = state.follow && provider.is_appending() && !state.replay;
        self.view = if self.follow_live {
            navigation::latest(provider.bounds.duration_seconds(), span, LIVE_TAIL_FRACTION)
        } else {
            shift(state.view)
        };
        self.previous_view = state.previous_view.map(shift);
        self.selection = state.selection.map(shift);
        self.playing = false;
        self.playhead = if self.follow_live {
            provider.bounds.duration_seconds()
        } else {
            state.playhead + delta
        };
        self.replay_active = state.replay;
        provider.restore_step(
            state
                .step
                .map(|(time_ns, packet_id)| ReplayPoint { time_ns, packet_id }),
        );
        self.replay_cursor = provider.exact_step().map(|p| {
            (
                (p.time_ns - i128::from(provider.bounds.first_ns)) as f64 / 1e9,
                (p.packet_id - 1) as usize,
            )
        });
        // File-scoped IDs must be reallocated in this viewer. Match an existing
        // saved rule only once, retaining separate identical pinned tracks.
        let mut ids = Vec::with_capacity(lanes.len());
        for (lane, rule) in lanes {
            let existing = self
                .custom_tracks
                .iter()
                .find(|t| t.filter == rule && t.custom_name == lane.name && !ids.contains(&t.id))
                .map(|t| t.id);
            let connection = lane
                .connection
                .then(|| rule.required_transport_flow().copied())
                .flatten();
            let id = existing
                .unwrap_or_else(|| self.add_custom_track(lane.name.unwrap_or_default(), rule));
            if let Some(track) = self.custom_tracks.iter_mut().find(|t| t.id == id) {
                track.flow_key = connection
            }
            self.set_custom_track_visible(id, lane.visible);
            self.set_custom_track_status_bar(id, lane.pin_to_status_bar);
            ids.push(id);
        }
        self.track_scope = match state.scope {
            SavedScope::All => TrackScope::Overall,
            SavedScope::Lane(index) => TrackScope::Custom(*ids.get(index).ok_or_else(|| {
                crate::i18n::tr(ctx, "Matching track not found", "对应轨道没有找到")
            })?),
            SavedScope::Process(app) => TrackScope::App(app),
            SavedScope::ProcessName(name) => {
                let id = egui::Id::new(("reported-owner", &name)).value();
                TrackScope::RecordedName(id, name)
            }
        };
        self.timeline_tracks_expanded = state.expanded;
        self.packet_quick_search = state.search;
        self.apply_packet_filters(filters);
        self.rebuild_filter();
        workbench_integration::sync_packet_filter(
            ctx,
            self.session_generation,
            &self.packet_filters,
        );
        use inspector_ui::AnalysisMode::*;
        self.switch_analysis(
            ctx,
            match state.page.as_str() {
                "packets" => Packets,
                "connections" => Connections,
                "transactions" => Transactions,
                "diagnostics" => Diagnostics,
                _ => Topology,
            },
        );
        self.investigation.comparing = state.comparison;
        self.investigation.reference = state.baseline.map(|span| (state.section, span));
        self.investigation.dimension = state.dimension;
        self.filter_panel_open = state.filter_panel_open;
        self.inspector_embedded = state.inspector_embedded;
        timeline_ui::set_timeline_metric(
            ctx,
            if state.timeline_bytes_mode {
                timeline_ui::TimelineMetric::BytesPerSecond
            } else {
                timeline_ui::TimelineMetric::PacketsPerSecond
            },
        );
        ctx.data_mut(|d| {
            d.insert_temp(
                egui::Id::new(("show-all-packets", self.session_generation)),
                state.show_all,
            )
        });
        if let Some(id) = state.focus.filter(|&id| id > 0) {
            let idx = (id - 1) as usize;
            self.selected = Some(idx);
            if state.inspector {
                self.open_inspector_frame(idx, false);
            }
            self.selected_field = state.field;
            if self.main_view == MainView::Packets && !state.follow {
                let provider = self.viewport_provider.as_mut().unwrap();
                provider.select_local_packet_id(id)?;
                provider.reveal_selected_on_ready(id);
                self.pending_scroll_to_selected = Some(idx);
            }
        }
        Ok(())
    }
    fn pending_writes(&self) -> bool {
        self.capture_save.is_some()
            || self.selection_export_rx.is_some()
            || self.indexed_save_rx.is_some()
            || self
                .opened_index
                .as_ref()
                .is_some_and(IndexedArchive::export_in_progress)
            || self.managed_capture_busy()
            || !self.analysis_report_jobs.is_empty()
    }
    fn open_external_capture_path(&mut self, path: PathBuf, ctx: &egui::Context) {
        self.remote.open = false;
        if self.capture_busy() {
            self.status = crate::i18n::tr(
                ctx,
                "Stop capture before opening a capture file.",
                "请先停止采集并等待数据处理完成，再打开抓包文件。",
            )
            .into();
            return;
        }
        if self.open_rx.is_some() || self.indexed_save_rx.is_some() || self.capture_save.is_some() {
            self.status = crate::i18n::tr(
                ctx,
                "Another file operation is in progress; please wait.",
                "正在处理当前文件任务，请稍候。",
            )
            .into();
            return;
        }
        if self.pending.is_some() {
            return;
        }
        self.pending_dropped_open = Some(path);
        self.request_action(Action::OpenDropped, ctx);
        if !matches!(self.pending, Some(Action::OpenDropped)) {
            self.pending_dropped_open = None;
        }
        ctx.request_repaint();
    }
}
impl SharedAnalyzer {
    pub(super) fn update_menu(&mut self, ctx: &egui::Context) -> bool {
        if self.local.capture.companion.is_none() {
            return false;
        }
        let mut settings = presentation::current(ctx);
        let effects = self
            .local
            .capture
            .companion
            .as_mut()
            .unwrap()
            .pump(
                crate::resident::MenuBarStyle::from(settings.effective_menu_bar_style()),
                settings.show_menu_bar,
                settings.disk_reserve.gib(),
            );
        if let Some(style) = effects.style_changed {
            let next_style = match style {
                crate::resident::MenuBarStyle::IconOnly => presentation::MenuBarStyle::IconOnly,
                crate::resident::MenuBarStyle::TotalRate => presentation::MenuBarStyle::TotalRate,
                crate::resident::MenuBarStyle::DualRate => presentation::MenuBarStyle::DualRate,
            };
            presentation::change(ctx, |p| p.set_menu_bar_style(next_style));
            settings = presentation::current(ctx);
            ctx.request_repaint();
        }
        if effects.drain_again {
            ctx.request_repaint();
        }
        let local = &mut self.local;
        for event in effects.events {
            let prev_session = local
                .viewport_provider
                .as_ref()
                .filter(|p| p.is_active_recording())
                .map(|p| p.source.session.clone());
            let (new_source, published_session) = match &event {
                platform::CaptureEvent::CommittedPaged { recording, .. } => (
                    Some(recording.source.clone()),
                    Some(recording.source.session.clone()),
                ),
                platform::CaptureEvent::FinishedPaged { source, .. } => {
                    (Some(source.clone()), None)
                }
                _ => (None, None),
            };
            if let Some(source) = new_source {
                if !local.capture.interfaces.contains(&source.interface) {
                    local.capture.interfaces.push(source.interface.clone());
                }
                local.capture.interface = source.interface.clone();
                local.active_paged_source = Some(source);
            }
            local.handle_capture_event(event);
            if let Some(session) = published_session {
                let switched = local
                    .viewport_provider
                    .as_ref()
                    .is_some_and(|p| p.is_active_recording() && p.source.session == session)
                    && prev_session.as_deref() != Some(session.as_str());
                if switched {
                    if let Some(client) = local.capture.companion.as_mut() {
                        let _ = client.release_previous(session);
                    }
                }
            }
        }
        if let Some(resume) = effects.resume {
            if let Err(e) = local.restore_menu_view(ctx, resume) {
                local.status = if crate::i18n::is_en(ctx) {
                    format!("Reattached recording; some view state was not restored. {e}")
                } else {
                    format!("已接回录制，部分视图未恢复。{e}")
                };
            }
        }
        if let Some(path) = effects.saved {
            let same = local
                .capture
                .companion
                .as_ref()
                .and_then(|v| v.session())
                .is_some_and(|s| {
                    local
                        .viewport_provider
                        .as_ref()
                        .is_some_and(|p| p.source.session == s)
                });
            if same {
                local.unsaved = false;
            }
            local.status = if crate::i18n::is_en(ctx) {
                format!("Saved to {}", path.display())
            } else {
                format!("已保存到 {}", path.display())
            };
        }
        if let Some(e) = effects.issue {
            local.status = e;
        }
        if effects.front
            || effects.minute
            || effects.open_page.is_some()
            || effects.open_file.is_some()
            || effects.focus_watch_rule.is_some()
        {
            self.reveal_mac_workbench(ctx);
        }
        let local = &mut self.local;
        if effects.minute {
            if let Some(provider) = local
                .viewport_provider
                .as_mut()
                .filter(|p| p.is_active_recording())
            {
                local.remote.open = false;
                local.follow_live = false;
                provider.clear_step();
                let end = provider.bounds.duration_seconds().max(navigation::MIN_SPAN);
                local.view = ((end - 60.).max(0.), end);
                local.selection = None;
                local.playhead = end;
                local.investigation.comparing = false;
                local.playing = false;
                local.replay_active = false;
                local.replay_cursor = None;
                local.live_frame = None;
                local.rebuild_filter();
            }
        }
        if let Some(page) = effects.open_page {
            local.remote.open = false;
            local.switch_analysis(
                ctx,
                match page.as_str() {
                    "topology" => inspector_ui::AnalysisMode::Topology,
                    "diagnostics" => inspector_ui::AnalysisMode::Diagnostics,
                    "packets" => inspector_ui::AnalysisMode::Packets,
                    _ => inspector_ui::AnalysisMode::Topology,
                },
            );
        }
        if let Some(path) = effects.open_file {
            local.open_external_capture_path(PathBuf::from(path), ctx);
        }
        let mut tracks_changed = local.apply_unpinned_watch_ids(&effects.unpinned_watch_ids);
        tracks_changed |= local.apply_menu_pinned_rules(&effects.menu_pinned_rules);
        if tracks_changed {
            local.sync_workbench_preferences(ctx);
            ctx.request_repaint();
        }
        if let Some(rule_json) = effects.focus_watch_rule {
            local.remote.open = false;
            if let Ok(filter) = codec::decode(&rule_json) {
                if let Some(id) = local
                    .custom_tracks
                    .iter()
                    .find(|track| track.filter == filter)
                    .map(|track| track.id)
                {
                    local.set_custom_track_visible(id, true);
                    local.reveal_custom_track = Some(id);
                    local.timeline_tracks_expanded = true;
                }
                local.packet_quick_search.clear();
                local.set_scope(TrackScope::Overall);
                local.apply_packet_filters(filter);
                local.rebuild_filter();
                workbench_integration::sync_packet_filter(
                    ctx,
                    local.session_generation,
                    &local.packet_filters,
                );
                workbench_integration::invalidate(ctx, local.session_generation);
                ctx.request_repaint();
            }
        }
        if local.workbench_preferences_writable(ctx) || !local.custom_tracks.is_empty() {
            let watches = local.compiled_status_watches();
            if let Some(client) = local
                .capture
                .companion
                .as_mut()
                .filter(|client| !client.detached() && client.has_snapshot())
            {
                client.sync_watches(watches);
            }
        }
        #[cfg(feature = "qa-resident")]
        let lab = menu_check::step(local, ctx);
        let blocked = local.remote.has_pending_download()
            || local.pending_writes()
            || self
                .remote_pane
                .as_ref()
                .is_some_and(Analyzer::pending_writes);
        let capture_busy = local.capture_busy();
        let wants_close = ctx.input(|i| i.viewport().close_requested());
        // Snapshot serialization belongs on a close action only. In particular
        // avoid allocating and encoding all tag predicates on every hover.
        let closing = wants_close || local.capture.companion.as_ref().is_some_and(|c| c.prompt);
        let saved = if closing {
            local.resume_point(ctx)
        } else {
            None
        };
        let reveal_for_blocked_quit = {
            let client = self.local.capture.companion.as_mut().unwrap();
            // Menu Quit can arrive in the middle of a long export. Deliver the
            // close cleanly without bouncing into a hidden unsaved-capture modal.
            if effects.quit && !client.phase().active() {
                client.quit_requested = true;
                blocked
            } else {
                false
            }
        };
        if reveal_for_blocked_quit {
            self.reveal_mac_workbench(ctx);
        }
        let local = &mut self.local;
        let client = local.capture.companion.as_mut().unwrap();
        if client.quit_requested && !blocked && !client.phase().active() {
            client.quit_requested = false;
            local.unsaved = false;
            local.pending = None;
            local.drawer_presenter.shutdown();
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return true;
        }
        if let Some(session) = local
            .viewport_provider
            .as_ref()
            .map(|p| p.source.session.as_str())
        {
            if let Some(synced) = client.sync_markers_for_session(session) {
                local.markers_ns = synced;
            }
        }
        if client.close_ticket.is_some() && wants_close {
            crate::platform_window::cancel_close_and_reveal(ctx);
            return true;
        }
        let should_quit_resident = !local.remote.has_pending_download()
            && local.remote.background_recording_known().is_none()
            && (!settings.show_menu_bar || settings.idle_close == presentation::IdleClose::QuitApp);
        if client.can_close && !blocked {
            if !client.close_is_detach && should_quit_resident {
                let _ = client.request_quit();
            }
            local.unsaved = false;
            local.pending = None;
            local.drawer_presenter.shutdown();
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return true;
        }
        if client.detached() {
            return false;
        }
        let active = client.phase() == platform::CapturePhase::Capturing;
        if effects.quit && client.phase().active() {
            client.wait_to_quit();
        }
        if !active
            && !client.phase().active()
            && !capture_busy
            && wants_close
            && !blocked
            && !local.unsaved
            && local.pending.is_none()
            && should_quit_resident
        {
            let _ = client.request_quit();
        }
        if wants_close && active && !blocked {
            crate::platform_window::cancel_close_and_reveal(ctx);
            // This request belongs to the recorder dialog. It must not also
            // open the legacy discard dialog in either workspace.
            let id = ctx.viewport_id();
            ctx.input_mut(|i| {
                if let Some(info) = i.raw.viewports.get_mut(&id) {
                    info.events
                        .retain(|v| !matches!(v, egui::ViewportEvent::Close))
                }
            });
            client.prompt = true;
        }
        if !active {
            client.prompt = false
        }
        if !client.prompt {
            return false;
        }
        let mut choice = if !settings.show_menu_bar && settings.close == Closing::Background {
            Closing::Ask
        } else {
            settings.close
        };
        #[cfg(feature = "qa-resident")]
        if lab {
            choice = Closing::Background;
        }
        if choice == Closing::Ask {
            let save_id = egui::Id::new("resident-close-save-on-stop");
            let mut save_on_stop = ctx.data(|d| d.get_temp::<bool>(save_id).unwrap_or(true));
            let active_summary = local
                .viewport_provider
                .as_ref()
                .filter(|p| p.is_active_recording())
                .map(|p| {
                    (
                        p.source.interface.clone(),
                        p.through_id,
                        p.bounds.duration_seconds(),
                    )
                });
            let fallback_interface = local.capture.interface.clone();
            let lang = crate::i18n::current(ctx);
            theme::surfaces::modal(ctx, "resident-recording-close").show(ctx, |ui| {
                theme::surfaces::dialog_header(
                    ui,
                    392.,
                    crate::i18n::t(lang, "Close Workbench", "关闭工作台"),
                );
                let hint = if settings.show_menu_bar {
                    crate::i18n::t(
                        lang,
                        "Continue recording in the menu bar in the background, or stop and close this recording.",
                        "选择继续在顶部状态栏后台录制，或直接停止并退出本次录制。",
                    )
                } else {
                    crate::i18n::t(
                        lang,
                        "Re-enable the menu bar to keep recording in the background, or stop and close this recording.",
                        "选择重新开启顶部状态栏并在后台继续录制，或直接停止并退出本次录制。",
                    )
                };
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(hint)
                            .size(theme::CAPTION_TEXT_SIZE)
                            .color(theme::MUTED),
                    )
                    .wrap(),
                );
                ui.add_space(10.);
                theme::surfaces::grouped_card(ui, None, |ui| {
                    ui.horizontal(|ui| {
                        let (dot, _) =
                            ui.allocate_exact_size(egui::vec2(8.0, 14.0), egui::Sense::hover());
                        ui.painter()
                            .circle_filled(dot.center(), 3.5, theme::ACTIVE);
                        let iface = active_summary
                            .as_ref()
                            .map(|(name, _, _)| name.as_str())
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                (!fallback_interface.is_empty())
                                    .then_some(fallback_interface.as_str())
                            });
                        let heading = match iface {
                            Some(name) if lang.is_en() => format!("Recording · {name}"),
                            Some(name) => format!("正在录制 · {name}"),
                            None => crate::i18n::t(lang, "Recording", "正在录制").to_owned(),
                        };
                        ui.label(
                            egui::RichText::new(heading)
                                .size(theme::CAPTION_TEXT_SIZE)
                                .color(theme::INK)
                                .strong(),
                        );
                        if let Some((_, frames, duration)) = &active_summary {
                            let font =
                                if ui.fonts(|f| f.families().contains(&theme::numeric_family())) {
                                    theme::numeric(theme::CAPTION_TEXT_SIZE)
                                } else {
                                    egui::FontId::proportional(theme::CAPTION_TEXT_SIZE)
                                };
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let summary = if lang.is_en() {
                                        format!(
                                            "{} frames · {}",
                                            theme::grouped_u64(*frames),
                                            super::format_duration_localized(lang, *duration),
                                        )
                                    } else {
                                        format!(
                                            "{} 帧 · {}",
                                            theme::grouped_u64(*frames),
                                            super::format_duration_localized(lang, *duration),
                                        )
                                    };
                                    ui.label(
                                        egui::RichText::new(summary)
                                            .font(font)
                                            .color(theme::MUTED),
                                    );
                                },
                            );
                        }
                    });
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
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 6.0;
                        ui.checkbox(
                            &mut save_on_stop,
                            crate::i18n::t(
                                lang,
                                "Auto-save recording when stopping",
                                "停止时自动保存本次录制",
                            ),
                        );
                        ui.checkbox(
                            &mut client.remember,
                            crate::i18n::t(lang, "Remember this choice", "记住此选择"),
                        );
                    });
                });
                theme::surfaces::actions(ui, |ui| {
                    if ui
                        .add(theme::control_button(crate::i18n::t(
                            lang, "Cancel", "取消",
                        )))
                        .clicked()
                        || ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
                    {
                        client.prompt = false;
                        client.remember = false;
                    }
                    if ui
                        .add(theme::control_button(crate::i18n::t(
                            lang,
                            "Stop & Close",
                            "停止并关闭",
                        )))
                        .clicked()
                    {
                        choice = if save_on_stop {
                            Closing::Save
                        } else {
                            Closing::Discard
                        };
                    }
                    if theme::prominent_action(
                        ui,
                        crate::i18n::t(lang, "Hide to Menu Bar", "收起到状态栏"),
                        true,
                        theme::ACCENT,
                    )
                    .clicked()
                    {
                        choice = Closing::Background;
                    }
                });
            });
            ctx.data_mut(|d| d.insert_temp(save_id, save_on_stop));
        }
        let reenable_menu_bar = choice == Closing::Background && !settings.show_menu_bar;
        if reenable_menu_bar {
            presentation::change(ctx, |p| p.show_menu_bar = true);
            settings = presentation::current(ctx);
            let flush = client.pump(
                crate::resident::MenuBarStyle::from(settings.effective_menu_bar_style()),
                settings.show_menu_bar,
                settings.disk_reserve.gib(),
            );
            if let Some(style) = flush.style_changed {
                let next_style = match style {
                    crate::resident::MenuBarStyle::IconOnly => presentation::MenuBarStyle::IconOnly,
                    crate::resident::MenuBarStyle::TotalRate => {
                        presentation::MenuBarStyle::TotalRate
                    }
                    crate::resident::MenuBarStyle::DualRate => presentation::MenuBarStyle::DualRate,
                };
                presentation::change(ctx, |p| p.set_menu_bar_style(next_style));
            }
            if let Some(e) = flush.issue {
                local.status = e;
            }
            ctx.request_repaint();
            for event in flush.events {
                local.handle_capture_event(event);
            }
        }
        let client = local.capture.companion.as_mut().unwrap();
        let result = match choice {
            Closing::Ask => return false,
            Closing::Save => client.stop_then_close(),
            Closing::Discard => client.stop_discard_then_close(),
            Closing::Background => client.detach(saved),
        };
        match result {
            Ok(()) => {
                if client.remember {
                    presentation::change(ctx, |p| p.close = choice);
                    client.remember = false;
                }
            }
            Err(e) => {
                local.status = e;
                client.prompt = false;
                client.remember = false;
            }
        }
        false
    }
}

#[cfg(feature = "qa-resident")]
#[path = "menu_check.rs"]
mod menu_check;

#[cfg(test)]
mod tests {
    use super::*;

    fn test_shared(
        idle_close: presentation::IdleClose,
        show_menu_bar: bool,
    ) -> (egui::Context, SharedAnalyzer, crate::resident::TestParent) {
        let ctx = egui::Context::default();
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let mut shared = SharedAnalyzer::new(&cc);
        presentation::change(&ctx, |s| {
            s.idle_close = idle_close;
            s.show_menu_bar = show_menu_bar;
        });
        let (client, parent) = crate::resident::Client::test_pair_with_parent();
        shared.local.capture.companion = Some(client);
        (ctx, shared, parent)
    }

    fn has_close_cmd(out: &egui::FullOutput) -> bool {
        out.viewport_output[&egui::ViewportId::ROOT]
            .commands
            .iter()
            .any(|c| matches!(c, egui::ViewportCommand::Close))
    }

    #[test]
    fn idle_close_quit_app_quits_resident_across_modal_close_paths_but_not_detach() {
        // 1. Stop & Save (stop_then_close) under IdleClose::QuitApp quits resident parent.
        {
            let (ctx, mut shared, parent) = test_shared(presentation::IdleClose::QuitApp, true);
            parent.send_live("s-save");
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                assert!(!shared.update_menu(ctx));
            });
            shared
                .local
                .capture
                .companion
                .as_mut()
                .unwrap()
                .stop_then_close()
                .unwrap();
            parent.send_settled_stop("s-save", Some(PathBuf::from("/tmp/saved.pcapng")), 1);
            let out = ctx.run(egui::RawInput::default(), |ctx| {
                assert!(shared.update_menu(ctx));
            });
            assert!(has_close_cmd(&out));
            shared
                .local
                .capture
                .companion
                .as_ref()
                .unwrap()
                .mark()
                .unwrap();
            let cmds = parent.collect_commands_until_mark();
            assert!(
                cmds.contains(&"Quit"),
                "stop_then_close under QuitApp must send Quit, got {cmds:?}"
            );
        }

        // 2. Stop & Discard (stop_discard_then_close) under IdleClose::QuitApp quits resident parent.
        {
            let (ctx, mut shared, parent) = test_shared(presentation::IdleClose::QuitApp, true);
            parent.send_live("s-discard");
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                assert!(!shared.update_menu(ctx));
            });
            shared
                .local
                .capture
                .companion
                .as_mut()
                .unwrap()
                .stop_discard_then_close()
                .unwrap();
            parent.send_settled_stop("s-discard", None, 1);
            let out = ctx.run(egui::RawInput::default(), |ctx| {
                assert!(shared.update_menu(ctx));
            });
            assert!(has_close_cmd(&out));
            shared
                .local
                .capture
                .companion
                .as_ref()
                .unwrap()
                .mark()
                .unwrap();
            let cmds = parent.collect_commands_until_mark();
            assert!(
                cmds.contains(&"Quit"),
                "stop_discard_then_close under QuitApp must send Quit, got {cmds:?}"
            );
        }

        // 3. Stopped recording modal close (close_stopped) under IdleClose::QuitApp quits resident parent.
        {
            let (ctx, mut shared, parent) = test_shared(presentation::IdleClose::QuitApp, true);
            let ticket = {
                let client = shared.local.capture.companion.as_mut().unwrap();
                client.test_set_stopped_session("s-stopped");
                client.close_stopped("s-stopped".into()).unwrap();
                client.close_ticket.unwrap()
            };
            parent.send_forgotten(ticket);
            let out = ctx.run(egui::RawInput::default(), |ctx| {
                assert!(shared.update_menu(ctx));
            });
            assert!(has_close_cmd(&out));
            shared
                .local
                .capture
                .companion
                .as_ref()
                .unwrap()
                .mark()
                .unwrap();
            let cmds = parent.collect_commands_until_mark();
            assert!(
                cmds.contains(&"Quit"),
                "close_stopped under QuitApp must send Quit, got {cmds:?}"
            );
        }

        // 4. Direct Action::Close fallthrough (after Save & Close / Don't Save & Close) quits resident parent.
        {
            let (ctx, mut shared, parent) = test_shared(presentation::IdleClose::QuitApp, true);
            let out = ctx.run(egui::RawInput::default(), |ctx| {
                shared.local.execute_action(Action::Close, ctx);
            });
            assert!(has_close_cmd(&out));
            shared
                .local
                .capture
                .companion
                .as_ref()
                .unwrap()
                .mark()
                .unwrap();
            let cmds = parent.collect_commands_until_mark();
            assert!(
                cmds.contains(&"Quit"),
                "Action::Close under QuitApp must send Quit, got {cmds:?}"
            );
        }

        // 5. Detach to Menu Bar (Closing::Background) under IdleClose::QuitApp must NOT quit resident parent.
        {
            let (ctx, mut shared, parent) = test_shared(presentation::IdleClose::QuitApp, true);
            parent.send_live("s-detach");
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                assert!(!shared.update_menu(ctx));
            });
            let ticket = {
                let client = shared.local.capture.companion.as_mut().unwrap();
                client.detach(None).unwrap();
                client.suspend.unwrap()
            };
            parent.send_suspended(ticket);
            let out = ctx.run(egui::RawInput::default(), |ctx| {
                assert!(shared.update_menu(ctx));
            });
            assert!(has_close_cmd(&out));
            shared
                .local
                .capture
                .companion
                .as_ref()
                .unwrap()
                .mark()
                .unwrap();
            let cmds = parent.collect_commands_until_mark();
            assert!(
                !cmds.contains(&"Quit"),
                "detach to menu bar must never send Quit, got {cmds:?}"
            );
        }

        // 6. Stop & Save under IdleClose::HideToTray with menu bar visible must NOT quit resident parent.
        {
            let (ctx, mut shared, parent) = test_shared(presentation::IdleClose::HideToTray, true);
            parent.send_live("s-keep-bar");
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                assert!(!shared.update_menu(ctx));
            });
            shared
                .local
                .capture
                .companion
                .as_mut()
                .unwrap()
                .stop_then_close()
                .unwrap();
            parent.send_settled_stop("s-keep-bar", Some(PathBuf::from("/tmp/saved2.pcapng")), 1);
            let out = ctx.run(egui::RawInput::default(), |ctx| {
                assert!(shared.update_menu(ctx));
            });
            assert!(has_close_cmd(&out));
            shared
                .local
                .capture
                .companion
                .as_ref()
                .unwrap()
                .mark()
                .unwrap();
            let cmds = parent.collect_commands_until_mark();
            assert!(
                !cmds.contains(&"Quit"),
                "HideToTray with show_menu_bar must keep resident alive, got {cmds:?}"
            );
        }

        // 7. Action::Close when show_menu_bar == false quits resident parent even under HideToTray.
        {
            let (ctx, mut shared, parent) = test_shared(presentation::IdleClose::HideToTray, false);
            let out = ctx.run(egui::RawInput::default(), |ctx| {
                shared.local.execute_action(Action::Close, ctx);
            });
            assert!(has_close_cmd(&out));
            shared
                .local
                .capture
                .companion
                .as_ref()
                .unwrap()
                .mark()
                .unwrap();
            let cmds = parent.collect_commands_until_mark();
            assert!(
                cmds.contains(&"Quit"),
                "Action::Close with show_menu_bar=false must send Quit, got {cmds:?}"
            );
        }
    }

    #[test]
    fn open_file_snapshot_routes_to_local_and_respects_unsaved_guard() {
        let (ctx, mut shared, parent) = test_shared(presentation::IdleClose::HideToTray, true);
        shared.local.remote.open = true;
        shared.local.unsaved = true;
        parent.send_open_file("/tmp/finder-open.pcapng", 1);
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            assert!(!shared.update_menu(ctx));
        });
        assert!(!shared.local.remote.open);
        assert!(matches!(shared.local.pending, Some(Action::OpenDropped)));
        assert_eq!(
            shared.local.pending_dropped_open,
            Some(PathBuf::from("/tmp/finder-open.pcapng"))
        );
    }
}
