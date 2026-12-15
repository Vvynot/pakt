use super::config::RemoteFeedErrorDetails;
use super::*;
use crate::theme::{self, metrics::Size};
use eframe::egui::{self, Color32, Key, RichText, Stroke, Ui};

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteBannerAction {
    pub retry_feed: bool,
}

#[cfg(test)]
fn humanize_remote_error(raw: &str, port: Option<u16>) -> String {
    humanize_remote_error_localized(crate::i18n::Language::ZhCn, raw, port)
}

fn humanize_remote_error_localized(
    lang: crate::i18n::Language,
    raw: &str,
    port: Option<u16>,
) -> String {
    if let Some(message) = ssh_connection_error(raw, port) {
        if lang.is_en() {
            if let Some(p) = port.or_else(|| {
                raw.split("port ")
                    .nth(1)
                    .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
                    .and_then(|s| s.parse::<u16>().ok())
            }) {
                if raw.contains("timed out") {
                    return format!("SSH connection timed out (port {p}); check target host and SSH service");
                }
                if raw.contains("Connection refused") {
                    return format!("SSH connection refused (port {p}); check that the target port is listening");
                }
            }
        }
        return message;
    }
    let raw = raw.trim();
    let code = raw
        .strip_prefix("远端：")
        .or_else(|| raw.strip_prefix("远端:"))
        .unwrap_or(raw)
        .trim_start();
    let message = if code.starts_with("quota:")
        || raw.contains("project capture quota reached")
        || raw.contains("capture disk quota reached")
    {
        crate::i18n::t(
            lang,
            "Remote recording quota reached. Save needed captures and check remote disk space and retention settings.",
            "远端录制已达上限。请先保存所需记录，再检查远端空间和保留设置。",
        )
    } else if raw.contains("Permission denied (publickey") {
        crate::i18n::t(
            lang,
            "SSH authentication failed (check SSH keys or remote authorization)",
            "SSH 认证失败（请检查密钥或远端授权配置）",
        )
    } else if raw.contains("No route to host") || raw.contains("Could not resolve hostname") {
        crate::i18n::t(
            lang,
            "Host unreachable or hostname could not be resolved (check network / Tailscale)",
            "主机不可达或无法解析（请检查网络/Tailscale 状态）",
        )
    } else {
        raw
    };
    message.to_owned()
}

impl Remote {
    /// A listener belongs to one session. Repeat its interface near Stop only
    /// while viewing another session or before its title has arrived.
    pub fn show_listen_action(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let lang = crate::i18n::current(ctx);
        if is_active(&self.recording) {
            let interface = s(&self.recording["interface"]);
            let id = string(&self.recording["session_id"]).unwrap_or_default();
            let in_title = !self.session.is_empty()
                && self.session == id
                && self.status["interface"].as_str() == Some(interface.as_str());
            let enabled = self.interactive_ready()
                && self.recording_status_is_current()
                && self.recording["state"] == "running";
            let label = |ui: &mut Ui| {
                ui.add_sized([78.0, theme::CONTROL_HEIGHT],
                    egui::Label::new(interface.as_str()).truncate())
                    .on_hover_text(&interface);
            };
            if !in_title && ui.layout().main_dir != egui::Direction::RightToLeft {
                label(ui);
            }
            let stop_tip = if lang.is_en() {
                format!("Stop recording on {interface} and keep received packets")
            } else {
                format!("停止在 {interface} 上的录制，保留已收到的报文")
            };
            let stop = theme::prominent_action(
                ui,
                crate::i18n::t(lang, "Stop Listening", "停止监听"),
                enabled,
                theme::ERROR,
            )
            .on_hover_text(stop_tip);
            if !in_title && ui.layout().main_dir == egui::Direction::RightToLeft {
                label(ui);
            }
            if stop.clicked() {
                self.stop_capture(id, ctx);
            }
            return;
        }
        let width = ui.available_width().min(if lang.is_en() { 244.0 } else { 190.0 });
        ui.allocate_ui_with_layout(
            egui::vec2(width, ui.spacing().interact_size.y),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.horizontal(|ui| {
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                        let enabled = !self.user_busy()
                            && self.pending_start.is_none()
                            && self.profile.is_standard()
                            && !self.one_click;
                        let combo_width = if crate::i18n::is_en(ui.ctx()) {
                            96.0
                        } else {
                            78.0
                        };
                        ui.add_enabled_ui(enabled, |ui| {
                            ui.set_max_width(combo_width);
                            theme::controls::combo("remote_top_interface")
                                .truncate()
                                .selected_text(if self.interface.is_empty() {
                                    crate::i18n::t(lang, "Interface", "选择网卡")
                                } else {
                                    &self.interface
                                })
                                .width(combo_width)
                                .show_ui(ui, |ui| {
                                    for item in &self.interfaces {
                                        if let Some(name) = item["name"].as_str() {
                                            ui.add_enabled_ui(item["supported"] == true, |ui| {
                                                ui.selectable_value(
                                                    &mut self.interface,
                                                    name.to_owned(),
                                                    format!("{} · {}", name, s(&item["state"])),
                                                );
                                            });
                                        }
                                    }
                                });
                        });
                    let preparing = self.one_click || self.user_busy();
                    if theme::prominent_action(
                        ui,
                        if preparing {
                            crate::i18n::t(lang, "Preparing…", "正在准备…")
                        } else {
                            crate::i18n::t(lang, "Start Listening", "开始监听")
                        },
                        enabled && !self.interface.is_empty(),
                        theme::ACCENT,
                    )
                    .clicked()
                    {
                        self.begin_listening(ctx);
                    }
                });
            },
        );
    }
    pub fn show(&mut self, ctx: &egui::Context) {
        self.poll(ctx);
        self.schedule(ctx);
    }

    /// Idempotent entry for the remote tab; only connects when auto_connect is enabled
    /// and a host is configured, preventing 8s SSH hangs on unconfigured setups.
    pub fn enter_view(&mut self, ctx: &egui::Context) {
        self.sync_active_target_os();
        if !self.entered {
            self.entered = true;
            if self.config.auto_connect
                && !self.host.trim().is_empty()
                && self.link == Link::Disconnected
                && self.pending.is_none()
            {
                self.connect(ctx);
            }
        }
    }

    /// Install the explicit target before opening the next bridge.
    pub(crate) fn sync_active_target_os(&mut self) {
        if self.profile.is_preview() || self.client.is_some() || self.pending.is_some() {
            return;
        }
        let profile = self.store.active_remote_profile();
        if profile.target_os.is_some() && profile.config == self.config {
            self.profile = Profile::custom_profile(profile);
        }
    }

    pub(crate) fn footer_sessions(&self, ctx: &egui::Context) -> (String, Option<String>) {
        let lang = crate::i18n::current(ctx);
        let selected = if self.session.is_empty() {
            crate::i18n::t(lang, "No remote session selected", "未选择远端会话").into()
        } else {
            let (state, count) =
                if self.status["session_id"].as_str() == Some(self.session.as_str()) {
                    (
                        session_state_localized(lang, &self.status),
                        committed_frames_localized(lang, &self.status),
                    )
                } else {
                    (
                        crate::i18n::t(lang, "Status unknown", "状态未知"),
                        crate::i18n::t(lang, "Committed frames unknown", "已提交帧数未知").into(),
                    )
                };
            if lang.is_en() {
                format!("Session {} · {state} · {count}", self.session)
            } else {
                format!("所选会话 {} · {state} · {count}", self.session)
            }
        };
        let background = self.recording["session_id"]
            .as_str()
            .filter(|id| *id != self.session && is_active(&self.recording))
            .map(|id| {
                let st = if self.recording_status_is_current() {
                    session_state_localized(lang, &self.recording)
                } else {
                    crate::i18n::t(lang, "Status unconfirmed", "状态待确认")
                };
                let count = committed_frames_localized(lang, &self.recording);
                if lang.is_en() {
                    format!("Background recording {id} · {st} · {count}")
                } else {
                    format!("后台录制 {id} · {st} · {count}")
                }
            });
        (selected, background)
    }

    #[cfg(test)]
    pub(crate) fn set_test_background_recording(&mut self, recording: Value) {
        self.recording = recording;
        self.recording_checked = Some(Instant::now());
    }

    pub fn show_workspace_banner_with_error(
        &mut self,
        ctx: &egui::Context,
        feed_error: Option<RemoteFeedErrorDetails<'_>>,
    ) -> RemoteBannerAction {
        let mut action = RemoteBannerAction::default();
        if feed_error.is_none() && self.error.is_none() && self.download.is_none() {
            return action;
        }
        let lang = crate::i18n::current(ctx);
        let linux_diagnostic = self.capture_permission_diagnostic();
        let windows_permission_hint = self.windows_capture_permission_hint();
        let can_restart = self.can_restart_service();
        let busy = self.user_busy();
        let port = self.config.port;
        let is_error = feed_error.is_some()
            || self.error.is_some()
            || linux_diagnostic.is_some()
            || windows_permission_hint.is_some();
        let (banner_fill, banner_border, dot_color) = if is_error {
            (
                theme::ERROR_SURFACE,
                theme::with_alpha(theme::ERROR, 64),
                theme::ERROR,
            )
        } else {
            (theme::BANNER_BG, theme::BANNER_BORDER, theme::ACCENT)
        };
        let has_generic_error = feed_error.is_none()
            && linux_diagnostic.is_none()
            && windows_permission_hint.is_none()
            && self.error.is_some();
        let has_primary_row =
            self.download.is_some() || feed_error.is_some() || has_generic_error;
        let mut restart_service_clicked = false;
        let mut copied_diagnostic = false;

        egui::TopBottomPanel::top("remote-workspace-banner")
            .frame(theme::surfaces::canvas_panel_frame(2, 4))
            .show_separator_line(false)
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(banner_fill)
                    .stroke(Stroke::new(1.0_f32, banner_border))
                    .corner_radius(10.0)
                    .inner_margin(egui::Margin::symmetric(10, 5))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width().max(1.0));
                        ui.spacing_mut().item_spacing.y = theme::DENSE_GAP;
                        let paint_dot = |ui: &mut Ui| {
                            let (_, dot) =
                                ui.allocate_space(egui::vec2(8.0, theme::COMPACT_HEIGHT));
                            ui.painter().circle_filled(dot.center(), 3.2, dot_color);
                        };
                        if has_primary_row {
                            ui.horizontal_wrapped(|ui| {
                                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                                theme::controls::compact_row(ui);
                                paint_dot(ui);

                                if let Some(progress) = &self.download {
                                    let n = progress
                                        .written
                                        .load(std::sync::atomic::Ordering::Acquire);
                                    let saving = if lang.is_en() {
                                        format!("Saving · {}", byte_size_localized(lang, &json!(n)))
                                    } else {
                                        format!(
                                            "正在保存 · {}",
                                            byte_size_localized(lang, &json!(n))
                                        )
                                    };
                                    ui.label(
                                        RichText::new(saving)
                                            .size(theme::CAPTION_TEXT_SIZE)
                                            .color(if is_error {
                                                theme::MUTED
                                            } else {
                                                theme::ACCENT_STRONG
                                            }),
                                    );
                                    ctx.request_repaint_after(Duration::from_millis(180));
                                    if feed_error.is_some() || has_generic_error {
                                        ui.label(
                                            RichText::new("·")
                                                .size(theme::CAPTION_TEXT_SIZE)
                                                .color(theme::MUTED),
                                        );
                                    }
                                }
                                if let Some(error) = feed_error {
                                    let (err, retryable) = match error {
                                        RemoteFeedErrorDetails::Retryable(message) => {
                                            (message, true)
                                        }
                                        RemoteFeedErrorDetails::RequiresReload(message) => {
                                            (message, false)
                                        }
                                    };
                                    let msg = if lang.is_en() {
                                        format!(
                                            "Read failed: {}",
                                            humanize_remote_error_localized(lang, err, port)
                                        )
                                    } else {
                                        format!(
                                            "读取失败：{}",
                                            humanize_remote_error_localized(lang, err, port)
                                        )
                                    };
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(msg)
                                                .size(theme::CAPTION_TEXT_SIZE)
                                                .color(theme::ERROR),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(err);
                                    if retryable {
                                        if ui
                                            .add(theme::compact_button(crate::i18n::t(
                                                lang,
                                                "Retry",
                                                "重试读取",
                                            )))
                                            .clicked()
                                        {
                                            action.retry_feed = true;
                                        }
                                    } else {
                                        ui.label(
                                            RichText::new(crate::i18n::t(
                                                lang,
                                                "Click the session name at top-left to reload",
                                                "点左上角的会话名称，重新加载会话",
                                            ))
                                            .size(theme::CAPTION_TEXT_SIZE)
                                            .color(theme::MUTED),
                                        );
                                    }
                                } else if let Some((_, err)) =
                                    self.error.as_ref().filter(|_| has_generic_error)
                                {
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(humanize_remote_error_localized(
                                                lang, err, port,
                                            ))
                                            .size(theme::CAPTION_TEXT_SIZE)
                                            .color(theme::ERROR),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(err);
                                }
                            });
                        }
                        if let Some(hint) = windows_permission_hint {
                            ui.horizontal_wrapped(|ui| {
                                theme::controls::compact_row(ui);
                                if !has_primary_row {
                                    paint_dot(ui);
                                }
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(hint)
                                            .size(theme::CAPTION_TEXT_SIZE)
                                            .color(theme::ERROR),
                                    )
                                    .wrap(),
                                );
                            });
                        }
                        if let Some(diagnostic) = linux_diagnostic {
                            ui.horizontal_wrapped(|ui| {
                                theme::controls::compact_row(ui);
                                if !has_primary_row && windows_permission_hint.is_none() {
                                    paint_dot(ui);
                                }
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(crate::i18n::t(
                                            lang,
                                            "Ask an admin to check remote capture permissions (CAP_NET_RAW)",
                                            "请管理员检查远端网卡采集权限 (CAP_NET_RAW)",
                                        ))
                                        .size(theme::CAPTION_TEXT_SIZE)
                                        .color(theme::ERROR),
                                    )
                                    .wrap(),
                                );
                                if ui
                                    .add(theme::compact_button(crate::i18n::t(
                                        lang,
                                        "Copy Diagnostics",
                                        "复制诊断信息",
                                    )))
                                    .clicked()
                                {
                                    ui.ctx().copy_text(diagnostic);
                                    copied_diagnostic = true;
                                }
                                if ui
                                    .add_enabled(
                                        can_restart && !busy,
                                        theme::compact_button(crate::i18n::t(
                                            lang,
                                            "Restart Remote Service",
                                            "重启远端服务",
                                        )),
                                    )
                                    .on_hover_text(crate::i18n::t(
                                        lang,
                                        "Restart the service and reconnect after fixing permissions",
                                        "权限恢复后重启服务并重新连接",
                                    ))
                                    .clicked()
                                {
                                    restart_service_clicked = true;
                                }
                            });
                            if let Some(notice) = &self.notice {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(notice)
                                            .size(theme::CAPTION_TEXT_SIZE)
                                            .color(theme::MUTED),
                                    )
                                    .wrap(),
                                );
                            }
                        }
                    });
            });

        if copied_diagnostic {
            self.notice = Some(
                crate::i18n::t(
                    lang,
                    "Copied capture diagnostics",
                    "已复制采集诊断信息",
                )
                .into(),
            );
        }
        if restart_service_clicked {
            self.restart_service_now(ctx);
        }
        action
    }

    /// Connection, capture control and session chooser for the shared analyzer.
    pub fn show_controls(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        self.sync_active_target_os();
        self.enter_view(ctx);
        self.connection_bar(
            ui,
            ctx,
            self.profile == super::transport::Profile::PreviewV4,
        );
        // Also owns the pending request and actionable error while offline.
        self.recording_bar(ui, ctx, false);
        if self.is_connected() {
            self.show_session_actions(ui, ctx);
        }
    }

    pub(crate) fn session_menu(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        // The active interface, Stop and Disconnect have dedicated header actions.
        if !self.recording.is_null() || self.pending_start.is_some() {
            self.recording_bar(ui, ctx, true);
        }
        self.show_session_actions(ui, ctx);
    }

    pub(crate) fn has_recordings(&self) -> bool {
        self.is_connected() && !self.sessions.is_empty()
    }

    /// The welcome screen and document menu share one picker. User intent
    /// (not discovery or changing the front tab) opens a saved recording.
    pub(crate) fn recording_picker(&mut self, ui: &mut Ui, ctx: &egui::Context, width: f32) {
        let lang = crate::i18n::current(ctx);
        let mut chosen = None;
        let mut more = false;
        crate::theme::controls::combo("remote_analyzer_session")
            .truncate()
            .selected_text(if self.session.is_empty() {
                crate::i18n::t(lang, "Open Saved Recording", "打开已有录制").to_owned()
            } else {
                session_caption_localized(lang, &self.status)
            })
            .width(width)
            .show_ui(ui, |ui| {
                let mut rows = self.sessions.iter().collect::<Vec<_>>();
                rows.sort_by_key(|v| std::cmp::Reverse(number(&v["started_ns"])));
                for item in rows {
                    if let Some(id) = item["session_id"].as_str() {
                        let label = if lang.is_en() {
                            format!(
                                "{} · {} · {} frames",
                                session_state_localized(lang, item),
                                session_caption_localized(lang, item),
                                number(&item["packets"])
                            )
                        } else {
                            format!(
                                "{} · {} · {} 帧",
                                session_state_localized(lang, item),
                                session_caption_localized(lang, item),
                                number(&item["packets"])
                            )
                        };
                        if ui.selectable_label(self.session == id, label).clicked() {
                            chosen = Some(id.to_owned());
                        }
                    }
                }
                if self.sessions_next.is_some() {
                    ui.separator();
                    more = ui
                        .add(theme::controls::menu_item(crate::i18n::t(
                            lang,
                            "Load Older Recordings",
                            "载入更早的录制",
                        )))
                        .clicked();
                }
            });
        if let Some(id) = chosen {
            self.select_session(&id);
        } else if more {
            if let Some(cursor) = self.sessions_next.clone() {
                self.request_or_queue(Op::Sessions { append: true },
                    json!({"after_session_id":cursor,"limit":32}),ctx);
            }
        }
    }

    fn show_session_actions(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let lang = crate::i18n::current(ctx);
        ui.horizontal_wrapped(|ui| {
            ui.strong(crate::i18n::t(lang, "Remote Recordings", "远端录制"));
            ui.add_enabled_ui(self.interactive_ready(), |ui| {
                self.recording_picker(ui,ctx,ui.available_width().clamp(150.0,230.0));
                if ui
                    .add(theme::controls::menu_item(crate::i18n::t(
                        lang, "Refresh", "刷新",
                    )))
                    .clicked()
                {
                    self.refresh_sessions(ctx);
                }
            });
        });
        ui.add_enabled_ui(
            self.interactive_ready() && !self.session.is_empty() && self.save_dialog.is_none(),
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    if self.can_save_recording()
                        && ui
                            .add(theme::controls::menu_item(crate::i18n::t(
                                lang,
                                "Save Full Recording…",
                                "保存整次录制…",
                            )))
                            .clicked()
                    {
                        self.save_recording();
                        ui.close_menu();
                    }
                    if ui
                        .add(theme::controls::menu_item(crate::i18n::t(
                            lang,
                            "Sealed Segments",
                            "查看已封存片段",
                        )))
                        .clicked()
                    {
                        self.request_segments(0, ctx);
                    }
                });
                if !self.archive.segments.is_empty() {
                    egui::Frame::new()
                        .fill(theme::PAPER)
                        .stroke(Stroke::new(1.0_f32, theme::SUBTLE_BORDER))
                        .corner_radius(8.0)
                        .inner_margin(egui::Margin::symmetric(6, 4))
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .max_height(160.0)
                                .show(ui, |ui| {
                                    for segment in &self.archive.segments {
                                        let seg_label = if lang.is_en() {
                                            format!(
                                                "Save Segment {} ({} B)",
                                                segment.number, segment.bytes
                                            )
                                        } else {
                                            format!(
                                                "保存片段 {}（{} B）",
                                                segment.number, segment.bytes
                                            )
                                        };
                                        if ui.add(theme::controls::menu_item(seg_label)).clicked() {
                                            self.save_intent = Some((*segment).into());
                                        }
                                    }
                                });
                            if let Some(after) = self.archive.next {
                                if ui
                                    .add(theme::controls::menu_item(crate::i18n::t(
                                        lang,
                                        "More Segments",
                                        "更多片段",
                                    )))
                                    .clicked()
                                {
                                    self.request_segments(after, ctx);
                                }
                            }
                        });
                }
            },
        );
    }

    fn connection_bar(&mut self, ui: &mut Ui, ctx: &egui::Context, preview: bool) {
        let lang = crate::i18n::current(ctx);
        let now = Instant::now();
        let size = Size::for_row(ui);
        let available = self.link == Link::Available;
        let connecting = self.link == Link::Connecting;
        let recent = self
            .last_rx
            .is_some_and(|seen| now.duration_since(seen) < STALE_INTERVAL);
        let (state, color) = match self.link {
            Link::Connecting => (
                crate::i18n::t(lang, "Connecting", "正在连接"),
                ui.visuals().weak_text_color(),
            ),
            Link::Available if recent => (
                crate::i18n::t(lang, "Connected", "可访问"),
                active_color(ui),
            ),
            Link::Available => (
                crate::i18n::t(lang, "Previously Reachable", "上次可访问"),
                ui.visuals().weak_text_color(),
            ),
            Link::Disconnected if self.last_rx.is_none() => (
                crate::i18n::t(lang, "Not Connected", "尚未连接"),
                ui.visuals().weak_text_color(),
            ),
            Link::Disconnected => (
                crate::i18n::t(lang, "Disconnected", "查看已断开"),
                ui.visuals().weak_text_color(),
            ),
            Link::Lost => (
                crate::i18n::t(lang, "Connection Lost", "连接失效"),
                ui.visuals().error_fg_color,
            ),
        };
        ui.horizontal_wrapped(|ui| {
            ui.strong(crate::i18n::t(lang, "SSH Host", "SSH 主机"));
            let editable = (!available || self.source.is_empty()) && self.pending.is_none();
            let host = if available && !self.source.is_empty() {
                ui.label(RichText::new(&self.source).strong())
            } else {
                ui.add_enabled(
                    editable,
                    size.field(&mut self.host)
                        .desired_width(theme::metrics::field_width(132.0))
                        .char_limit(255),
                )
            };
            if preview {
                ui.label(
                    RichText::new(crate::i18n::t(lang, "v4 Preview", "v4 预览"))
                        .strong()
                        .color(metadata_color(ui)),
                )
                .on_hover_text(crate::i18n::t(
                    lang,
                    "Viewing standalone v4 preview service on remote-host. Service may have stopped.",
                    "当前查看 remote-host 上的独立 v4 预览服务。服务可能已结束。",
                ));
            }
            let enter = submitted(ui, &host);
            let connect_label = if self.last_rx.is_some() || self.error.is_some() {
                crate::i18n::t(lang, "Retry", "重试")
            } else {
                crate::i18n::t(lang, "Connect", "连接")
            };
            if !available
                && !connecting
                && (ui
                    .add_enabled(
                        self.pending.is_none(),
                        size.button(RichText::new(connect_label).color(Color32::WHITE))
                            .fill(theme::ACCENT)
                            .stroke(Stroke::NONE),
                    )
                    .clicked()
                    || editable && enter)
            {
                self.connect(ctx);
            }
            if (available || connecting)
                && ui
                    .add(size.button(if available {
                        crate::i18n::t(lang, "Disconnect", "断开查看")
                    } else {
                        crate::i18n::t(lang, "Cancel", "取消连接")
                    }))
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Disconnect local viewer. Remote sessions continue running under the agent.",
                        "断开本机查看。远端会话由采集服务继续管理。",
                    ))
                    .clicked()
            {
                self.disconnect();
            }
            if self
                .pending
                .as_ref()
                .is_some_and(|request| request.op == Op::Hello)
            {
                ui.label(crate::i18n::t(lang, "Connecting", "正在连接"));
            } else {
                ui.colored_label(color, state).on_hover_text(crate::i18n::t(
                    lang,
                    "Each operation contacts the capture host over SSH. If the captured interface observes SSH traffic, those packets appear in the recording.",
                    "每次操作通过 SSH 联系采集主机。若采集接口能观测到这些连接，录制会包含相应的报文。",
                ));
            }
            if let Some(last_rx) = self.last_rx {
                let ago = elapsed_localized(lang, now.duration_since(last_rx));
                let when = if lang.is_en() {
                    format!("Last reply {ago}")
                } else {
                    format!("最近响应 {ago}")
                };
                if !recent || !available {
                    ui.label(RichText::new(&when).small().color(metadata_color(ui)));
                }
                if !self.server.is_empty() && self.server != self.source {
                    let tip = if lang.is_en() {
                        format!("Capture host {} · {when}", self.server)
                    } else {
                        format!("采集主机 {} · {when}", self.server)
                    };
                    ui.label(
                        RichText::new(&self.server)
                            .small()
                            .color(metadata_color(ui)),
                    )
                    .on_hover_text(tip);
                } else if recent && available {
                    host.clone().on_hover_text(when);
                }
            }
        });
        if !preview
            && self.host.trim() == "remote-host"
            && self.link == Link::Lost
            && self.pending.is_none()
            && self.session.is_empty()
            && self.recording.is_null()
            && self.pending_start.is_none()
            && ui
                .add(size.button(crate::i18n::t(
                    lang,
                    "Open remote-host Preview",
                    "查看 remote-host 隔离预览",
                )))
                .on_hover_text(crate::i18n::t(
                    lang,
                    "Connect to the standalone preview service to inspect existing sessions without starting capture.",
                    "连接独立预览服务，读取已有会话；不会启动服务或录制。",
                ))
                .clicked()
        {
            self.profile = Profile::PreviewV4;
            self.connect(ctx);
        }
    }

    pub(super) fn recording_status_is_current(&self) -> bool {
        self.link == Link::Available
            && self
                .recording_checked
                .is_some_and(|t| t.elapsed() < STALE_INTERVAL)
    }

    fn recording_bar(&mut self, ui: &mut Ui, ctx: &egui::Context, compact: bool) {
        let lang = crate::i18n::current(ctx);
        let size = Size::for_row(ui);
        let ready = self.interactive_ready();
        let link_available = self.link == Link::Available;
        let active = is_active(&self.recording);
        let known = self.recording_status_is_current();
        let idle = link_available
            && self
                .idle_checked
                .is_some_and(|t| t.elapsed() < STALE_INTERVAL);
        let running = self.recording["state"] == "running";
        let report = if active && known {
            format!(
                "{} · {} · {}",
                session_state_localized(lang, &self.recording),
                s(&self.recording["interface"]),
                committed_frames_localized(lang, &self.recording)
            )
        } else if active {
            if lang.is_en() {
                format!(
                    "Unconfirmed · {} last {} · {} · {}",
                    self.source,
                    session_state_localized(lang, &self.recording),
                    s(&self.recording["interface"]),
                    committed_frames_localized(lang, &self.recording)
                )
            } else {
                format!(
                    "状态待确认 · {} 上次{} · {} · {}",
                    self.source,
                    session_state_localized(lang, &self.recording),
                    s(&self.recording["interface"]),
                    committed_frames_localized(lang, &self.recording)
                )
            }
        } else if idle {
            crate::i18n::t(lang, "No active recording", "当前无录制").into()
        } else if !self.recording.is_null() {
            if lang.is_en() {
                format!(
                    "Unconfirmed · last {}",
                    session_state_localized(lang, &self.recording)
                )
            } else {
                format!(
                    "状态待确认 · 上次{}",
                    session_state_localized(lang, &self.recording)
                )
            }
        } else {
            crate::i18n::t(lang, "Recording status unconfirmed", "录制状态待确认").into()
        };
        let recording_id = self.recording["session_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();

        if link_available || !self.recording.is_null() || self.pending_start.is_some() {
            ui.horizontal_wrapped(|ui| {
                ui.strong(crate::i18n::t(lang, "Remote Recording", "远端录制"));
                let color = if active && known {
                    active_color(ui)
                } else if active {
                    ui.visuals().warn_fg_color
                } else {
                    ui.visuals().text_color()
                };
                ui.colored_label(color, report).on_hover_text(if active {
                    recording_id.as_str()
                } else {
                    crate::i18n::t(
                        lang,
                        "Status from the most recent remote capture query",
                        "状态来自最近一次远端采集查询",
                    )
                });
                if active {
                    if self.session != recording_id
                        && ui
                            .add_enabled(
                                ready,
                                size.button(crate::i18n::t(lang, "View Recording", "查看当前录制")),
                            )
                            .clicked()
                    {
                        self.select_session(&recording_id);
                        self.query_rows(RowNav::First, ctx);
                    }
                    if !compact
                        && ui
                            .add_enabled(
                                ready && known && running,
                                size.button(
                                    RichText::new(crate::i18n::t(
                                        lang,
                                        "Stop Recording",
                                        "停止录制",
                                    ))
                                    .color(theme::ERROR),
                                )
                                .fill(theme::ERROR_SURFACE)
                                .stroke(Stroke::new(
                                    1.0_f32,
                                    theme::with_alpha(theme::ERROR, 64),
                                )),
                            )
                            .on_hover_text(if lang.is_en() {
                                format!("Stop remote recording {recording_id}")
                            } else {
                                format!("结束远端录制 {recording_id}")
                            })
                            .clicked()
                    {
                        self.stop_capture(recording_id, ctx);
                    }
                    if known {
                        kernel_drops(ui, lang, &self.recording);
                    }
                }
            });
        }
        if let Some((interface, id)) = self.pending_start.clone() {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    crate::i18n::t(lang, "Start request unconfirmed", "开始请求待确认"),
                );
                if ui
                    .add_enabled(
                        ready,
                        size.button(crate::i18n::t(lang, "Retry Request", "重试同一请求")),
                    )
                    .clicked()
                {
                    self.request_or_queue(
                        Op::Start,
                        json!({"interface":interface,"session_id":id}),
                        ctx,
                    );
                }
                if ui
                    .add_enabled(
                        ready,
                        size.button(crate::i18n::t(lang, "Check Status", "查询请求状态")),
                    )
                    .clicked()
                {
                    self.request_or_queue(Op::Status, json!({"session_id": id}), ctx);
                }
                if ui
                    .add_enabled(
                        !self.user_busy(),
                        size.button(crate::i18n::t(lang, "Dismiss", "结束核对")),
                    )
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Stop tracking this start request locally. The remote agent continues managing any created session.",
                        "结束本机对该开始请求的跟踪。远端继续管理已创建的会话。",
                    ))
                    .clicked()
                {
                    self.pending_start = None;
                }
            });
        }
        if compact { return; }
        if let Some(request) = &self.pending {
            if request.op != Op::Status || self.discovery {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(
                        if self.link == Link::Disconnected && request.op != Op::Hello {
                            crate::i18n::t(
                                lang,
                                "Finishing previous request",
                                "正在结束上次请求",
                            )
                        } else {
                            operation_label_localized(lang, request.op)
                        },
                    );
                });
            }
        }
        if let Some(download) = &self.download {
            let written = download.written.load(std::sync::atomic::Ordering::Acquire);
            let progress = if download.total == 0 {
                0.0
            } else {
                (written as f64 / download.total as f64).clamp(0.0, 1.0) as f32
            };
            if download.total == 0 {
                ui.horizontal(|ui| {
                    ui.spinner();
                    let label = if lang.is_en() {
                        format!("Saving · {}", byte_size_localized(lang, &json!(written)))
                    } else {
                        format!(
                            "正在保存 · {}",
                            byte_size_localized(lang, &json!(written))
                        )
                    };
                    ui.label(
                        RichText::new(label)
                            .size(theme::CAPTION_TEXT_SIZE)
                            .color(theme::ACCENT_STRONG),
                    );
                });
            } else {
                ui.add(
                    egui::ProgressBar::new(progress)
                        .fill(theme::ACCENT)
                        .corner_radius(8.0)
                        .text(format!(
                            "{} / {}",
                            byte_size_localized(lang, &json!(written)),
                            byte_size_localized(lang, &json!(download.total))
                        )),
                );
            }
        }
        if let Some((_, error)) = &self.error {
            egui::Frame::new()
                .fill(theme::ERROR_SURFACE)
                .stroke(Stroke::new(1.0_f32, theme::with_alpha(theme::ERROR, 64)))
                .corner_radius(8.0)
                .inner_margin(egui::Margin::symmetric(8, 4))
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(error)
                                .size(theme::CAPTION_TEXT_SIZE)
                                .color(theme::ERROR),
                        )
                        .wrap(),
                    );
                });
        }
        if let Some(notice) = &self.notice {
            ui.label(
                RichText::new(notice)
                    .size(theme::CAPTION_TEXT_SIZE)
                    .color(theme::MUTED),
            );
        }
    }
}

fn submitted(ui: &Ui, response: &egui::Response) -> bool {
    response.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter))
}

#[cfg(test)]
fn session_caption(status: &Value) -> String {
    session_caption_localized(crate::i18n::Language::ZhCn, status)
}

fn session_caption_localized(lang: crate::i18n::Language, status: &Value) -> String {
    let interface = status["interface"]
        .as_str()
        .unwrap_or_else(|| crate::i18n::t(lang, "Unknown interface", "网卡未知"));
    let started = status["started_ns"]
        .as_str()
        .and_then(|s| s.parse::<i128>().ok());
    if let Some(clock) = crate::capture_clock::format_local(started, 3, true) {
        format!("{interface} · {clock}")
    } else {
        format!(
            "{interface} · {}",
            crate::i18n::t(lang, "Start time unknown", "开始时间未知")
        )
    }
}

fn metadata_color(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(188, 204, 211)
    } else {
        crate::theme::MUTED
    }
}

fn active_color(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode {
        Color32::from_rgb(132, 215, 174)
    } else {
        crate::theme::ACTIVE
    }
}

fn committed_frames_localized(lang: crate::i18n::Language, status: &Value) -> String {
    unsigned(&status["packets"]).map_or_else(
        || crate::i18n::t(lang, "Committed frames unknown", "已提交帧数未知").into(),
        |n| {
            if lang.is_en() {
                format!("{} committed", theme::grouped_u64(n))
            } else {
                format!("已提交 {} 帧", theme::grouped_u64(n))
            }
        },
    )
}

fn kernel_drops(ui: &mut Ui, lang: crate::i18n::Language, status: &Value) {
    let dropped = unsigned(&status["kernel_dropped"]);
    let text = dropped.map_or_else(
        || crate::i18n::t(lang, "Kernel drops unknown", "内核丢包未知").into(),
        |n| {
            if lang.is_en() {
                format!("Kernel drops {}", theme::grouped_u64(n))
            } else {
                format!("内核报告丢包 {}", theme::grouped_u64(n))
            }
        },
    );
    let mut label = RichText::new(text).color(metadata_color(ui));
    if dropped.is_some_and(|n| n > 0) {
        label = label.strong().color(ui.visuals().warn_fg_color);
    }
    ui.label(label).on_hover_text(crate::i18n::t(
        lang,
        "Packet drops reported by the remote capture interface. Unknown means the current session snapshot omitted this counter.",
        "远端采集接口报告的丢包计数。未知表示当前会话快照没有该计数。",
    ));
    if let Some(n) = unsigned(&status["queue_dropped"]).filter(|n| *n > 0) {
        let msg = if lang.is_en() {
            format!("Writer queue dropped {} frames", theme::grouped_u64(n))
        } else {
            format!("写入队列丢失 {} 帧", theme::grouped_u64(n))
        };
        ui.colored_label(ui.visuals().warn_fg_color, msg);
    }
}

fn elapsed_localized(lang: crate::i18n::Language, d: Duration) -> String {
    let seconds = d.as_secs();
    if lang.is_en() {
        match seconds {
            0 => "just now".into(),
            1..=59 => format!("{seconds}s ago"),
            60..=3599 => format!("{}m ago", seconds / 60),
            _ => format!("{}h ago", seconds / 3600),
        }
    } else {
        match seconds {
            0 => "刚刚".into(),
            1..=59 => format!("{seconds} 秒前"),
            60..=3599 => format!("{} 分钟前", seconds / 60),
            _ => format!("{} 小时前", seconds / 3600),
        }
    }
}

fn session_state_localized(lang: crate::i18n::Language, v: &Value) -> &'static str {
    match v["state"].as_str() {
        Some("running") => crate::i18n::t(lang, "Recording", "录制中"),
        Some("stopping") => crate::i18n::t(lang, "Stopping", "正在停止"),
        Some("stopped") => crate::i18n::t(lang, "Stopped", "已停止"),
        Some("failed") => crate::i18n::t(lang, "Failed", "采集失败"),
        Some("interrupted") => crate::i18n::t(lang, "Interrupted", "已中断"),
        _ => crate::i18n::t(lang, "Unknown", "状态未知"),
    }
}

fn byte_size_localized(lang: crate::i18n::Language, v: &Value) -> String {
    let Some(bytes) = unsigned(v) else {
        return crate::i18n::t(lang, "unknown", "未知").into();
    };
    match bytes {
        0..=1023 => format!("{bytes} B"),
        1024..=1_048_575 => format!("{:.1} KiB", bytes as f64 / 1024.0),
        1_048_576..=1_073_741_823 => format!("{:.1} MiB", bytes as f64 / 1_048_576.0),
        _ => format!("{:.1} GiB", bytes as f64 / 1_073_741_824.0),
    }
}

fn operation_label_localized(lang: crate::i18n::Language, op: Op) -> &'static str {
    match op {
        Op::Hello => crate::i18n::t(lang, "Contacting capture agent", "正在联系采集服务"),
        Op::ServiceStart => crate::i18n::t(lang, "Starting remote service", "正在启动远端服务"),
        Op::ServiceRestart => {
            crate::i18n::t(lang, "Restarting remote service", "正在重启远端服务")
        }
        Op::HostInterfaces => {
            crate::i18n::t(lang, "Loading remote interfaces", "正在读取远端网卡")
        }
        Op::Interfaces => crate::i18n::t(lang, "Loading capture interfaces", "正在读取采集接口"),
        Op::Sessions { .. } => crate::i18n::t(lang, "Loading sessions", "正在读取会话目录"),
        Op::Start => crate::i18n::t(lang, "Starting recording", "正在开始录制"),
        Op::Status => crate::i18n::t(lang, "Verifying session", "正在核实会话"),
        Op::Stop => crate::i18n::t(lang, "Requesting recording stop", "正在请求停止录制"),
        Op::Rows(_) => crate::i18n::t(lang, "Querying packets", "正在查询报文"),
        Op::Segments => crate::i18n::t(lang, "Loading sealed segments", "正在读取封存片段目录"),
        Op::Download => crate::i18n::t(lang, "Saving recording", "正在保存录制"),
    }
}

#[cfg(test)]
mod presentation_tests {
    use super::*;

    #[test]
    fn remote_retry_uses_the_same_density_as_the_host_and_recording_actions() {
        let ctx = egui::Context::default();
        ctx.style_mut(theme::configure);
        // Render both layouts, without opening a connection or sending an RPC.
        let mut remote = Remote {
            host: "qa-host".into(),
            pending_start: Some(("lo".into(), "example".into())),
            ..Default::default()
        };
        for size in [Size::Regular, Size::Compact] {
            let out = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.set_max_width(464.);
                    size.apply(ui.spacing_mut());
                    remote.connection_bar(ui, ctx, false);
                    remote.recording_bar(ui, ctx, true);
                });
            });
            let bounds = |label: &str| {
                let mid = out
                    .shapes
                    .iter()
                    .find_map(|s| match &s.shape {
                        egui::Shape::Text(t) if t.galley.text() == label => {
                            Some(t.galley.rect.center() + t.pos.to_vec2())
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| panic!("missing {label}"));
                out.shapes
                    .iter()
                    .filter_map(|s| match &s.shape {
                        egui::Shape::Rect(r) if r.rect.contains(mid) && r.rect.width() < 220. => {
                            Some(r.rect)
                        }
                        _ => None,
                    })
                    .min_by(|a, b| a.area().total_cmp(&b.area()))
                    .unwrap_or_else(|| panic!("missing frame for {label}"))
            };
            let host = bounds("qa-host");
            let connect = bounds("连接");
            assert!((host.center().y - connect.center().y).abs() <= 0.5);
            for r in [
                host,
                connect,
                bounds("重试同一请求"),
                bounds("查询请求状态"),
                bounds("结束核对"),
            ] {
                assert!((r.height() - size.height()).abs() <= 1., "{size:?} {r:?}");
            }
        }
    }

    #[test]
    fn humanizes_capture_quota_errors() {
        for raw in [
            "quota: project capture quota reached",
            "project capture quota reached",
            "capture disk quota reached",
            "  quota: retained session count limit reached\n",
            "远端：quota: retained session count limit reached",
            "远端: quota: retained session count limit reached",
        ] {
            assert_eq!(
                humanize_remote_error(raw, None),
                "远端录制已达上限。请先保存所需记录，再检查远端空间和保留设置。"
            );
        }
    }

    #[test]
    fn humanizes_ssh_diagnostics_and_keeps_other_errors() {
        for timeout in ["Operation timed out", "Connection timed out"] {
            let raw = format!("ssh: connect to host example port 2222: {timeout}\n");
            assert_eq!(
                humanize_remote_error(&raw, None),
                "SSH 连接超时（端口 2222），请检查目标主机和 SSH 服务"
            );
        }
        assert_eq!(
            humanize_remote_error("Connection refused", Some(2222)),
            "SSH 连接被拒绝（端口 2222），请确认目标端口已监听"
        );
        assert_eq!(
            humanize_remote_error(
                "ssh: connect to host example port 2345: Connection refused",
                None
            ),
            "SSH 连接被拒绝（端口 2345），请确认目标端口已监听"
        );
        assert_eq!(
            humanize_remote_error("example: Permission denied (publickey,password).", None),
            "SSH 认证失败（请检查密钥或远端授权配置）"
        );
        for raw in [
            "No route to host",
            "ssh: Could not resolve hostname example",
        ] {
            assert_eq!(
                humanize_remote_error(raw, None),
                "主机不可达或无法解析（请检查网络/Tailscale 状态）"
            );
        }
        assert_eq!(
            humanize_remote_error("  agent exited\n", None),
            "agent exited"
        );
    }

    #[test]
    fn listen_controls_keep_left_to_right_order_inside_right_to_left_header() {
        let ctx = egui::Context::default();
        let mut remote = Remote::default();
        let run = |remote: &mut Remote| {
            ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        remote.show_listen_action(ui, ctx);
                    });
                });
            })
        };
        let _ = run(&mut remote);
        let out = run(&mut remote);
        let position = |label: &str| {
            out.shapes.iter().find_map(|shape| {
                if let egui::Shape::Text(text) = &shape.shape {
                    (text.galley.text() == label).then_some(text.pos.x)
                } else {
                    None
                }
            })
        };
        assert!(position("选择网卡").unwrap() < position("开始监听").unwrap());
    }

    #[test]
    fn long_remote_interface_names_do_not_push_the_listen_button_onto_a_second_line() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        ctx.set_style(style);
        let name = "Local Area Connection* 11 — Ethernet Adapter (extended)";
        let mut remote = Remote {interface: name.into(), ..Remote::default()};
        for running in [false, true] {
            if running {
                remote.recording = json!({"interface":name,"state":"running","session_id":"qa1"});
            }
            let render = |r:&mut Remote| ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    theme::control_row(ui);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        r.show_listen_action(ui,ctx);
                    });
                });
            });
            let _ = render(&mut remote);
            let out=render(&mut remote);
            let position = |label:&str| out.shapes.iter().find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text()==label =>
                    Some(t.galley.rect.translate(t.pos.to_vec2()).center()),
                _=>None,
            }).expect("readable control");
            let a = position(name);
            let b = position(if running {"停止监听"} else {"开始监听"});
            assert!(a.x < b.x && (a.y-b.y).abs() < 3.0, "{a:?} {b:?}");
        }
    }

    #[test]
    fn disconnected_remote_shows_actionable_connection_and_errors() {
        let ctx = egui::Context::default();
        let mut remote = Remote {
            open: true,
            entered: true,
            ..Remote::default()
        };
        let render = |remote: &mut Remote| {
            ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| remote.show_controls(ui, ctx));
            })
        };
        let labels = |out: &egui::FullOutput| {
            out.shapes
                .iter()
                .filter_map(|s| {
                    if let egui::Shape::Text(t) = &s.shape {
                        Some(t.galley.text().to_owned())
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
        };
        render(&mut remote);
        let initial = labels(&render(&mut remote));
        assert!(initial.iter().any(|t| t == "连接"));
        assert!(!initial.iter().any(|t| t == "开始远端录制"));
        assert!(!initial
            .iter()
            .any(|t| ["远端录制", "查看会话", "报文筛选", "封存片段"].contains(&t.as_str())));
        remote.error = Some((Op::Hello, "主机不可达".into()));
        assert!(labels(&render(&mut remote))
            .iter()
            .any(|t| t == "主机不可达"));
        assert!(!labels(&render(&mut remote))
            .iter()
            .any(|t| t == "启动隔离服务"));
        let unavailable = labels(&render(&mut remote));
        assert!(!unavailable.iter().any(|t| t == "开始远端录制"));
        assert!(unavailable.iter().any(|t| t == "重试"));
        remote.host = "other".into();
        assert!(!labels(&render(&mut remote))
            .iter()
            .any(|t| t == "开始远端录制"));
        let session = json!({"interface":"en0","started_ns":"1750000000100000000"});
        let title = session_caption(&session);
        assert!(title.contains("en0") && !title.contains("gui-"));
    }

    #[test]
    fn first_entry_reads_once_and_return_preserves_selection() {
        fn fixture(_: &str, request: Value) -> Reply {
            Ok(request)
        }
        let ctx = egui::Context::default();
        let mut remote = Remote {
            open: true,
            fixture_bridge: Some(fixture),
            ..Remote::default()
        };
        let render = |remote: &mut Remote| {
            let _ = ctx.run(egui::RawInput::default(), |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| remote.show_controls(ui, ctx));
            });
        };
        render(&mut remote);
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Hello));
        assert!(!remote.one_click);
        remote.open = false;
        remote.show(&ctx);
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Interfaces));
        remote.session = "preserved".into();
        remote.row_start = "123".into();
        remote.open = true;
        render(&mut remote);
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Interfaces));
        assert_eq!(remote.session, "preserved");
        assert_eq!(remote.row_start, "123");
    }

    #[test]
    fn unavailable_service_is_not_reconnected_on_return() {
        fn unavailable(_: &str, _: Value) -> Reply {
            Err(Error::ServiceUnavailable)
        }
        for profile in [Profile::Official, Profile::PreviewV4] {
            let ctx = egui::Context::default();
            let mut remote = Remote {
                open: true,
                profile,
                fixture_bridge: Some(unavailable),
                ..Remote::default()
            };
            let render = |remote: &mut Remote| {
                let _ = ctx.run(egui::RawInput::default(), |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| remote.show_controls(ui, ctx));
                });
            };
            render(&mut remote);
            assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Hello));
            remote.show(&ctx);
            assert!(remote.link == Link::Lost);
            if profile == Profile::Official {
                assert_eq!(
                    remote.pending.as_ref().map(|p| p.op),
                    Some(Op::HostInterfaces)
                );
                remote.show(&ctx);
            }
            assert!(remote.pending.is_none());
            assert_eq!(remote.profile, profile);
            remote.open = false;
            remote.open = true;
            render(&mut remote);
            assert!(remote.pending.is_none());
            assert!(remote.link == Link::Lost);
            assert_eq!(remote.profile, profile);
        }
    }

    #[test]
    fn connection_only_marks_explicit_v4_preview_and_keeps_link_status() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        crate::theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        ctx.set_style(style);
        let render = |remote: &mut Remote, preview, width| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 560.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .show(ctx, |ui| remote.connection_bar(ui, ctx, preview));
                },
            )
        };
        let text_geometry = |out: &egui::FullOutput, label| {
            out.shapes.iter().find_map(|shape| {
                let egui::Shape::Text(text) = &shape.shape else {
                    return None;
                };
                if text.galley.text() != label || text.galley.rows.len() != 1 {
                    return None;
                }
                // Wrapping horizontal labels include the previous widgets' indent in their galley rect.
                let visible = text.galley.mesh_bounds.translate(text.pos.to_vec2());
                let baseline = text.pos.y + text.galley.rows[0].glyphs.first()?.pos.y;
                (visible.is_positive() && shape.clip_rect.contains_rect(visible))
                    .then_some((visible, baseline))
            })
        };
        for width in [440.0, 900.0] {
            let mut remote = Remote::default();
            let preconnect = render(&mut remote, true, width);
            assert!(text_geometry(&preconnect, "v4 预览").is_some());
            assert!(text_geometry(&preconnect, "尚未连接").is_some());
            remote.source = "remote-host".into();
            remote.link = Link::Available;
            remote.last_rx = Some(Instant::now());
            let normal = render(&mut remote, false, width);
            assert!(text_geometry(&normal, "remote-host").is_some());
            assert!(text_geometry(&normal, "v4 预览").is_none());
            assert!(text_geometry(&normal, "可访问").is_some());
            let preview = render(&mut remote, true, width);
            let (host, host_baseline) = text_geometry(&preview, "remote-host").unwrap();
            let (marker, marker_baseline) = text_geometry(&preview, "v4 预览").unwrap();
            eprintln!("{width}pt host={host:?} baseline={host_baseline}, preview={marker:?} baseline={marker_baseline}");
            assert!(host.right() < marker.left() && (host_baseline - marker_baseline).abs() < 1.0);
            assert!(text_geometry(&preview, "可访问").is_some());
        }
    }

    #[test]
    fn remote_recording_quality_distinguishes_committed_loss_and_cached_state() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        crate::theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        let warning = style.visuals.warn_fg_color;
        ctx.set_style(style);
        let render = |remote: &mut Remote, width| {
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 560.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        remote.recording_bar(ui, ctx, false);
                    });
                },
            );
            output
                .shapes
                .into_iter()
                .filter_map(|shape| {
                    let egui::Shape::Text(text) = shape.shape else {
                        return None;
                    };
                    let rect = text.galley.rect.translate(text.pos.to_vec2());
                    let visible = shape.clip_rect.contains_rect(rect);
                    let alert = text
                        .galley
                        .job
                        .sections
                        .iter()
                        .any(|section| section.format.color == warning);
                    Some((text.galley.text().to_owned(), visible, alert))
                })
                .collect::<Vec<_>>()
        };
        for width in [440.0, 900.0] {
            let running = json!({"session_id":"run", "interface":"pa21a", "state":"running",
                "packets":"20", "truncated":"0", "kernel_dropped":null});
            let mut remote = Remote {
                source: "fixture-host".into(),
                link: Link::Available,
                recording_checked: Some(Instant::now()),
                recording: running.clone(),
                status: running,
                session: "run".into(),
                ..Default::default()
            };
            let active = render(&mut remote, width);
            remote.link = Link::Disconnected;
            let disconnected = render(&mut remote, width);
            remote.link = Link::Available;
            remote.recording["kernel_dropped"] = json!("85068");
            let dropped = render(&mut remote, width);
            remote.recording["kernel_dropped"] = json!(0);
            let zero = render(&mut remote, width);

            let assert_label = |labels: &[(String, bool, bool)], text: &str, alert| {
                assert_eq!(
                    labels
                        .iter()
                        .filter(|(label, visible, is_alert)| label == text
                            && *visible
                            && *is_alert == alert)
                        .count(),
                    1,
                    "{width}pt expected one visible {text:?} (alert={alert}), labels: {labels:?}"
                );
            };
            assert_label(&active, "录制中 · pa21a · 已提交 20 帧", false);
            assert_label(&active, "内核丢包未知", false);
            assert_label(&active, "停止录制", false);
            assert_label(
                &disconnected,
                "状态待确认 · fixture-host 上次录制中 · pa21a · 已提交 20 帧",
                true,
            );
            assert_label(&dropped, "内核报告丢包 85,068", true);
            assert_label(&zero, "内核报告丢包 0", false);
        }
    }

    #[test]
    fn workspace_permission_banner_wraps_and_copies_or_restarts_on_click() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        crate::theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        ctx.set_style(style);

        let mut remote = Remote::from_config(config::RemoteConfig {
            host: "remote-host".into(),
            agent_bin: "/opt/custom/agent".into(),
            ..config::RemoteConfig::default()
        });
        remote.source = "remote-host".into();
        remote.link = Link::Available;
        remote.error = Some((
            Op::Start,
            Error::Remote {
                code: "permission_denied".into(),
                message: "AF_PACKET capture requires permission".into(),
            }
            .to_string(),
        ));
        remote.fixture_bridge = Some(|_, request| Ok(request));

        let render = |remote: &mut Remote, width, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 480.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    remote.show_workspace_banner_with_error(ctx, None);
                },
            )
        };
        let bounds = |output: &egui::FullOutput, label: &str| {
            output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) if text.galley.text() == label => {
                        let rect = text.galley.mesh_bounds.translate(text.pos.to_vec2());
                        assert!(shape.clip_rect.contains_rect(rect), "{label} was clipped");
                        Some(rect)
                    }
                    _ => None,
                })
                .expect(label)
        };
        let width = 335.0;
        let _ = render(&mut remote, width, vec![]);
        let out = render(&mut remote, width, vec![]);
        let summary = bounds(
            &out,
            "请管理员检查远端网卡采集权限 (CAP_NET_RAW)",
        );
        assert!(summary.right() <= width);
        let copy = bounds(&out, "复制诊断信息").center();
        let restart = bounds(&out, "重启远端服务").center();
        let click = |remote: &mut Remote, pos| {
            let pointer = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            let _ = render(
                remote,
                width,
                vec![egui::Event::PointerMoved(pos), pointer(true)],
            );
            render(remote, width, vec![pointer(false)])
        };
        let copied = click(&mut remote, copy);
        assert!(copied
            .platform_output
            .commands
            .iter()
            .any(|command| matches!(
                command,
                egui::OutputCommand::CopyText(text)
                    if text == "Linux · AF_PACKET · 缺少网卡采集权限 (CAP_NET_RAW) · /opt/custom/agent"
            )));
        assert_eq!(
            remote.notice_message(),
            Some("已复制采集诊断信息")
        );

        click(&mut remote, restart);
        assert_eq!(remote.pending.as_ref().unwrap().op, Op::ServiceRestart);
    }

    #[test]
    fn workspace_banner_shows_the_recovery_action_for_the_typed_feed_failure() {
        let mut remote = Remote::default();
        for (error, expected, hidden) in [
            (
                RemoteFeedErrorDetails::Retryable("capture read timed out"),
                "重试读取",
                "点左上角的会话名称，重新加载会话",
            ),
            (
                RemoteFeedErrorDetails::RequiresReload("source snapshot was replaced"),
                "点左上角的会话名称，重新加载会话",
                "重试读取",
            ),
        ] {
            let ctx = egui::Context::default();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(960.0, 480.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    remote.show_workspace_banner_with_error(ctx, Some(error));
                },
            );
            let has_label = |expected| {
                output.shapes.iter().any(|shape| {
                matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == expected)
            })
            };
            assert!(has_label(expected), "missing {expected}");
            assert!(!has_label(hidden), "unexpected {hidden}");
        }
    }

    fn source_header(remote:&mut Remote,ctx:&egui::Context) {
        egui::TopBottomPanel::top("source-controls").show(ctx, |ui| {
            theme::control_row(ui);
            ui.horizontal(|ui| {
                let (title,_)=remote.header_title(ctx);
                ui.menu_button(title,|ui| {
                    ui.set_min_width(178.);
                    remote.host_actions(ui,ctx);
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),|ui|{
                    remote.header_command(ui,ctx);
                });
            });
        });
        remote.show_workspace_banner_with_error(ctx,None);
    }
    #[test]
    fn source_bar_shows_start_service_button_and_starting_state() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        crate::theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        ctx.set_style(style);

        let mut remote = Remote::from_config(config::RemoteConfig::default());
        let render = |remote: &mut Remote| {
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(960.0, 480.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    source_header(remote,ctx);
                },
            );
            output
                .shapes
                .into_iter()
                .filter_map(|shape| {
                    if let egui::Shape::Text(text) = shape.shape {
                        Some(text.galley.text().to_owned())
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
        };

        let _ = render(&mut remote);
        let first_use = render(&mut remote);
        assert!(first_use.iter().any(|t| t == "配置远端主机…"));
        assert!(!first_use.iter().any(|t| matches!(t.as_str(), "连接" | "开始监听" | "remote-host")));
        remote = Remote::from_config(config::RemoteConfig {
            host: "remote-host".into(),
            ..Default::default()
        });
        remote.link = Link::Lost;
        remote.error = Some((Op::Hello, Error::ServiceUnavailable.to_string()));
        let _ = render(&mut remote);
        let lost_labels = render(&mut remote);
        assert!(lost_labels.iter().any(|t| t.contains("remote-host")));
        assert!(lost_labels.iter().any(|t| t == "启动远端服务"));
        assert!(!lost_labels.iter().any(|t| t == "重试连接"));

        let (_tx, rx) = mpsc::sync_channel(1);
        remote.link = Link::Connecting;
        remote.pending = Some(Pending {
            op: Op::ServiceStart,
            args: Value::Null,
            rx,
        });
        let starting_labels = render(&mut remote);
        assert!(starting_labels.iter().any(|t| t == "正在启动服务…"));
        assert!(starting_labels.iter().any(|t| t=="取消"));
    }

    #[test]
    fn source_bar_switches_host_and_only_offers_listening_once_connected() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        crate::theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        ctx.set_style(style);

        let mut store = config::RemoteConfigStore::from_single(config::RemoteConfig {
            host: "remote-host".into(),
            ..Default::default()
        });
        store.add_profile(
            "capture-node".into(),
            config::RemoteConfig {
                host: "analyst@198.51.100.10".into(),
                ..config::RemoteConfig::default()
            },
        );
        let mut remote = Remote::from_store(store);
        remote.fixture_bridge = Some(|_, request| Ok(request));
        remote.link = Link::Disconnected;

        let render = |remote: &mut Remote, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(960.0, 480.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    source_header(remote,ctx);
                },
            )
        };
        let collect_labels = |output: &egui::FullOutput| {
            output
                .shapes
                .iter()
                .filter_map(|shape| {
                    if let egui::Shape::Text(text) = &shape.shape {
                        Some(text.galley.text().to_owned())
                    } else {
                        None
                    }
                })
                .collect::<Vec<_>>()
        };

        // 1. Offline: shows host tag pill + single primary "连接" button.
        let _ = render(&mut remote, vec![]);
        let offline = render(&mut remote, vec![]);
        let offline_labels = collect_labels(&offline);
        assert!(offline_labels.iter().any(|t| t.contains("capture-node")));
        assert!(offline_labels.iter().any(|t| t == "连接"));
        assert!(!offline_labels.iter().any(|t| t == "远端设置…"));

        assert!(!offline_labels.iter().any(|t| t == "开始监听" || t == "选择网卡"));
        remote.link = Link::Available;
        remote.source = "analyst@198.51.100.10".into();
        let _ = render(&mut remote, vec![]);
        let connected = render(&mut remote, vec![]);
        let connected_labels = collect_labels(&connected);
        assert!(connected_labels.iter().any(|t| t == "capture-node"));
        assert!(!connected_labels.iter().any(|t| t.contains("选择会话")));
        assert!(connected_labels.iter().any(|t| t == "开始监听"));
        assert!(!connected_labels.iter().any(|t| t == "连接" || t == "断开连接" || t=="刷新会话"));
        remote.recording = json!({"session_id":"rec-1","interface":"wlp2s0","state":"running","packets":"10"});
        let recording = render(&mut remote, vec![]);
        assert!(collect_labels(&recording).iter().any(|t| t == "停止监听"));
        remote.link = Link::Disconnected;
        remote.recording=Value::Null;
        let _=render(&mut remote,vec![]);
        let offline=render(&mut remote,vec![]);
        let pill_center = offline
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text().contains("capture-node") => Some(
                    text.galley
                        .mesh_bounds
                        .translate(text.pos.to_vec2())
                        .center(),
                ),
                _ => None,
            })
            .expect("host tag pill");
        let click = |remote: &mut Remote, pos| {
            let pointer = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            let _ = render(remote, vec![egui::Event::PointerMoved(pos), pointer(true)]);
            let _ = render(remote, vec![pointer(false)]);
            render(remote, vec![])
        };
        let popup = click(&mut remote, pill_center);
        let popup_labels = collect_labels(&popup);
        assert!(popup_labels.iter().any(|t| t == "capture-node"));
        assert!(popup_labels.iter().any(|t| t.contains("remote-host")));
        assert!(popup_labels.iter().any(|t| t == "管理远端主机…"));

        let remote_host_center = popup
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text().contains("remote-host") => Some(
                    text.galley
                        .mesh_bounds
                        .translate(text.pos.to_vec2())
                        .center(),
                ),
                _ => None,
            })
            .expect("remote-host menu item");
        let _ = click(&mut remote, remote_host_center);
        assert_eq!(remote.active_profile_tag(), "remote-host");
        assert_eq!(remote.link, Link::Connecting);
        assert_eq!(remote.pending.as_ref().map(|p| p.op), Some(Op::Hello));
    }

    #[test]
    fn background_status_poll_never_flashes_listen_button_or_drops_stop_click() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        crate::theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        ctx.set_style(style);

        let mut remote = Remote::from_config(config::RemoteConfig::default());
        remote.fixture_bridge = Some(|_, request| Ok(request));
        remote.source = "remote-host".into();
        remote.link = Link::Available;
        remote.interfaces = vec![json!({"name":"eth0","state":"UP","supported":true})];
        remote.interface = "eth0".into();

        // 1. Idle with a background status poll in flight: must still display "开始监听", NOT "正在准备…".
        remote.request_status("rec-0", &ctx);
        let render_action = |remote: &mut Remote, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(480.0, 200.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .show(ctx, |ui| remote.show_listen_action(ui, ctx));
                },
            )
        };
        let _ = render_action(&mut remote, vec![]);
        let idle_out = render_action(&mut remote, vec![]);
        let idle_labels: Vec<_> = idle_out
            .shapes
            .iter()
            .filter_map(|s| match &s.shape {
                egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        assert!(idle_labels.iter().any(|t| t == "开始监听"));
        assert!(!idle_labels.iter().any(|t| t == "正在准备…"));

        // 2. Running with a background status poll in flight: clicking "停止监听" queues Op::Stop.
        remote.recording = json!({
            "session_id": "rec-1",
            "interface": "eth0",
            "state": "running",
            "packets": "5"
        });
        remote.recording_checked = Some(Instant::now());
        let _ = render_action(&mut remote, vec![]);
        let running_out = render_action(&mut remote, vec![]);
        let stop_center = running_out
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == "停止监听" => Some(
                    text.galley
                        .mesh_bounds
                        .translate(text.pos.to_vec2())
                        .center(),
                ),
                _ => None,
            })
            .expect("停止监听 button");
        let pointer = |pressed| egui::Event::PointerButton {
            pos: stop_center,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let _ = render_action(
            &mut remote,
            vec![egui::Event::PointerMoved(stop_center), pointer(true)],
        );
        let _ = render_action(&mut remote, vec![pointer(false)]);
        assert!(remote.queued_user_op.is_some());
    }

    #[test]
    fn workspace_banner_uses_rounded_tinted_surface_for_progress_and_error() {
        let ctx = egui::Context::default();
        ctx.style_mut(theme::configure);

        let mut progress_remote = Remote {
            download: Some(download::Progress {
                total: 4096,
                written: Arc::new(std::sync::atomic::AtomicU64::new(1024)),
            }),
            ..Remote::default()
        };
        let progress_out = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(640.0, 320.0),
                )),
                ..Default::default()
            },
            |ctx| {
                progress_remote.show_workspace_banner_with_error(ctx, None);
            },
        );
        assert!(progress_out.shapes.iter().any(|s| match &s.shape {
            egui::Shape::Rect(r) => {
                r.fill == theme::BANNER_BG && r.corner_radius == egui::CornerRadius::same(10)
            }
            _ => false,
        }));

        let mut error_remote = Remote::default();
        let error_out = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(640.0, 320.0),
                )),
                ..Default::default()
            },
            |ctx| {
                error_remote.show_workspace_banner_with_error(
                    ctx,
                    Some(RemoteFeedErrorDetails::Retryable("capture read timed out")),
                );
            },
        );
        assert!(error_out.shapes.iter().any(|s| match &s.shape {
            egui::Shape::Rect(r) => {
                r.fill == theme::ERROR_SURFACE && r.corner_radius == egui::CornerRadius::same(10)
            }
            _ => false,
        }));
    }
}
