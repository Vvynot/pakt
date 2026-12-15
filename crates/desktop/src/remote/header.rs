//! The header owns the next safe action. Merely selecting a host never starts a listener.
use super::*;
use crate::theme;
use eframe::egui::{self, Color32, Ui};

impl Remote {
    /// Keep the previous workbench across a disconnect, including an empty
    /// recording that has actually started. Only the first-use state is blank.
    pub(crate) fn needs_first_session(&self) -> bool {
        self.session.is_empty()
            && !is_active(&self.recording)
            && self.pending_start.is_none()
    }

    /// A disconnected reader cannot assert that the remote recorder stopped.
    pub(crate) fn background_recording_known(&self) -> Option<bool> {
        if is_active(&self.recording) {
            Some(self.recording_status_is_current() && self.recording["state"] == "running")
        } else {
            self.pending_start.as_ref().map(|_| false)
        }
    }

    pub(crate) fn header_title(&self, ctx: &egui::Context) -> (String, Color32) {
        let lang = crate::i18n::current(ctx);
        let tag = if self.host.trim().is_empty() {
            crate::i18n::t(lang, "Remote Host", "远端主机")
        } else {
            self.active_profile_tag()
        };
        let title = if !self.session.is_empty() {
            match self.status["interface"].as_str() {
                Some(interface) if !interface.is_empty() => {
                    let start = self.status["started_ns"]
                        .as_str()
                        .and_then(|v| v.parse().ok());
                    match crate::capture_clock::format_local(start, 0, false) {
                        Some(clock) => format!("{tag} · {interface} · {clock}"),
                        None => format!("{tag} · {interface}"),
                    }
                }
                _ => format!("{tag} · {}", crate::i18n::t(lang, "Session", "会话")),
            }
        } else {
            tag.to_owned()
        };
        let color = match self.link {
            Link::Available => theme::ACTIVE,
            Link::Connecting => theme::ALERT,
            Link::Lost => theme::ERROR,
            Link::Disconnected => theme::MUTED,
        };
        (title, color)
    }

    pub(crate) fn header_command(&mut self, ui: &mut Ui, ctx: &egui::Context) -> bool {
        let lang = crate::i18n::current(ctx);
        match self.link {
            Link::Available => self.show_listen_action(ui, ctx),
            Link::Connecting => {
                if theme::header_action(ui, crate::i18n::t(lang, "Cancel", "取消"), false).clicked()
                {
                    self.disconnect();
                }
                let text = match self.pending.as_ref().map(|p| p.op) {
                    Some(Op::ServiceStart) => {
                        crate::i18n::t(lang, "Starting service…", "正在启动服务…")
                    }
                    Some(Op::ServiceRestart) => {
                        crate::i18n::t(lang, "Restarting service…", "正在重启服务…")
                    }
                    _ => crate::i18n::t(lang, "Connecting…", "正在连接…"),
                };
                ui.weak(text);
            }
            _ if self.host.trim().is_empty() => {
                return theme::prominent_action(
                    ui,
                    crate::i18n::t(lang, "Configure Remote Host…", "配置远端主机…"),
                    true,
                    theme::ACCENT,
                )
                .clicked()
            }
            _ if self.can_start_service() && self.is_service_unavailable_error() => {
                if theme::prominent_action(
                    ui,
                    crate::i18n::t(lang, "Start Remote Service", "启动远端服务"),
                    self.pending.is_none(),
                    theme::ACCENT,
                )
                .on_hover_text(crate::i18n::t(
                    lang,
                    "Start and connect to the remote capture agent. Select an interface once connected.",
                    "启动并连接远端采集服务。连接后可选择网卡。",
                ))
                .clicked()
                {
                    self.start_service_now(ctx);
                }
            }
            _ => {
                if theme::prominent_action(
                    ui,
                    crate::i18n::t(lang, "Connect", "连接"),
                    self.pending.is_none(),
                    theme::ACCENT,
                )
                .clicked()
                {
                    self.connect(ctx);
                }
            }
        }
        false
    }

    pub(crate) fn host_options(&mut self, ui: &mut Ui, ctx: &egui::Context) -> bool {
        let lang = crate::i18n::current(ctx);
        let mut switch_to = None;
        egui::ScrollArea::vertical()
            .max_height(168.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for profile in self.profiles() {
                    let selected = self.active_profile_id() == profile.id;
                    let host = if profile.config.host.is_empty() {
                        crate::i18n::t(lang, "SSH host not configured", "尚未填写 SSH 主机")
                    } else {
                        &profile.config.host
                    };
                    if ui
                        .selectable_label(selected, &profile.tag)
                        .on_hover_text(host)
                        .clicked()
                    {
                        if !selected {
                            switch_to = Some(profile.id.clone());
                        }
                        ui.close_menu();
                    }
                }
            });
        if let Some(profile) = switch_to {
            self.request_profile_switch(&profile, ctx);
        }
        if ui
            .add(theme::controls::menu_item(crate::i18n::t(
                lang,
                "Manage Remote Hosts…",
                "管理远端主机…",
            )))
            .clicked()
        {
            ui.close_menu();
            return true;
        }
        false
    }

    /// Secondary operations are always scoped to the host named by the menu.
    pub(crate) fn host_actions(&mut self, ui: &mut Ui, ctx: &egui::Context) -> bool {
        let lang = crate::i18n::current(ctx);
        if !self.is_connected() {
            let settings = self.host_options(ui, ctx);
            if self.pending_start.is_some() || !self.recording.is_null() || self.error.is_some() {
                ui.separator();
                theme::section(
                    ui,
                    crate::i18n::t(lang, "Connection & Recording Details", "连接与录制详情"),
                )
                .show(ui, |ui| self.show_controls(ui, ctx));
            }
            return settings;
        }
        let mut settings = false;
        ui.menu_button(crate::i18n::t(lang, "Switch Host", "切换主机"), |ui| {
            ui.set_min_width(156.0);
            settings = self.host_options(ui, ctx);
        });
        ui.menu_button(
            crate::i18n::t(lang, "Connection Options", "连接选项"),
            |ui| {
                ui.set_min_width(156.0);
                if ui
                    .add_enabled(
                        self.frames_head,
                        egui::Checkbox::new(
                            &mut self.on_demand_mode,
                            crate::i18n::t(lang, "On-Demand Packet Fetch", "按需读取报文"),
                        ),
                    )
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Fetch only the first 160 bytes and load full frames on inspection. Reloads the current session.",
                        "只接收前 160 字节，查看时再取整帧。切换后会重新载入当前会话。",
                    ))
                    .changed()
                {
                    ctx.data_mut(|data| data.insert_temp(egui::Id::new("remote-reload"), true));
                    ctx.request_repaint();
                    ui.close_menu();
                }
                if !is_active(&self.recording)
                    && self.pending_start.is_none()
                    && self.can_restart_service()
                    && ui
                        .add_enabled(
                            !self.user_busy(),
                            theme::controls::menu_item(crate::i18n::t(
                                lang,
                                "Restart Remote Service",
                                "重启远端服务",
                            )),
                        )
                        .on_hover_text(crate::i18n::t(
                            lang,
                            "Restart the remote capture agent",
                            "重新启动远端采集服务",
                        ))
                        .clicked()
                {
                    self.restart_service_now(ctx);
                    ui.close_menu();
                }
                if ui
                    .add(theme::controls::menu_item(crate::i18n::t(
                        lang,
                        "Disconnect",
                        "断开连接",
                    )))
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Keep any active remote recording running on the host",
                        "保留远端正在进行的录制",
                    ))
                    .clicked()
                {
                    self.disconnect();
                    ui.close_menu();
                }
            },
        );
        settings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switching_sources_must_not_claim_a_disconnected_recording_is_live() {
        let mut remote = Remote::test_range_source(
            serde_json::json!({"session_id":"history","state":"stopped","interface":"en0","packets":0}),
            None,
        )
        .unwrap();
        assert!(!remote.needs_first_session());
        assert_eq!(remote.background_recording_known(), None);
        remote.set_test_background_recording(
            serde_json::json!({"session_id":"live","state":"running"}),
        );
        assert_eq!(remote.background_recording_known(), Some(true));
        remote.disconnect_now();
        assert_eq!(remote.background_recording_known(), Some(false));
        remote.set_test_background_recording(
            serde_json::json!({"session_id":"live","state":"stopped"}),
        );
        assert_eq!(remote.background_recording_known(), None);
    }
}
