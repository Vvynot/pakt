//! The remote recorder owns its files and survives a desktop disconnect.
//! Review a close or host switch even while looking at the local tab.
//! Only an explicit stop may send a mutation. Acknowledging this dialog
//! reissues an ordinary close so local save and menu-bar guards still run.
use super::*;
use crate::theme;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct RecordingKey {
    host: String,
    profile: String,
    session: String,
    interface: String,
    started: Option<String>,
    generation: Option<String>,
}

impl RecordingKey {
    fn current(remote: &Remote) -> Option<Self> {
        let row = &remote.recording;
        let (session, interface, started, generation) =
            if let Some((interface, id)) = remote.pending_start.as_ref() {
                (id.clone(), interface.clone(), None, None)
            } else {
                (
                    string(&row["session_id"])?,
                    string(&row["interface"]).unwrap_or_default(),
                    unsigned(&row["started_ns"]).map(|n| n.to_string()),
                    string(&row["generation"]),
                )
            };
        Some(Self {
            host: remote.source.clone(),
            profile: remote.active_profile_id().to_owned(),
            session,
            interface,
            started,
            generation,
        })
    }

    fn can_stop(&self, remote: &Remote) -> bool {
        remote.recording_status_is_current()
            && remote.pending_start.is_none()
            && remote.recording["state"] == "running"
            && !self.session.is_empty()
            && (!remote.session_generation_capable
                || self.generation.as_ref().is_some_and(|g| {
                    g.len() == 32
                        && g.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                }))
    }
}

#[derive(PartialEq, Eq)]
enum Step {
    Ask,
    Stopping(Instant),
    Unconfirmed,
    Release(Instant),
}

pub(super) struct CloseCheck {
    key: RecordingKey,
    step: Step,
    switch: Option<config::RemoteHostProfile>,
}

impl Remote {
    pub(super) fn request_profile_switch(&mut self, id: &str, ctx: &egui::Context) {
        if self.active_profile_id() == id || self.close_check.is_some() {
            return;
        }
        let Some(target) = self.store.profile(id).cloned() else {
            return;
        };
        if self.has_pending_download() {
            self.notice = Some(
                crate::i18n::tr(
                    ctx,
                    "Saving remote recording; wait until it finishes before switching hosts.",
                    "正在保存远端录制，完成后再切换主机。",
                )
                .into(),
            );
            return;
        }
        if self.background_recording_known().is_none() {
            self.switch_profile_now(id, ctx);
        } else if let Some(key) = RecordingKey::current(self) {
            self.close_check = Some(CloseCheck {
                key,
                step: Step::Ask,
                switch: Some(target),
            });
            ctx.request_repaint();
        }
    }

    fn leave_source(&mut self, mut check: CloseCheck, ctx: &egui::Context) {
        if let Some(target) = check.switch {
            if self.has_pending_download() || self.store.profile(&target.id) != Some(&target) {
                self.notice = Some(
                    crate::i18n::tr(
                        ctx,
                        "Connection settings changed; please select the host again.",
                        "连接信息已变化，请重新选择主机。",
                    )
                    .into(),
                );
                return;
            }
            self.switch_profile_now(&target.id, ctx);
        } else {
            check.step = Step::Release(Instant::now());
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            self.close_check = Some(check);
        }
    }

    pub(crate) fn stop_capture(&mut self, id: String, ctx: &egui::Context) {
        let Some(key) = RecordingKey::current(self) else {
            return;
        };
        if key.session != id || !self.interactive_ready() || !key.can_stop(self) {
            self.notice = Some(
                crate::i18n::tr(
                    ctx,
                    "Confirm current recording status before stopping.",
                    "请先确认当前录制，再停止监听",
                )
                .into(),
            );
            return;
        }
        if self.pending_is_background_status() {
            self.queued_user_op = Some(QueuedAction::Stop(key));
            ctx.request_repaint();
        } else {
            self.stop_if_current(&key, ctx);
        }
    }

    pub(super) fn stop_if_current(&mut self, key: &RecordingKey, ctx: &egui::Context) {
        // Recheck after the pending heartbeat. Legacy agents have no
        // generation token, so also compare the start time and interface.
        if !self.ready() || !key.can_stop(self) || RecordingKey::current(self).as_ref() != Some(key)
        {
            self.notice = Some(
                crate::i18n::tr(
                    ctx,
                    "Recording status changed; verify before retrying.",
                    "录制状态已变化，请确认后再操作",
                )
                .into(),
            );
            return;
        }
        let mut args = json!({"session_id": key.session});
        if self.session_generation_capable {
            args["generation"] = json!(key.generation);
        }
        self.request(Op::Stop, args, ctx);
    }

    pub(crate) fn review_close(&mut self, ctx: &egui::Context) {
        let requested = ctx.input(|i| i.viewport().close_requested());
        if self.close_check.is_none() && (!requested || self.background_recording_known().is_none())
        {
            return;
        }
        let Some(key) = RecordingKey::current(self) else {
            self.close_check = None;
            return;
        };
        let mut check = match self.close_check.take() {
            Some(check) if check.key == key => check,
            Some(check) if check.switch.is_some() && !requested => {
                self.notice = Some(
                    crate::i18n::tr(
                        ctx,
                        "Remote recording status changed; please select the host again.",
                        "远端录制状态已变化，请重新选择主机。",
                    )
                    .into(),
                );
                return;
            }
            _ if self.background_recording_known().is_some() => CloseCheck {
                key,
                step: Step::Ask,
                switch: None,
            },
            _ => return,
        };
        if let Step::Release(at) = check.step {
            if at.elapsed() < Duration::from_secs(2) {
                if !requested {
                    self.close_check = Some(check);
                }
                return;
            }
            if !requested {
                return;
            }
            check.step = Step::Ask;
        }
        if requested {
            crate::platform_window::cancel_close_and_reveal(ctx);
            let id = ctx.viewport_id();
            ctx.input_mut(|input| {
                if let Some(info) = input.raw.viewports.get_mut(&id) {
                    info.events
                        .retain(|e| !matches!(e, egui::ViewportEvent::Close));
                }
            });
        }
        let switching = check.switch.is_some();
        let fresh = self.recording_status_is_current() && self.pending_start.is_none();
        let stopped = fresh && self.recording["state"] == "stopped";
        if let Step::Stopping(at) = check.step {
            if stopped {
                if switching {
                    self.leave_source(check, ctx);
                } else {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                return;
            }
            if self.link != Link::Available
                || at.elapsed() > Duration::from_secs(15)
                || matches!(self.error, Some((Op::Stop, _))) && !self.user_busy()
                || !is_active(&self.recording)
            {
                check.step = Step::Unconfirmed;
            } else {
                ctx.request_repaint_after(STOPPING_POLL_INTERVAL);
            }
        }
        let lang = crate::i18n::current(ctx);
        let waiting = matches!(check.step, Step::Stopping(_));
        let (title, message) = if stopped {
            (
                crate::i18n::t(lang, "Remote Recording Stopped", "远端录制已停止"),
                crate::i18n::t(lang, "The recording is saved on the server.", "录制保存在服务器上。"),
            )
        } else if switching && check.step == Step::Unconfirmed {
            (
                crate::i18n::t(lang, "Stop Unconfirmed", "未能确认停止"),
                crate::i18n::t(
                    lang,
                    "The previous host may still be recording. Cancel switching and reconnect to verify.",
                    "原主机可能仍在录制。可以取消切换，重新连接后核对。",
                ),
            )
        } else if switching && waiting {
            (
                crate::i18n::t(lang, "Stopping Remote Recording", "正在停止远端录制"),
                crate::i18n::t(
                    lang,
                    "Waiting for the host to confirm saving before switching.",
                    "等原主机确认保存后再切换。",
                ),
            )
        } else if switching && (!fresh || !is_active(&self.recording)) {
            (
                crate::i18n::t(lang, "Remote Status Unconfirmed", "远端状态待确认"),
                crate::i18n::t(
                    lang,
                    "Switching hosts will not stop any recording on the previous host.",
                    "切换主机不会停止原主机上的录制。",
                ),
            )
        } else if switching {
            (
                crate::i18n::t(lang, "Switch Remote Host", "切换远端主机"),
                crate::i18n::t(
                    lang,
                    "Keep recording on the previous host? You can switch back later to resume viewing.",
                    "要让原主机继续录制吗？切换回来可以接着查看。",
                ),
            )
        } else if check.step == Step::Unconfirmed {
            (
                crate::i18n::t(lang, "Stop Unconfirmed", "未能确认停止"),
                crate::i18n::t(
                    lang,
                    "Return to verify on the remote host. Closing the window may leave recording active on the server.",
                    "请回到远端核对。关闭窗口后，服务器可能仍在录制。",
                ),
            )
        } else if waiting {
            (
                crate::i18n::t(lang, "Stopping Remote Recording", "正在停止远端录制"),
                crate::i18n::t(
                    lang,
                    "Waiting for server confirmation before closing, or return to the workbench.",
                    "等服务器确认后关闭。也可以先回到工作台。",
                ),
            )
        } else if fresh && self.recording["state"] == "stopping" {
            (
                crate::i18n::t(lang, "Server Stopping Recording", "服务器正在结束录制"),
                crate::i18n::t(
                    lang,
                    "If you close the window now, the server will still save the recorded data.",
                    "现在关闭窗口，服务器仍会保存已录内容。",
                ),
            )
        } else if !fresh || !is_active(&self.recording) {
            (
                crate::i18n::t(lang, "Remote Status Unconfirmed", "远端状态待确认"),
                crate::i18n::t(
                    lang,
                    "Closing the window will not stop listening. Reconnect later to verify recording status.",
                    "仅关闭窗口不会停止监听。重新连接后可核对录制状态。",
                ),
            )
        } else {
            (
                crate::i18n::t(lang, "Remote Recording Active", "远端还在录制"),
                crate::i18n::t(
                    lang,
                    "Closing the window keeps recording running. Stopping saves the recording on the server.",
                    "仅关窗会继续录制。停止后，录制保存在服务器上。",
                ),
            )
        };
        let mut cancel = false;
        let mut leave = false;
        let mut stop = false;
        theme::surfaces::modal(ctx, "review-remote-recording").show(ctx, |ui| {
            theme::surfaces::dialog_header(ui, 408., title);
            let mut label = format!("{} · {}", self.active_profile_tag(), check.key.interface);
            if let Some(target) = &check.switch {
                label.push_str("  →  ");
                label.push_str(&target.tag);
            }
            ui.add(egui::Label::new(egui::RichText::new(&label).color(theme::ACCENT)).truncate())
                .on_hover_text(label);
            ui.add_space(8.);
            ui.label(message);
            theme::surfaces::actions(ui, |ui| {
                cancel = ui
                    .add(theme::control_button(if waiting {
                        crate::i18n::t(lang, "Back to Workbench", "回到工作台")
                    } else {
                        crate::i18n::t(lang, "Cancel", "取消")
                    }))
                    .clicked()
                    || ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
                if !waiting {
                    leave = ui
                        .add(theme::control_button(if switching {
                            if stopped {
                                crate::i18n::t(lang, "Switch Host", "切换主机")
                            } else {
                                crate::i18n::t(lang, "Switch Without Stopping", "仅切换主机")
                            }
                        } else if stopped {
                            crate::i18n::t(lang, "Close Window", "关闭窗口")
                        } else {
                            crate::i18n::t(lang, "Close Without Stopping", "仅关闭窗口")
                        }))
                        .clicked();
                }
                if !waiting && check.key.can_stop(self) {
                    stop = theme::prominent_action(
                        ui,
                        if switching {
                            crate::i18n::t(lang, "Stop & Switch", "停止后切换")
                        } else {
                            crate::i18n::t(lang, "Stop & Close", "停止并关闭")
                        },
                        self.interactive_ready(),
                        theme::ACCENT,
                    )
                    .clicked();
                }
            });
        });
        if cancel {
            if !switching || requested {
                self.close_cancelled = true;
            }
            return;
        }
        if leave {
            self.leave_source(check, ctx);
            return;
        } else if stop {
            self.stop_capture(check.key.session.clone(), ctx);
            check.step = Step::Stopping(Instant::now());
        }
        self.close_check = Some(check);
    }
}
