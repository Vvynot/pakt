//! Preferences share a single reading surface. Navigation stays visible while each page scrolls.
use super::{
    reduce_workbench_motion, theme, workbench_preferences, Analyzer, ChartStyle,
    WorkbenchPreferenceState,
};
use eframe::egui::{self, Id, RichText, Stroke, Vec2};
use theme::controls::choices;
#[path = "host_choices.rs"]
mod host_choices;

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(super) enum Topic {
    #[default]
    General,
    Recording,
    Remote,
}

pub(super) fn select_topic(ctx: &egui::Context, topic: Topic) {
    ctx.data_mut(|data| data.insert_temp(Id::new("settings-topic"), topic));
}

pub(super) fn show_window(
    ctx: &egui::Context,
    open: &mut bool,
    contents: impl FnOnce(&mut egui::Ui, Topic),
) {
    if *open
        && !ctx.wants_keyboard_input()
        && !ctx.memory(|m| m.any_popup_open() || m.top_modal_layer().is_some())
        && ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
    {
        *open = false;
        return;
    }
    let screen = ctx.screen_rect();
    let width = (screen.width() - 48.0).clamp(220.0, 580.0);
    let page_height = (screen.height() - 136.0).clamp(160.0, 520.0);
    let topic_id = Id::new("settings-topic");
    let mut topic = ctx
        .data(|data| data.get_temp::<Topic>(topic_id))
        .unwrap_or_default();
    let reduced = reduce_workbench_motion(ctx);
    theme::surfaces::window(ctx, crate::i18n::tr(ctx, "Settings", "设置"))
        .id(Id::new("workbench-settings"))
        .open(open)
        .resizable(false)
        .fade_in(!reduced)
        .fade_out(!reduced)
        .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
        .show(ctx, |ui| {
            ui.set_width(width);
            ui.vertical_centered(|ui| {
                if let Some(next) = super::workbench_bar::segmented_tabs(
                    ui,
                    topic,
                    &[
                        (Topic::General, crate::i18n::tr(ctx, "General", "通用")),
                        (Topic::Recording, crate::i18n::tr(ctx, "Capture", "采集")),
                        (Topic::Remote, crate::i18n::tr(ctx, "Remote", "远端")),
                    ],
                    false,
                ) {
                    topic = next;
                }
            });
            ui.add_space(6.0);
            egui::ScrollArea::vertical()
                .id_salt(("settings-page", topic))
                .auto_shrink([false, true])
                .max_height(page_height)
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    contents(ui, topic);
                    // The navigation and scroller share a window layer. Scroll only for
                    // newly keyboard-focused controls inside this page, never its tabs.
                    if let Some(control) = ctx
                        .memory(|m| m.focused())
                        .and_then(|id| ctx.read_response(id))
                    {
                        if control.gained_focus()
                            && control.layer_id == ui.layer_id()
                            && ui.min_rect().contains(control.rect.center())
                            && !ui.clip_rect().contains_rect(control.rect)
                        {
                            let animation = if reduced {
                                egui::style::ScrollAnimation::none()
                            } else {
                                ui.style().scroll_animation
                            };
                            control.scroll_to_me_animation(None, animation);
                        }
                    }
                });
        });
    ctx.data_mut(|data| data.insert_temp(topic_id, topic));
}

fn row_divider(ui: &mut egui::Ui) {
    ui.add_space(3.0);
    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width().max(1.0), 1.0),
        egui::Sense::hover(),
    );
    if ui.is_rect_visible(rect) {
        ui.painter().hline(
            rect.x_range(),
            rect.center().y,
            Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
        );
    }
    ui.add_space(3.0);
}

#[derive(Clone)]
enum RemoteFeedback {
    Inline(String, bool),
    SaveFailed(String),
}

#[derive(Clone)]
struct RemoteDraft {
    synced_store: crate::remote::config::RemoteConfigStore,
    editing_id: String,
    tag: String,
    host: String,
    port_text: String,
    agent_bin: String,
    state_dir: String,
    ssh_identity: String,
    strict_host_key: bool,
    auto_connect: bool,
    live_tail_frames: u64,
    service_start_command: String,
    feedback: Option<RemoteFeedback>,
}

impl RemoteDraft {
    fn from_store(
        store: &crate::remote::config::RemoteConfigStore,
        editing_id: Option<&str>,
    ) -> Self {
        let profile = editing_id
            .and_then(|id| store.profile(id))
            .unwrap_or_else(|| store.active());
        let cfg = &profile.config;
        Self {
            synced_store: store.clone(),
            editing_id: profile.id.clone(),
            tag: if cfg.host.is_empty()
                && (profile.tag == "默认主机" || profile.tag == "Default Host")
            {
                String::new()
            } else {
                profile.tag.clone()
            },
            host: cfg.host.clone(),
            port_text: cfg.port.map_or_else(String::new, |p| p.to_string()),
            agent_bin: cfg.agent_bin.clone(),
            state_dir: cfg.state_dir.clone(),
            ssh_identity: cfg.ssh_identity.clone(),
            strict_host_key: cfg.strict_host_key,
            auto_connect: cfg.auto_connect,
            live_tail_frames: cfg.live_tail_frames,
            service_start_command: cfg.service_start_command.clone(),
            feedback: None,
        }
    }

    fn parse(
        &self,
        lang: crate::i18n::Language,
    ) -> Result<crate::remote::config::RemoteHostProfile, String> {
        use crate::remote::config::{normalize_tag, RemoteConfig, RemoteHostProfile};
        let port_trimmed = self.port_text.trim();
        let port = if port_trimmed.is_empty() {
            None
        } else {
            let port_err = crate::i18n::t(
                lang,
                "SSH port must be an integer between 1 and 65535",
                "SSH 端口必须为 1–65535 的整数",
            );
            let parsed = port_trimmed
                .parse::<u16>()
                .map_err(|_| port_err.to_owned())?;
            if parsed == 0 {
                return Err(port_err.to_owned());
            }
            Some(parsed)
        };
        let cfg = RemoteConfig {
            host: self.host.clone(),
            port,
            agent_bin: self.agent_bin.clone(),
            state_dir: self.state_dir.clone(),
            strict_host_key: self.strict_host_key,
            auto_connect: self.auto_connect,
            live_tail_frames: self.live_tail_frames,
            ssh_identity: self.ssh_identity.clone(),
            service_start_command: self.service_start_command.clone(),
        }
        .normalized();
        cfg.validate()?;
        let tag = normalize_tag(
            &self.tag,
            &cfg.host,
            crate::i18n::t(lang, "Host", "主机"),
        );
        let profile = RemoteHostProfile {
            id: self.editing_id.clone(),
            tag,
            config: cfg,
        }
        .normalized();
        profile.validate()?;
        Ok(profile)
    }
}

impl Analyzer {
    pub(super) fn appearance_settings(&mut self, ui: &mut egui::Ui) {
        let id = Id::new("workbench-preferences");
        let mut state = ui
            .ctx()
            .data(|data| data.get_temp::<WorkbenchPreferenceState>(id));
        let old = state.as_ref().map(|p| p.value.clone());
        let issue_id = id.with("save-issue");
        let issue = ui
            .ctx()
            .data(|data| data.get_temp::<theme::UiIssue>(issue_id))
            .or_else(|| workbench_preferences::application_issue(self.workspace_remote));
        if let Some(issue) = issue {
            theme::show_ui_issue(ui, "workbench-preferences-issue", &issue, None);
        }
        theme::surfaces::grouped_card(
            ui,
            Some(crate::i18n::tr(
                ui.ctx(),
                "Interface & Status Bar",
                "界面与状态栏",
            )),
            |ui| {
                use super::presentation;
                let mut display = presentation::current(ui.ctx());
                let prev_language = display.language;
                theme::setting_row(ui, crate::i18n::tr(ui.ctx(), "Language", "语言"), |ui| {
                    choices(
                        ui,
                        &mut display.language,
                        &[
                            (crate::i18n::Language::En, "English"),
                            (crate::i18n::Language::ZhCn, "简体中文"),
                        ],
                    );
                });
                if display.language != prev_language {
                    presentation::change(ui.ctx(), |p| p.language = display.language);
                    ui.ctx().data_mut(|d| {
                        let draft_id = Id::new("remote-settings-draft");
                        if let Some(mut draft) = d.get_temp::<RemoteDraft>(draft_id) {
                            draft.feedback = None;
                            d.insert_temp(draft_id, draft);
                        }
                        d.insert_temp(Id::new("pa-refresh-storage-lang"), true);
                    });
                    ui.ctx().request_repaint();
                }
                row_divider(ui);
                if let Some(prefs) = state.as_mut() {
                    theme::setting_row(
                        ui,
                        crate::i18n::tr(ui.ctx(), "Interface Scale", "界面和文字大小"),
                        |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                                choices(
                                    ui,
                                    &mut prefs.value.interface_scale,
                                    &[
                                        (90, "90%"),
                                        (100, "100%"),
                                        (110, "110%"),
                                        (120, "120%"),
                                        (130, "130%"),
                                    ],
                                );
                                let reset = ui
                                    .add_enabled(
                                        prefs.value.interface_scale
                                            != workbench_preferences::DEFAULT_INTERFACE_SCALE,
                                        theme::control_button(crate::i18n::tr(
                                            ui.ctx(),
                                            "Reset",
                                            "恢复默认",
                                        ))
                                        .frame(false),
                                    )
                                    .on_hover_text(
                                        if crate::i18n::current(ui.ctx())
                                            == crate::i18n::Language::En
                                        {
                                            format!(
                                                "Reset to {}%",
                                                workbench_preferences::DEFAULT_INTERFACE_SCALE
                                            )
                                        } else {
                                            format!(
                                                "恢复默认 {}%",
                                                workbench_preferences::DEFAULT_INTERFACE_SCALE
                                            )
                                        },
                                    );
                                if reset.clicked() {
                                    prefs.value.interface_scale =
                                        workbench_preferences::DEFAULT_INTERFACE_SCALE;
                                }
                            });
                        },
                    );
                    row_divider(ui);
                }
                {
                    theme::setting_row(ui, crate::i18n::tr(ui.ctx(), "Motion", "界面动效"), |ui| {
                        ui.checkbox(
                            &mut display.motion_off,
                            crate::i18n::tr(ui.ctx(), "Reduce motion", "减弱界面动效"),
                        )
                        .on_hover_text(crate::i18n::tr(
                            ui.ctx(),
                            "Reduce UI transition animations and highlight fades",
                            "减少界面过渡动画与高亮渐隐效果",
                        ));
                    });
                    #[cfg(target_os = "macos")]
                    if self.has_menu_bar_companion() {
                        use super::presentation::{Closing, IdleClose, MenuBarStyle};
                        row_divider(ui);
                        theme::setting_row(
                            ui,
                            crate::i18n::tr(ui.ctx(), "Menu Bar", "顶部状态栏"),
                            |ui| {
                                ui.checkbox(
                                    &mut display.show_menu_bar,
                                    crate::i18n::tr(
                                        ui.ctx(),
                                        "Show in menu bar",
                                        "在顶部状态栏显示",
                                    ),
                                )
                                .on_hover_text(crate::i18n::tr(
                                    ui.ctx(),
                                    "Stay resident in the macOS menu bar to view live rates and open the workbench quickly. Turning this off hides the icon and quits the app on window close.",
                                    "开启后常驻顶部状态栏，随时查看实时速率并快速打开工作台；关闭后隐藏状态栏图标，关闭窗口时直接退出应用。",
                                ));
                            },
                        );
                        row_divider(ui);
                        theme::setting_row(
                            ui,
                            crate::i18n::tr(ui.ctx(), "Menu Bar Style", "状态栏样式"),
                            |ui| {
                                ui.add_enabled_ui(display.show_menu_bar, |ui| {
                                    let mut style = display.effective_menu_bar_style();
                                    choices(
                                        ui,
                                        &mut style,
                                        &[
                                            (
                                                MenuBarStyle::IconOnly,
                                                crate::i18n::tr(ui.ctx(), "Icon Only", "仅图标"),
                                            ),
                                            (
                                                MenuBarStyle::TotalRate,
                                                crate::i18n::tr(ui.ctx(), "Total Rate", "单行速率"),
                                            ),
                                            (
                                                MenuBarStyle::DualRate,
                                                crate::i18n::tr(ui.ctx(), "Up / Down", "双行上下行"),
                                            ),
                                        ],
                                    );
                                    if style != display.effective_menu_bar_style() {
                                        display.set_menu_bar_style(style);
                                    }
                                });
                            },
                        );
                        row_divider(ui);
                        theme::setting_row(
                            ui,
                            crate::i18n::tr(ui.ctx(), "Close When Idle", "空闲时关窗"),
                            |ui| {
                                ui.add_enabled_ui(display.show_menu_bar, |ui| {
                                    choices(
                                        ui,
                                        &mut display.idle_close,
                                        &[
                                            (
                                                IdleClose::HideToTray,
                                                crate::i18n::tr(
                                                    ui.ctx(),
                                                    "Hide to Menu Bar",
                                                    "收起到状态栏",
                                                ),
                                            ),
                                            (
                                                IdleClose::QuitApp,
                                                crate::i18n::tr(
                                                    ui.ctx(),
                                                    "Quit App",
                                                    "直接退出应用",
                                                ),
                                            ),
                                        ],
                                    );
                                });
                                if !display.show_menu_bar {
                                    theme::caption(
                                        ui,
                                        crate::i18n::tr(
                                            ui.ctx(),
                                            "Menu bar icon is hidden; closing while idle quits the app",
                                            "状态栏已隐藏，空闲关窗将直接退出",
                                        ),
                                    );
                                }
                            },
                        );
                        row_divider(ui);
                        theme::setting_row(
                            ui,
                            crate::i18n::tr(ui.ctx(), "Close While Capturing", "录制时关窗"),
                            |ui| {
                                choices(
                                    ui,
                                    &mut display.close,
                                    &[
                                        (Closing::Ask, crate::i18n::tr(ui.ctx(), "Ask", "每次询问")),
                                        (
                                            Closing::Background,
                                            crate::i18n::tr(
                                                ui.ctx(),
                                                "Keep Capturing",
                                                "继续后台录制",
                                            ),
                                        ),
                                        (
                                            Closing::Save,
                                            crate::i18n::tr(ui.ctx(), "Stop & Save", "停止并保存"),
                                        ),
                                        (
                                            Closing::Discard,
                                            crate::i18n::tr(
                                                ui.ctx(),
                                                "Stop & Discard",
                                                "停止并不保存",
                                            ),
                                        ),
                                    ],
                                );
                            },
                        );
                    }
                    #[cfg(windows)]
                    {
                        use super::presentation::IdleClose;
                        row_divider(ui);
                        theme::setting_row(
                            ui,
                            crate::i18n::tr(ui.ctx(), "System Tray", "系统托盘"),
                            |ui| {
                                ui.checkbox(
                                    &mut display.show_menu_bar,
                                    crate::i18n::tr(
                                        ui.ctx(),
                                        "Show in system tray",
                                        "在系统托盘显示",
                                    ),
                                )
                                .on_hover_text(crate::i18n::tr(
                                    ui.ctx(),
                                    "Stay resident in the bottom-right system tray. Click to open the live Quick Monitor flyout, double-click to restore the workbench, or right-click for menu actions. Turning this off hides the tray icon and quits the app on idle close.",
                                    "开启后常驻右下角系统托盘：单击弹出实时快捷监控浮窗，双击恢复主工作台，右键打开快捷菜单；关闭后隐藏托盘图标，空闲关窗将直接退出应用。",
                                ));
                            },
                        );
                        row_divider(ui);
                        theme::setting_row(
                            ui,
                            crate::i18n::tr(ui.ctx(), "Close When Idle", "空闲时关窗"),
                            |ui| {
                                ui.add_enabled_ui(display.show_menu_bar, |ui| {
                                    choices(
                                        ui,
                                        &mut display.idle_close,
                                        &[
                                            (
                                                IdleClose::HideToTray,
                                                crate::i18n::tr(
                                                    ui.ctx(),
                                                    "Minimize to Tray",
                                                    "最小化到托盘",
                                                ),
                                            ),
                                            (
                                                IdleClose::QuitApp,
                                                crate::i18n::tr(
                                                    ui.ctx(),
                                                    "Quit App",
                                                    "直接退出应用",
                                                ),
                                            ),
                                        ],
                                    );
                                });
                                if !display.show_menu_bar {
                                    theme::caption(
                                        ui,
                                        crate::i18n::tr(
                                            ui.ctx(),
                                            "System tray icon is hidden; closing while idle quits the app",
                                            "系统托盘已隐藏，空闲关窗将直接退出",
                                        ),
                                    );
                                }
                            },
                        );
                    }
                    presentation::change(ui.ctx(), |p| *p = display);
                    if let Some(error) = presentation::issue(ui.ctx()) {
                        ui.colored_label(
                            theme::ERROR,
                            RichText::new(error).size(theme::CAPTION_TEXT_SIZE),
                        );
                    }
                }
            },
        );
        if let (Some(state), Some(previous)) = (state, old) {
            if state.value != previous {
                if state.value.interface_scale != previous.interface_scale {
                    let zoom = f32::from(state.value.interface_scale) / 100.0;
                    ui.ctx().set_zoom_factor(zoom);
                    ui.ctx().request_repaint();
                }
                self.persist_ui_preferences(ui.ctx(), state);
            }
        }
    }

    fn persist_ui_preferences(&mut self, ctx: &egui::Context, mut state: WorkbenchPreferenceState) {
        let id = Id::new("workbench-preferences");
        if state.writable {
            if let Err(error) = workbench_preferences::application_path()
                .and_then(|path| workbench_preferences::store(&path, &state.value))
            {
                state.writable = false;
                let issue = workbench_preferences::save_issue(&error);
                self.status.clone_from(&issue.title);
                ctx.data_mut(|data| data.insert_temp(id.with("save-issue"), issue));
            }
        } else {
            self.status = crate::i18n::tr(
                ctx,
                "Workbench preferences applied for this session only (not written to disk).",
                "工作台设置已在本次运行生效，未写入偏好文件。",
            )
            .into();
        }
        ctx.data_mut(|data| data.insert_temp(id, state));
    }

    pub(super) fn timeline_settings(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        theme::surfaces::grouped_card(
            ui,
            Some(crate::i18n::tr(&ctx, "Timeline & Tracks", "时间轴与轨道")),
            |ui| {
                let previous = self.chart_style;
                theme::setting_row(ui, crate::i18n::tr(&ctx, "Chart Style", "图形样式"), |ui| {
                    ui.scope(|ui| {
                        choices(
                            ui,
                            &mut self.chart_style,
                            &[
                                (ChartStyle::Bars, crate::i18n::tr(&ctx, "Bars", "柱状")),
                                (ChartStyle::Line, crate::i18n::tr(&ctx, "Line", "折线")),
                                (ChartStyle::Smooth, crate::i18n::tr(&ctx, "Smooth", "平滑")),
                            ],
                        );
                    })
                    .response
                    .on_hover_text(super::plot_ui::rate_axis_tooltip(&ctx));
                });
                if self.chart_style != previous {
                    super::presentation::change(ui.ctx(), |p| p.set_chart(self.chart_style));
                }

                row_divider(ui);
                theme::setting_row(ui, crate::i18n::tr(&ctx, "Track Display", "轨道显示"), |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                        ui.checkbox(
                            &mut self.show_comparison_guides,
                            crate::i18n::tr(&ctx, "Cross-track selection guides", "跨轨标记选区两端"),
                        );
                        ui.checkbox(
                            &mut self.show_idle_tracks,
                            crate::i18n::tr(&ctx, "Show idle tracks", "显示无活动轨道"),
                        );
                    });
                });

                row_divider(ui);
                let (mut apps, mut processes) = self.session_track_visibility(ui.ctx());
                let previous = (apps, processes);
                theme::setting_row(
                    ui,
                    crate::i18n::tr(&ctx, "Current Session", "当前会话"),
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                            ui.checkbox(
                                &mut apps,
                                crate::i18n::tr(&ctx, "App Summary", "应用汇总"),
                            )
                            .on_hover_text(crate::i18n::tr(
                                &ctx,
                                "Grouped by recorded process name; does not verify application identity.",
                                "按记录的进程名称汇总；不代表已确认应用身份。",
                            ));
                            ui.checkbox(
                                &mut processes,
                                crate::i18n::tr(&ctx, "Process Details", "进程明细"),
                            );
                        });
                    },
                );
                if (apps, processes) != previous {
                    let id = Id::new(("session-track-visibility", self.session_generation));
                    ui.ctx()
                        .data_mut(|data| data.insert_temp(id, (apps, processes)));
                    if (!processes && matches!(self.track_scope, super::TrackScope::App(_)))
                        || (!apps
                            && matches!(self.track_scope, super::TrackScope::RecordedName(_, _)))
                    {
                        self.track_scope = super::TrackScope::Overall;
                        self.cancel_pending_frame_query();
                        self.packet_list_request = None;
                        self.rebuild_filter();
                    }
                }
                if let Some(mut preferences) = ui
                    .ctx()
                    .data(|d| d.get_temp::<WorkbenchPreferenceState>(Id::new("workbench-preferences")))
                {
                    let old_defaults = (
                        preferences.value.auto_apps,
                        preferences.value.auto_processes,
                    );
                    theme::setting_row(
                        ui,
                        crate::i18n::tr(&ctx, "New Session Defaults", "新会话默认"),
                        |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                                ui.checkbox(
                                    &mut preferences.value.auto_apps,
                                    crate::i18n::tr(&ctx, "App Summary", "应用汇总"),
                                );
                                ui.checkbox(
                                    &mut preferences.value.auto_processes,
                                    crate::i18n::tr(&ctx, "Process Details", "进程明细"),
                                );
                            });
                        },
                    );
                    if old_defaults
                        != (
                            preferences.value.auto_apps,
                            preferences.value.auto_processes,
                        )
                    {
                        self.persist_ui_preferences(ui.ctx(), preferences);
                    }
                }

                row_divider(ui);
                theme::setting_row(
                    ui,
                    crate::i18n::tr(&ctx, "Default Live Window", "新采集的默认视窗"),
                    |ui| {
                        ui.add(
                            egui::Slider::new(
                                &mut self.live_window_seconds,
                                crate::navigation::LIVE_MIN_SPAN..=300.0,
                            )
                            .suffix(crate::i18n::tr(&ctx, " s", " 秒")),
                        )
                        .on_hover_text(crate::i18n::tr(
                            &ctx,
                            "When following live traffic, the newest packet stays at 80% of window width (minimum 2 s)",
                            "跟随时，最新报文固定在视窗宽度的 80% 处（最短 2 秒）",
                        ));
                    },
                );
            },
        );
    }

    pub(super) fn capture_settings(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let lang = crate::i18n::current(&ctx);
        theme::surfaces::grouped_card(
            ui,
            Some(crate::i18n::t(lang, "Local Capture", "本机采集")),
            |ui| {
                if self.capture.capabilities().available {
                    ui.add_enabled_ui(!self.capture_busy(), |ui| {
                        theme::setting_row(
                            ui,
                            crate::i18n::t(lang, "Interface", "网卡"),
                            |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                                    self.interface_picker(ui, "capture-interface", 136.0);
                                    if ui
                                        .add(theme::control_button(crate::i18n::t(
                                            lang,
                                            "Refresh",
                                            "刷新网卡",
                                        )))
                                        .clicked()
                                    {
                                        self.status = match self.capture.refresh() {
                                            Err(error) => {
                                                if lang.is_en() {
                                                    format!("Failed to list interfaces: {error}.")
                                                } else {
                                                    format!("无法获取网卡：{error}。")
                                                }
                                            }
                                            Ok(()) if self.capture.interfaces.is_empty() => {
                                                crate::i18n::t(
                                                    lang,
                                                    "No network interfaces found. Check your network connection.",
                                                    "未发现可用网卡，请检查网络连接。",
                                                )
                                                .into()
                                            }
                                            Ok(()) => {
                                                if lang.is_en() {
                                                    format!(
                                                        "Interfaces refreshed; selected {}.",
                                                        self.capture.interface
                                                    )
                                                } else {
                                                    format!(
                                                        "已刷新网卡，当前选择 {}。",
                                                        self.capture.interface
                                                    )
                                                }
                                            }
                                        };
                                    }
                                });
                            },
                        );
                        row_divider(ui);
                        theme::setting_row(
                            ui,
                            crate::i18n::t(lang, "Capture Filter", "采集条件"),
                            |ui| {
                                #[cfg(target_os = "macos")]
                                {
                                    let field = ui.add(
                                        crate::theme::metrics::Size::Regular
                                            .field(&mut self.capture.filter)
                                            .id_source("capture-bpf")
                                            .hint_text(crate::i18n::t(
                                                lang,
                                                "Leave empty to capture all packets",
                                                "留空采集全部报文",
                                            ))
                                            .desired_width(theme::metrics::field_width(
                                                ui.available_width().min(300.0),
                                            )),
                                    );
                                    field.widget_info(|| {
                                        egui::WidgetInfo::labeled(
                                            egui::WidgetType::TextEdit,
                                            ui.is_enabled(),
                                            crate::i18n::t(
                                                lang,
                                                "BPF Capture Filter",
                                                "BPF 采集条件",
                                            ),
                                        )
                                    });
                                    field.on_hover_text(crate::i18n::t(
                                        lang,
                                        "BPF expression for the next capture, e.g. udp port 53.",
                                        "下次采集使用此 BPF 条件，例如 udp port 53。",
                                    ));
                                }
                                #[cfg(not(target_os = "macos"))]
                                {
                                    let mut unsupported = String::new();
                                    let unsupported_msg = crate::i18n::t(
                                        lang,
                                        "Kernel capture filters are not yet supported on this platform; use the Filter panel after capturing",
                                        "当前平台暂不支持内核采集过滤，可在采集后使用右侧筛选栏",
                                    );
                                    let field = ui.add_enabled(
                                        false,
                                        crate::theme::metrics::Size::Regular
                                            .field(&mut unsupported)
                                            .id_source("capture-bpf")
                                            .hint_text(unsupported_msg)
                                            .desired_width(theme::metrics::field_width(
                                                ui.available_width().min(300.0),
                                            )),
                                    );
                                    field.widget_info(|| {
                                        egui::WidgetInfo::labeled(
                                            egui::WidgetType::TextEdit,
                                            false,
                                            crate::i18n::t(
                                                lang,
                                                "BPF Capture Filter",
                                                "BPF 采集条件",
                                            ),
                                        )
                                    });
                                    field.on_hover_text(unsupported_msg);
                                }
                            },
                        );
                    });
                    row_divider(ui);
                    theme::setting_row(
                        ui,
                        crate::i18n::t(lang, "Next Capture", "下次采集"),
                        |ui| {
                            let process_label = if cfg!(target_os = "macos") {
                                crate::i18n::t(
                                    lang,
                                    "Capture process attribution (macOS)",
                                    "采集进程归属（macOS）",
                                )
                            } else if cfg!(target_os = "linux") {
                                crate::i18n::t(
                                    lang,
                                    "Capture process attribution (Linux)",
                                    "采集进程归属（Linux）",
                                )
                            } else if cfg!(target_os = "windows") {
                                crate::i18n::t(
                                    lang,
                                    "Capture process attribution (Windows)",
                                    "采集进程归属（Windows）",
                                )
                            } else {
                                crate::i18n::t(
                                    lang,
                                    "Capture process attribution",
                                    "采集进程归属",
                                )
                            };
                            ui.add_enabled(
                                !self.capture_busy(),
                                egui::Checkbox::new(
                                    &mut self.capture.process_capture,
                                    process_label,
                                ),
                            )
                            .on_hover_text(crate::i18n::t(
                                lang,
                                "Record process ownership using native OS interfaces: PKTAP on macOS, /proc on Linux, TCP/UDP socket tables on Windows.",
                                "按系统原生接口记录报文进程归属：macOS 使用 PKTAP，Linux 使用 /proc，Windows 使用 TCP/UDP 套接字表。",
                            ));
                            ui.checkbox(
                                &mut self.index_next_capture,
                                crate::i18n::t(lang, "Live indexing", "实时保存索引"),
                            )
                            .on_hover_text(crate::i18n::t(
                                lang,
                                "Build an index live as packets arrive so you can save an indexed session after stopping.",
                                "下次采集开始后实时写入实收报文的索引。停止后可另存为索引会话。",
                            ));
                        },
                    );
                    #[cfg(target_os = "macos")]
                    if self.capture.companion.is_some() {
                        use super::presentation::{self, DiskReserve};
                        let mut settings = presentation::current(ui.ctx());
                        row_divider(ui);
                        theme::setting_row(
                            ui,
                            crate::i18n::t(lang, "Disk Reserve", "预留磁盘空间"),
                            |ui| {
                                ui.add_enabled_ui(!self.capture_busy(), |ui| {
                                    choices(
                                        ui,
                                        &mut settings.disk_reserve,
                                        &[
                                            (DiskReserve::One, "1 GiB"),
                                            (DiskReserve::Two, "2 GiB"),
                                            (DiskReserve::Five, "5 GiB"),
                                            (DiskReserve::Ten, "10 GiB"),
                                        ],
                                    )
                                })
                                .response
                                .on_hover_text(crate::i18n::t(
                                    lang,
                                    "During local process capture, recording stops and saves if free disk space drops below this reserve. Historical recordings are never deleted.",
                                    "本机进程采集时，空间不足会停止并保存。不会因此删除历史录制。",
                                ));
                            },
                        );
                        presentation::change(ui.ctx(), |p| *p = settings);
                        if let Some(error) = presentation::issue(ui.ctx()) {
                            ui.colored_label(
                                theme::ERROR,
                                RichText::new(error).size(theme::CAPTION_TEXT_SIZE),
                            );
                        }
                    }
                } else {
                    theme::caption(
                        ui,
                        crate::i18n::t(
                            lang,
                            "No local capture backend is available on this platform.",
                            "当前平台没有可用的本机采集后端。",
                        ),
                    );
                }
            },
        );
    }

    pub(super) fn remote_settings(&mut self, ui: &mut egui::Ui) {
        use crate::remote::config::{
            RemoteConfig, DEFAULT_AGENT_BIN, DEFAULT_LIVE_TAIL_FRAMES, DEFAULT_STATE_DIR,
            MAX_TAG_CHARS,
        };

        let lang = crate::i18n::current(ui.ctx());

        let draft_id = Id::new("remote-settings-draft");
        let current_store = self.remote.config_store().clone();
        let mut draft = ui
            .ctx()
            .data(|data| data.get_temp::<RemoteDraft>(draft_id))
            .filter(|d| d.synced_store == current_store)
            .unwrap_or_else(|| RemoteDraft::from_store(&current_store, None));
        if current_store.profile(&draft.editing_id).is_none() {
            draft = RemoteDraft::from_store(&current_store, None);
        }

        let field_width = 352.0_f32.min(ui.available_width());
        let persist_to_disk =
            !cfg!(test) || std::env::var_os("PROTOCOL_ANALYZER_REMOTE_CONFIG").is_some();

        let (select_for_edit, add_new_host) =
            host_choices::show(ui, &current_store, &draft.editing_id);

        if let Some(target_id) = select_for_edit {
            draft = RemoteDraft::from_store(&current_store, Some(&target_id));
        }
        if add_new_host {
            let mut next_store = current_store.clone();
            let next_num = next_store.profiles.len() + 1;
            let new_tag = if lang.is_en() {
                format!("New Host {next_num}")
            } else {
                format!("新主机 {next_num}")
            };
            let template_cfg = RemoteConfig::default();
            let new_id = next_store.add_profile_inactive(new_tag, template_cfg);
            match self
                .remote
                .apply_profile_store(next_store.clone(), persist_to_disk)
            {
                Ok(()) => {
                    draft = RemoteDraft::from_store(self.remote.config_store(), Some(&new_id));
                    draft.feedback = Some(RemoteFeedback::Inline(
                        crate::i18n::t(
                            lang,
                            "Host profile added. Fill in host details and save.",
                            "已新增主机标签，请填写主机信息后保存。",
                        )
                        .into(),
                        false,
                    ));
                }
                Err(error) => {
                    draft.feedback = Some(RemoteFeedback::SaveFailed(error));
                }
            }
        }

        let current_store = self.remote.config_store().clone();
        let editing_is_active = draft.editing_id == current_store.active_id;

        theme::surfaces::grouped_card(
            ui,
            Some(crate::i18n::t(lang, "Connection", "连接配置")),
            |ui| {
                let card_field_width = field_width.min(ui.available_width());
                theme::setting_row(ui, crate::i18n::t(lang, "Label", "标签名称"), |ui| {
                    ui.add(
                        crate::theme::metrics::Size::Regular
                            .field(&mut draft.tag)
                            .id_source(("remote-cfg-tag", &draft.editing_id))
                            .hint_text(crate::i18n::t(
                                lang,
                                "e.g. \"Staging\" (defaults to host)",
                                "例如「实验室」，留空使用主机名",
                            ))
                            .desired_width(theme::metrics::field_width(
                                card_field_width.min(ui.available_width()),
                            ))
                            .char_limit(MAX_TAG_CHARS),
                    )
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Short display label for quick switching in the top bar (up to 32 characters)",
                        "用于在顶部远端栏和标签栏中快速识别与切换主机，最多 32 个字符",
                    ));
                });
                row_divider(ui);
                theme::setting_row(ui, crate::i18n::t(lang, "SSH Host", "SSH 主机"), |ui| {
                    ui.add(
                        crate::theme::metrics::Size::Regular
                            .field(&mut draft.host)
                            .id_source(("remote-cfg-host", &draft.editing_id))
                            .hint_text(crate::i18n::t(
                                lang,
                                "SSH alias, user@host, IPv4/IPv6",
                                "SSH 别名、user@host、IPv4/IPv6",
                            ))
                            .desired_width(theme::metrics::field_width(
                                card_field_width.min(ui.available_width()),
                            ))
                            .char_limit(255),
                    )
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Supports ~/.ssh/config host aliases, user@host, IPv4, and IPv6 addresses",
                        "支持 ~/.ssh/config 主机别名、user@host、IPv4 与 IPv6 地址",
                    ));
                });
                row_divider(ui);
                theme::setting_row(ui, crate::i18n::t(lang, "SSH Port", "SSH 端口"), |ui| {
                    ui.add(
                        crate::theme::metrics::Size::Regular
                            .field(&mut draft.port_text)
                            .id_source(("remote-cfg-port", &draft.editing_id))
                            .hint_text("22")
                            .desired_width(theme::metrics::field_width(
                                96.0_f32.min(ui.available_width()),
                            ))
                            .char_limit(5),
                    )
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Optional SSH port (leave blank to use ~/.ssh/config default)",
                        "SSH 端口（可选，留空使用 ~/.ssh/config 默认端口）",
                    ));
                });
                row_divider(ui);
                theme::setting_row(ui, crate::i18n::t(lang, "Options", "连接选项"), |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                        ui.checkbox(
                            &mut draft.strict_host_key,
                            crate::i18n::t(lang, "Strict host key check", "严格验证主机密钥"),
                        )
                        .on_hover_text(crate::i18n::t(
                            lang,
                            "Only connect to hosts already trusted by SSH. When unchecked, first-time host keys are accepted automatically.",
                            "只连接 SSH 已信任的主机。关闭后，首次连接将自动接受主机密钥。",
                        ));
                        ui.checkbox(
                            &mut draft.auto_connect,
                            crate::i18n::t(lang, "Auto-connect", "自动连接"),
                        )
                        .on_hover_text(crate::i18n::t(
                            lang,
                            "Automatically connect to this host when switching to Remote mode",
                            "进入「远端」视图时自动连接此主机",
                        ));
                    });
                });
                row_divider(ui);
                let agent_bin = draft.agent_bin.trim();
                let state_dir = draft.state_dir.trim();
                let has_advanced_overrides = (!agent_bin.is_empty() && agent_bin != DEFAULT_AGENT_BIN)
                    || (!state_dir.is_empty() && state_dir != DEFAULT_STATE_DIR)
                    || !draft.ssh_identity.trim().is_empty()
                    || !draft.service_start_command.trim().is_empty()
                    || draft.live_tail_frames != DEFAULT_LIVE_TAIL_FRAMES;
                theme::section(
                    ui,
                    crate::i18n::t(lang, "Advanced Connection Options", "高级连接选项"),
                )
                .id_salt(("remote-advanced", &draft.editing_id))
                .default_open(has_advanced_overrides)
                .show(ui, |ui| {
                    ui.add_space(4.0);
                    let adv_width = card_field_width.min(ui.available_width());
                    theme::setting_row(
                        ui,
                        crate::i18n::t(lang, "Agent Binary", "采集代理路径"),
                        |ui| {
                            ui.add(
                                crate::theme::metrics::Size::Regular
                                    .field(&mut draft.agent_bin)
                                    .id_source(("remote-cfg-agent-bin", &draft.editing_id))
                                    .hint_text(crate::remote::config::DEFAULT_AGENT_BIN)
                                    .desired_width(theme::metrics::field_width(
                                        adv_width.min(ui.available_width()),
                                    ))
                                    .char_limit(512),
                            )
                            .on_hover_text(crate::i18n::t(
                                lang,
                                "Executable name or absolute path to protocol-analyzer-agent on the remote host",
                                "远端主机上的 protocol-analyzer-agent 可执行文件名称或绝对路径",
                            ));
                        },
                    );
                    row_divider(ui);
                    theme::setting_row(
                        ui,
                        crate::i18n::t(lang, "State Directory", "状态目录"),
                        |ui| {
                            ui.add(
                                crate::theme::metrics::Size::Regular
                                    .field(&mut draft.state_dir)
                                    .id_source(("remote-cfg-state-dir", &draft.editing_id))
                                    .hint_text(crate::remote::config::DEFAULT_STATE_DIR)
                                    .desired_width(theme::metrics::field_width(
                                        adv_width.min(ui.available_width()),
                                    ))
                                    .char_limit(512),
                            )
                            .on_hover_text(if lang.is_en() {
                                format!(
                                    "Remote directory containing agent.sock (default {})",
                                    crate::remote::config::DEFAULT_STATE_DIR
                                )
                            } else {
                                format!(
                                    "远端 agent.sock 所在目录（默认 {}）",
                                    crate::remote::config::DEFAULT_STATE_DIR
                                )
                            });
                        },
                    );
                    row_divider(ui);
                    theme::setting_row(
                        ui,
                        crate::i18n::t(lang, "SSH Identity", "SSH 私钥"),
                        |ui| {
                            ui.add(
                                crate::theme::metrics::Size::Regular
                                    .field(&mut draft.ssh_identity)
                                    .id_source(("remote-cfg-identity", &draft.editing_id))
                                    .hint_text(crate::i18n::t(
                                        lang,
                                        "Leave blank to use default SSH config or ssh-agent",
                                        "留空使用默认 SSH 配置或 ssh-agent",
                                    ))
                                    .desired_width(theme::metrics::field_width(
                                        adv_width.min(ui.available_width()),
                                    ))
                                    .char_limit(1024),
                            )
                            .on_hover_text(crate::i18n::t(
                                lang,
                                "Optional -i private key file path",
                                "可选的 -i 私钥文件路径",
                            ));
                        },
                    );
                    row_divider(ui);
                    theme::setting_row(
                        ui,
                        crate::i18n::t(lang, "Agent Service", "采集代理服务"),
                        |ui| {
                            ui.add(
                                crate::theme::metrics::Size::Regular
                                    .field(&mut draft.service_start_command)
                                    .id_source(("remote-cfg-start-cmd", &draft.editing_id))
                                    .hint_text(crate::i18n::t(
                                        lang,
                                        "Leave blank to use built-in startup command",
                                        "留空使用内置启动命令",
                                    ))
                                    .desired_width(theme::metrics::field_width(
                                        adv_width.min(ui.available_width()),
                                    ))
                                    .char_limit(1024),
                            )
                            .on_hover_text(crate::i18n::t(
                                lang,
                                "When blank, SSH starts or restarts the agent automatically. If set, this custom command is run for both start and restart.",
                                "留空时由 SSH 启动或重启采集代理服务。填写自定义命令时，启动与重启都会执行该命令。",
                            ));
                        },
                    );
                    row_divider(ui);
                    theme::setting_row(
                        ui,
                        crate::i18n::t(lang, "Reconnect Tail", "重连实时窗口"),
                        |ui| {
                            let options = [
                                (
                                    DEFAULT_LIVE_TAIL_FRAMES,
                                    crate::i18n::t(
                                        lang,
                                        "Latest 5,000 frames (Recommended)",
                                        "最新 5,000 帧（推荐）",
                                    ),
                                ),
                                (
                                    20_000,
                                    crate::i18n::t(lang, "Latest 20,000 frames", "最新 20,000 帧"),
                                ),
                                (0, crate::i18n::t(lang, "Full history", "全部历史")),
                            ];
                            let selected_text = options
                                .iter()
                                .find(|(frames, _)| *frames == draft.live_tail_frames)
                                .map_or_else(
                                    || {
                                        if lang.is_en() {
                                            format!("Latest {} frames", draft.live_tail_frames)
                                        } else {
                                            format!("最新 {} 帧", draft.live_tail_frames)
                                        }
                                    },
                                    |(_, label)| (*label).to_owned(),
                                );
                            theme::controls::combo(("remote-cfg-live-tail", &draft.editing_id))
                                .selected_text(selected_text)
                                .show_ui(ui, |ui| {
                                    for (frames, label) in options {
                                        ui.selectable_value(
                                            &mut draft.live_tail_frames,
                                            frames,
                                            label,
                                        );
                                    }
                                });
                            theme::caption(
                                ui,
                                crate::i18n::t(
                                    lang,
                                    "Show the most recent packets first on reconnect. The full recording stays on the remote host.",
                                    "重连时先看最近的报文。完整录制仍保存在远端。",
                                ),
                            );
                        },
                    );
                });
                row_divider(ui);
                ui.horizontal_wrapped(|ui| {
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                    theme::control_row(ui);
                    if theme::prominent_action(
                        ui,
                        crate::i18n::t(lang, "Save", "保存配置"),
                        true,
                        theme::ACCENT,
                    )
                    .clicked()
                    {
                        match draft.parse(lang) {
                            Ok(profile) => {
                                let edited_id = profile.id.clone();
                                let mut next_store = current_store.clone();
                                next_store.upsert_profile(profile);
                                match self.remote.apply_profile_store(next_store, persist_to_disk) {
                                    Ok(()) => {
                                        draft = RemoteDraft::from_store(
                                            self.remote.config_store(),
                                            Some(&edited_id),
                                        );
                                        draft.feedback = Some(RemoteFeedback::Inline(
                                            crate::i18n::t(
                                                lang,
                                                "Remote settings saved.",
                                                "远端配置已保存。",
                                            )
                                            .into(),
                                            false,
                                        ));
                                    }
                                    Err(error) => {
                                        draft.feedback = Some(RemoteFeedback::SaveFailed(error));
                                    }
                                }
                            }
                            Err(error) => {
                                draft.feedback = Some(RemoteFeedback::Inline(error, true));
                            }
                        }
                    }
                    if !editing_is_active
                        && ui
                            .add(theme::control_button(crate::i18n::t(
                                lang,
                                "Set as Active",
                                "设为当前主机",
                            )))
                            .on_hover_text(crate::i18n::t(
                                lang,
                                "Save this profile and switch to it as the active remote host",
                                "保存此标签并切换为当前活动的远端主机",
                            ))
                            .clicked()
                    {
                        match draft.parse(lang) {
                            Ok(profile) => {
                                let edited_id = profile.id.clone();
                                let edited_tag = profile.tag.clone();
                                let has_host = !profile.config.host.is_empty();
                                let mut next_store = current_store.clone();
                                next_store.upsert_profile(profile);
                                next_store.select_profile(&edited_id);
                                match self.remote.apply_profile_store(next_store, persist_to_disk) {
                                    Ok(()) => {
                                        if has_host {
                                            self.remote.connect_now(ui.ctx());
                                        }
                                        draft = RemoteDraft::from_store(
                                            self.remote.config_store(),
                                            Some(&edited_id),
                                        );
                                        draft.feedback = Some(RemoteFeedback::Inline(
                                            if lang.is_en() {
                                                format!("Active host switched to \"{edited_tag}\".")
                                            } else {
                                                format!("已切换当前主机为「{edited_tag}」。")
                                            },
                                            false,
                                        ));
                                    }
                                    Err(error) => {
                                        draft.feedback = Some(RemoteFeedback::SaveFailed(error));
                                    }
                                }
                            }
                            Err(error) => {
                                draft.feedback = Some(RemoteFeedback::Inline(error, true));
                            }
                        }
                    }

                    if editing_is_active {
                        if self.remote.is_connecting() {
                            if ui
                                .add(theme::control_button(crate::i18n::t(
                                    lang,
                                    "Cancel Connection",
                                    "取消连接",
                                )))
                                .clicked()
                            {
                                self.remote.disconnect_now();
                                draft.feedback = Some(RemoteFeedback::Inline(
                                    crate::i18n::t(
                                        lang,
                                        "Connection attempt cancelled.",
                                        "已取消当前连接尝试。",
                                    )
                                    .into(),
                                    false,
                                ));
                            }
                        } else {
                            let test_label = if self.remote.is_connected() {
                                crate::i18n::t(lang, "Retest Connection", "重新测试连接")
                            } else {
                                crate::i18n::t(lang, "Test Connection", "测试连接")
                            };
                            if ui
                                .add_enabled(
                                    !self.remote.has_pending(),
                                    theme::control_button(test_label),
                                )
                                .clicked()
                            {
                                match draft.parse(lang) {
                                    Ok(profile) if profile.config.host.is_empty() => {
                                        draft.feedback = Some(RemoteFeedback::Inline(
                                            crate::i18n::t(
                                                lang,
                                                "Enter an SSH host before connecting.",
                                                "请先填写 SSH 主机后再连接。",
                                            )
                                            .into(),
                                            true,
                                        ));
                                    }
                                    Ok(profile) => {
                                        let edited_id = profile.id.clone();
                                        let mut next_store = current_store.clone();
                                        next_store.upsert_profile(profile);
                                        match self
                                            .remote
                                            .apply_profile_store(next_store, persist_to_disk)
                                        {
                                            Ok(()) => {
                                                draft = RemoteDraft::from_store(
                                                    self.remote.config_store(),
                                                    Some(&edited_id),
                                                );
                                                self.remote.connect_now(ui.ctx());
                                                draft.feedback = Some(RemoteFeedback::Inline(
                                                    crate::i18n::t(
                                                        lang,
                                                        "Testing SSH connection…",
                                                        "已发起 SSH 连接测试…",
                                                    )
                                                    .into(),
                                                    false,
                                                ));
                                            }
                                            Err(error) => {
                                                draft.feedback =
                                                    Some(RemoteFeedback::SaveFailed(error));
                                            }
                                        }
                                    }
                                    Err(error) => {
                                        draft.feedback = Some(RemoteFeedback::Inline(error, true));
                                    }
                                }
                            }
                            if ui
                                .add_enabled(
                                    !self.remote.has_pending(),
                                    theme::control_button(crate::i18n::t(
                                        lang,
                                        "Start Remote Service",
                                        "启动远端服务",
                                    )),
                                )
                                .on_hover_text(crate::i18n::t(
                                    lang,
                                    "Save settings, start the remote capture agent via SSH, and connect automatically",
                                    "保存当前配置，通过 SSH 启动远端采集服务并自动连接",
                                ))
                                .clicked()
                            {
                                match draft.parse(lang) {
                                    Ok(profile) if profile.config.host.is_empty() => {
                                        draft.feedback = Some(RemoteFeedback::Inline(
                                            crate::i18n::t(
                                                lang,
                                                "Enter an SSH host before starting the remote service.",
                                                "请先填写 SSH 主机后再启动远端服务。",
                                            )
                                            .into(),
                                            true,
                                        ));
                                    }
                                    Ok(profile) => {
                                        match profile.config.service_start_command_resolved() {
                                            Ok(_) => {
                                                let edited_id = profile.id.clone();
                                                let mut next_store = current_store.clone();
                                                next_store.upsert_profile(profile);
                                                match self
                                                    .remote
                                                    .apply_profile_store(next_store, persist_to_disk)
                                                {
                                                    Ok(()) => {
                                                        draft = RemoteDraft::from_store(
                                                            self.remote.config_store(),
                                                            Some(&edited_id),
                                                        );
                                                        self.remote.start_service_now(ui.ctx());
                                                        draft.feedback = Some(RemoteFeedback::Inline(
                                                            crate::i18n::t(
                                                                lang,
                                                                "Starting remote capture service; connecting once ready…",
                                                                "已发起远端采集服务启动，完成后将自动连接…",
                                                            )
                                                            .into(),
                                                            false,
                                                        ));
                                                    }
                                                    Err(error) => {
                                                        draft.feedback =
                                                            Some(RemoteFeedback::SaveFailed(error));
                                                    }
                                                }
                                            }
                                            Err(error) => {
                                                draft.feedback =
                                                    Some(RemoteFeedback::Inline(error, true));
                                            }
                                        }
                                    }
                                    Err(error) => {
                                        draft.feedback = Some(RemoteFeedback::Inline(error, true));
                                    }
                                }
                            }
                        }
                        if self.remote.can_restart_service()
                            && ui
                                .add_enabled(
                                    !self.remote.has_pending(),
                                    theme::control_button(crate::i18n::t(
                                        lang,
                                        "Restart Service",
                                        "重启远端服务",
                                    )),
                                )
                                .on_hover_text(if lang.is_en() {
                                    format!(
                                        "Restart the capture agent on {} with saved settings and reconnect. Any active recording will stop.",
                                        self.remote.configured_host()
                                    )
                                } else {
                                    format!(
                                        "按已保存的配置重启 {} 上的采集代理并自动连接。正在进行的录制会结束。",
                                        self.remote.configured_host()
                                    )
                                })
                                .clicked()
                        {
                            self.remote.restart_service_now(ui.ctx());
                            draft.feedback = None;
                        }
                        if self.remote.is_connected()
                            && ui
                                .add(theme::control_button(crate::i18n::t(
                                    lang,
                                    "Disconnect",
                                    "断开连接",
                                )))
                                .clicked()
                        {
                            self.remote.disconnect_now();
                            draft.feedback = Some(RemoteFeedback::Inline(
                                crate::i18n::t(lang, "Disconnected from remote host.", "已断开远端查看连接.")
                                    .trim_end_matches('.')
                                    .to_owned()
                                    + if lang.is_en() { "." } else { "。" },
                                false,
                            ));
                        }
                    }
                    if ui
                        .add_enabled(
                            current_store.profiles.len() > 1,
                            theme::control_button(crate::i18n::t(
                                lang,
                                "Delete Profile",
                                "删除此标签",
                            )),
                        )
                        .on_hover_text(if current_store.profiles.len() > 1 {
                            crate::i18n::t(
                                lang,
                                "Delete the currently edited remote host profile",
                                "删除当前编辑的远端主机标签",
                            )
                        } else {
                            crate::i18n::t(
                                lang,
                                "At least one remote host profile must remain",
                                "至少需要保留一个远端主机标签",
                            )
                        })
                        .clicked()
                    {
                        let mut next_store = current_store.clone();
                        if next_store.remove_profile(&draft.editing_id) {
                            match self.remote.apply_profile_store(next_store, persist_to_disk) {
                                Ok(()) => {
                                    draft = RemoteDraft::from_store(self.remote.config_store(), None);
                                    draft.feedback = Some(RemoteFeedback::Inline(
                                        crate::i18n::t(lang, "Host profile deleted.", "已删除主机标签.")
                                            .trim_end_matches('.')
                                            .to_owned()
                                            + if lang.is_en() { "." } else { "。" },
                                        false,
                                    ));
                                }
                                Err(error) => {
                                    draft.feedback = Some(RemoteFeedback::SaveFailed(error));
                                }
                            }
                        }
                    }
                });

                match &draft.feedback {
                    Some(RemoteFeedback::Inline(message, is_error)) => {
                        ui.add_space(2.0);
                        ui.colored_label(
                            if *is_error {
                                theme::ERROR
                            } else {
                                theme::ACTIVE
                            },
                            RichText::new(message).size(theme::CAPTION_TEXT_SIZE),
                        );
                    }
                    Some(RemoteFeedback::SaveFailed(error)) => {
                        ui.add_space(2.0);
                        theme::show_ui_issue(
                            ui,
                            "remote-config-save",
                            &theme::UiIssue {
                                title: crate::i18n::t(
                                    lang,
                                    "Could not save remote settings",
                                    "无法保存远端配置",
                                )
                                .into(),
                                guidance: None,
                                technical_detail: Some(error.clone()),
                            },
                            None,
                        );
                    }
                    None => {}
                }
            },
        );

        theme::surfaces::grouped_card(
            ui,
            Some(crate::i18n::t(lang, "Live Connection Status", "实时连接状态")),
            |ui| {
                theme::setting_row(ui, crate::i18n::t(lang, "Status", "当前状态"), |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let status = self.remote.source_status_localized(lang);
                        let color = if self.remote.is_connected() {
                            theme::ACTIVE
                        } else if self.remote.is_connecting() {
                            theme::ALERT
                        } else if self.remote.error_message().is_some() {
                            theme::ERROR
                        } else {
                            theme::MUTED
                        };
                        if self.remote.is_connecting() {
                            ui.spinner();
                        } else {
                            let (dot_rect, _) =
                                ui.allocate_exact_size(egui::vec2(8.0, 14.0), egui::Sense::hover());
                            ui.painter().circle_filled(dot_rect.center(), 3.5, color);
                        }
                        ui.colored_label(color, RichText::new(status).strong());
                        if !self.remote.server_name().is_empty() {
                            let server_text = if lang.is_en() {
                                format!("Remote hostname: {}", self.remote.server_name())
                            } else {
                                format!("远端主机名：{}", self.remote.server_name())
                            };
                            theme::caption(ui, &server_text);
                        }
                    });
                });

                let interfaces = self.remote.interface_summaries();
                if !interfaces.is_empty() {
                    row_divider(ui);
                    theme::setting_row(
                        ui,
                        crate::i18n::t(lang, "Interfaces", "发现接口"),
                        |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                                for (name, state, supported) in &interfaces {
                                    let state = match state.as_str() {
                                        "up" => crate::i18n::t(lang, "up", "已启用"),
                                        "down" => crate::i18n::t(lang, "down", "未启用"),
                                        other => other,
                                    };
                                    let text = if lang.is_en() {
                                        format!("{name} ({state})")
                                    } else {
                                        format!("{name}（{state}）")
                                    };
                                    let color = if *supported { theme::INK } else { theme::MUTED };
                                    egui::Frame::new()
                                        .fill(theme::PAPER)
                                        .stroke(Stroke::new(1.0_f32, theme::HAIRLINE))
                                        .corner_radius(6.0)
                                        .inner_margin(egui::Margin::symmetric(8, 2))
                                        .show(ui, |ui| {
                                            ui.label(
                                                RichText::new(text)
                                                    .size(theme::CAPTION_TEXT_SIZE - 0.5)
                                                    .color(color),
                                            );
                                        });
                                }
                            });
                        },
                    );
                }

                if let Some(error) = self.remote.error_message() {
                    row_divider(ui);
                    theme::setting_row(
                        ui,
                        crate::i18n::t(lang, "Error Details", "错误详情"),
                        |ui| {
                            egui::Frame::new()
                                .fill(theme::ERROR_SURFACE)
                                .stroke(Stroke::new(1.0_f32, theme::with_alpha(theme::ERROR, 80)))
                                .corner_radius(6.0)
                                .inner_margin(egui::Margin::symmetric(8, 5))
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
                        },
                    );
                }
                if let Some(notice) = self.remote.notice_message() {
                    row_divider(ui);
                    theme::setting_row(ui, crate::i18n::t(lang, "Notice", "提示"), |ui| {
                        egui::Frame::new()
                            .fill(theme::PAPER)
                            .stroke(Stroke::new(1.0_f32, theme::HAIRLINE))
                            .corner_radius(6.0)
                            .inner_margin(egui::Margin::symmetric(8, 5))
                            .show(ui, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(notice)
                                            .size(theme::CAPTION_TEXT_SIZE)
                                            .color(theme::MUTED),
                                    )
                                    .wrap(),
                                );
                            });
                    });
                }
            },
        );

        ui.ctx().data_mut(|data| data.insert_temp(draft_id, draft));
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(super) fn recording_settings(
        &mut self,
        ui: &mut egui::Ui,
    ) -> Option<crate::recording_storage_view::RecordingStorageIntent> {
        let lang = crate::i18n::current(ui.ctx());
        if let Some(error) = &self.storage_preferences_error {
            theme::show_ui_issue(
                ui,
                "recording-settings-error",
                &theme::UiIssue {
                    title: if error.starts_with("无法保存") || error.starts_with("Failed to save")
                    {
                        crate::i18n::t(
                            lang,
                            "Could not save local recording storage settings",
                            "无法保存本机录制存储设置",
                        )
                    } else {
                        crate::i18n::t(
                            lang,
                            "Could not load local recording storage settings",
                            "无法读取本机录制存储设置",
                        )
                    }
                    .into(),
                    guidance: None,
                    technical_detail: Some(error.clone()),
                },
                None,
            );
        }
        let available = self.storage_draft.enabled && self.storage_draft.selected_parent.is_some();
        let current = self.managed_config.as_ref().is_some_and(|config| {
            self.storage_status.as_ref().is_some_and(|status| {
                status.source_parent.as_ref() == Some(&config.selected_parent)
            })
        });
        let busy = self.capture_busy();
        crate::recording_storage_view::show_recording_storage(
            ui,
            &mut self.storage_draft,
            self.storage_status.as_ref(),
            self.storage_preview.as_ref(),
            &crate::recording_storage_view::RecordingStorageCapabilities {
                preview_available: available,
            },
            busy,
            self.storage_release_review_rx.is_some()
                || self.storage_release_exec_rx.is_some()
                || self.storage_keep_rx.is_some(),
            self.storage_reviewed_release.as_ref(),
            self.storage_release_notice.as_deref(),
            current,
            self.storage_keep_target
                .as_ref()
                .map(|(_, id, _)| id.as_str()),
            self.managed_config.is_some() || self.storage_preferences_error.is_some(),
        )
    }

    pub(super) fn paged_cache_settings(&mut self, ui: &mut egui::Ui) {
        use protocol_analyzer_paged_history::cache::{
            clear_cache_except, inspect_cache, CachePolicy, CacheUsage,
        };
        use std::{
            sync::{mpsc, Arc, Mutex},
            time::{Duration, Instant},
        };

        struct InspectOutcome {
            root: std::path::PathBuf,
            generation: u64,
            usage: Result<CacheUsage, String>,
        }

        struct ClearOutcome {
            root: std::path::PathBuf,
            generation: u64,
            usage: Result<CacheUsage, String>,
            notice: Result<String, String>,
        }

        #[derive(Default)]
        struct PagedCacheWorker {
            root: Option<std::path::PathBuf>,
            generation: u64,
            checked_at: Option<Instant>,
            usage: Option<Result<CacheUsage, String>>,
            notice: Option<Result<String, String>>,
            inspect_rx: Option<mpsc::Receiver<InspectOutcome>>,
            clear_rx: Option<mpsc::Receiver<ClearOutcome>>,
        }

        let root = self.resolved_paged_cache_root();
        let state_id = Id::new("paged-cache-ui-worker");
        let handle = ui.ctx().data_mut(|data| {
            data.get_temp_mut_or_default::<Arc<Mutex<PagedCacheWorker>>>(state_id)
                .clone()
        });
        let mut state = handle.lock().unwrap_or_else(|p| p.into_inner());

        let lang = crate::i18n::current(ui.ctx());
        if let Some(rx) = state.clear_rx.as_ref() {
            match rx.try_recv() {
                Ok(outcome) => {
                    state.clear_rx = None;
                    if root.as_ref() == Some(&outcome.root) {
                        state.usage = Some(outcome.usage);
                        state.checked_at = Some(Instant::now());
                        state.generation = outcome.generation;
                        self.status = outcome.notice.as_ref().map_or_else(
                            |_| {
                                crate::i18n::t(
                                    lang,
                                    "Could not clear paged cache",
                                    "无法清空分页缓存",
                                )
                                .to_owned()
                            },
                            String::clone,
                        );
                        state.notice = Some(outcome.notice);
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    state.clear_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some(rx) = state.inspect_rx.as_ref() {
            match rx.try_recv() {
                Ok(outcome) => {
                    state.inspect_rx = None;
                    if root.as_ref() == Some(&outcome.root) {
                        state.usage = Some(outcome.usage);
                        state.checked_at = Some(Instant::now());
                        state.generation = outcome.generation;
                    }
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    state.inspect_rx = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }

        if state.root != root {
            state.root = root.clone();
            state.usage = None;
            state.notice = None;
            state.checked_at = None;
            state.inspect_rx = None;
        }

        let needs_refresh = state.inspect_rx.is_none()
            && state.clear_rx.is_none()
            && (state.usage.is_none()
                || state.generation != self.session_generation
                || state
                    .checked_at
                    .is_none_or(|t| t.elapsed() >= Duration::from_secs(2)));
        if needs_refresh {
            if let Some(cache_root) = root.clone() {
                let (tx, rx) = mpsc::channel();
                let ctx = ui.ctx().clone();
                let generation = self.session_generation;
                match std::thread::Builder::new()
                    .name("pa-cache-inspect".into())
                    .spawn(move || {
                        let usage = inspect_cache(&cache_root).map_err(|error| error.to_string());
                        let _ = tx.send(InspectOutcome {
                            root: cache_root,
                            generation,
                            usage,
                        });
                        ctx.request_repaint();
                    }) {
                    Ok(_) => state.inspect_rx = Some(rx),
                    Err(err) => {
                        state.usage = Some(Err(err.to_string()));
                        state.checked_at = Some(Instant::now());
                        state.generation = generation;
                    }
                }
            } else {
                state.usage = Some(Ok(CacheUsage::default()));
                state.checked_at = Some(Instant::now());
                state.generation = self.session_generation;
            }
        }

        let clearing = state.clear_rx.is_some();
        theme::surfaces::grouped_card(
            ui,
            Some(crate::i18n::t(lang, "Index Cache", "索引缓存")),
            |ui| {
                theme::setting_row(
                    ui,
                    crate::i18n::t(lang, "Cache Directory", "缓存目录"),
                    |ui| {
                        let text = match root.as_deref() {
                            Some(path) => path.display().to_string(),
                            None => crate::i18n::t(
                                lang,
                                "Unavailable (temporary directory will be used)",
                                "不可用（将使用临时目录）",
                            )
                            .to_owned(),
                        };
                        ui.add(
                            egui::Label::new(
                                RichText::new(&text)
                                    .size(theme::CAPTION_TEXT_SIZE - 1.0)
                                    .color(theme::MUTED),
                            )
                            .truncate(),
                        )
                        .on_hover_text(text);
                    },
                );

                row_divider(ui);
                let policy = CachePolicy::default();
                let max_gib = policy.max_total_bytes / (1024 * 1024 * 1024);
                theme::setting_row(
                    ui,
                    crate::i18n::t(lang, "Current Usage", "当前用量"),
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if clearing {
                                ui.spinner();
                                ui.label(
                                    RichText::new(crate::i18n::t(
                                        lang,
                                        "Clearing paged cache…",
                                        "正在清空分页缓存…",
                                    ))
                                    .size(theme::CAPTION_TEXT_SIZE)
                                    .color(theme::MUTED),
                                );
                            } else {
                                match &state.usage {
                                    Some(Ok(usage)) => {
                                        let mb = usage.total_bytes as f64 / (1024.0 * 1024.0);
                                        let summary = if lang.is_en() {
                                            format!(
                                                "{} captures · {:.1} MB / limit {} captures · {} GiB",
                                                usage.slots, mb, policy.max_slots, max_gib
                                            )
                                        } else {
                                            format!(
                                                "{} 份录制 · {:.1} MB / 上限 {} 份 · {} GiB",
                                                usage.slots, mb, policy.max_slots, max_gib
                                            )
                                        };
                                        ui.label(
                                            RichText::new(summary)
                                                .size(theme::CAPTION_TEXT_SIZE)
                                                .color(theme::INK),
                                        );
                                    }
                                    Some(Err(error)) => {
                                        theme::show_ui_issue(
                                            ui,
                                            "paged-cache-inspect",
                                            &theme::UiIssue {
                                                title: crate::i18n::t(
                                                    lang,
                                                    "Could not read paged cache usage",
                                                    "无法读取分页缓存用量",
                                                )
                                                .into(),
                                                guidance: None,
                                                technical_detail: Some(error.clone()),
                                            },
                                            None,
                                        );
                                    }
                                    None => {
                                        ui.spinner();
                                        ui.label(
                                            RichText::new(crate::i18n::t(
                                                lang,
                                                "Measuring cache usage…",
                                                "正在统计缓存用量…",
                                            ))
                                            .size(theme::CAPTION_TEXT_SIZE)
                                            .color(theme::MUTED),
                                        );
                                    }
                                }
                            }
                            if ui
                                .add_enabled(
                                    root.is_some() && !clearing,
                                    theme::control_button(if clearing {
                                        crate::i18n::t(lang, "Clearing…", "正在清空…")
                                    } else {
                                        crate::i18n::t(lang, "Clear Cache", "清空缓存")
                                    }),
                                )
                                .on_hover_text(crate::i18n::t(
                                    lang,
                                    "Clear local offline paged caches; the currently open capture is kept automatically",
                                    "清理本地离线大文件分页缓存；正在打开的录制会自动保留",
                                ))
                                .clicked()
                            {
                                if let Some(cache_root) = root.clone() {
                                    let active_slot = self
                                        .viewport_provider
                                        .as_ref()
                                        .and_then(|provider| provider.local_store_dir())
                                        .map(std::path::Path::to_path_buf);
                                    let (tx, rx) = mpsc::channel();
                                    let ctx = ui.ctx().clone();
                                    let generation = self.session_generation;
                                    match std::thread::Builder::new()
                                        .name("pa-cache-clear".into())
                                        .spawn(move || {
                                            let notice = clear_cache_except(
                                                &cache_root,
                                                active_slot.as_deref(),
                                            )
                                            .map(|(removed, skipped)| match (removed, skipped) {
                                                (0, 0) => crate::i18n::t(
                                                    lang,
                                                    "Offline paged cache is already empty.",
                                                    "离线分页缓存已为空。",
                                                )
                                                .to_owned(),
                                                (removed, 0) => {
                                                    if lang.is_en() {
                                                        format!(
                                                            "Cleared {removed} offline paged cache(s)."
                                                        )
                                                    } else {
                                                        format!("已清空 {removed} 份离线分页缓存。")
                                                    }
                                                }
                                                (0, skipped) => {
                                                    if lang.is_en() {
                                                        format!(
                                                            "Skipped {skipped} cache(s) currently in use by the open capture."
                                                        )
                                                    } else {
                                                        format!(
                                                            "当前打开的录制正在使用缓存，已跳过 {skipped} 份。"
                                                        )
                                                    }
                                                }
                                                (removed, skipped) => {
                                                    if lang.is_en() {
                                                        format!(
                                                            "Cleared {removed} offline paged cache(s); skipped {skipped} active capture(s)."
                                                        )
                                                    } else {
                                                        format!(
                                                            "已清空 {removed} 份离线分页缓存，跳过 {skipped} 份正在使用的录制。"
                                                        )
                                                    }
                                                }
                                            })
                                            .map_err(|error| error.to_string());
                                            let usage = inspect_cache(&cache_root)
                                                .map_err(|error| error.to_string());
                                            let _ = tx.send(ClearOutcome {
                                                root: cache_root,
                                                generation,
                                                usage,
                                                notice,
                                            });
                                            ctx.request_repaint();
                                        }) {
                                        Ok(_) => {
                                            state.clear_rx = Some(rx);
                                            state.inspect_rx = None;
                                        }
                                        Err(err) => {
                                            state.notice = Some(Err(err.to_string()));
                                        }
                                    }
                                }
                            }
                        });
                        match &state.notice {
                            Some(Ok(notice)) => {
                                theme::caption(ui, notice);
                            }
                            Some(Err(error)) => {
                                theme::show_ui_issue(
                                    ui,
                                    "paged-cache-clear",
                                    &theme::UiIssue {
                                        title: crate::i18n::t(
                                            lang,
                                            "Could not clear paged cache",
                                            "无法清空分页缓存",
                                        )
                                        .into(),
                                        guidance: None,
                                        technical_detail: Some(error.clone()),
                                    },
                                    None,
                                );
                            }
                            None => {}
                        }
                    },
                );
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::presentation;

    #[test]
    fn remote_settings_host_tag_strip_adds_switches_and_deletes_profiles() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        ctx.set_style(style);

        let mut app = Analyzer::new(&cc);
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let render = |app: &mut Analyzer, events: Vec<egui::Event>| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(520.0, 560.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.remote_settings(ui);
                    });
                },
            )
        };
        let find_center = |out: &egui::FullOutput, needle: &str| {
            out.shapes.iter().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text().contains(needle) => Some(
                    text.galley
                        .mesh_bounds
                        .translate(text.pos.to_vec2())
                        .center(),
                ),
                _ => None,
            })
        };
        let click = |app: &mut Analyzer, pos: egui::Pos2| {
            let pointer = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            let _ = render(app, vec![egui::Event::PointerMoved(pos), pointer(true)]);
            let _ = render(app, vec![pointer(false)]);
            render(app, vec![])
        };

        let _ = render(&mut app, vec![]);
        let initial = render(&mut app, vec![]);
        assert_eq!(app.remote.profiles().len(), 1);
        let host = find_center(&initial, "remote-host").expect("visible profile");
        assert!(initial.shapes.iter().any(|s| matches!(&s.shape, egui::Shape::Circle(marker)
            if marker.fill == theme::ACCENT && marker.center.x < host.x && (marker.center.y-host.y).abs()<3.0)),
            "active host uses a drawn indicator, independent of font coverage");
        let add_pos = find_center(&initial, "+ 新建").expect("add host button");
        assert!(find_center(&initial, "设为当前主机").is_none());

        // Click "+ 新建": adds a second profile without changing active host.
        let added = click(&mut app, add_pos);
        assert_eq!(app.remote.profiles().len(), 2);
        assert_eq!(app.remote.active_profile_tag(), "remote-host");
        assert!(find_center(&added, "新主机 2").is_some());
        assert!(find_center(&added, "设为当前主机").is_some());

        // Click "删除此标签": deletes the newly created non-active profile.
        let delete_pos = find_center(&added, "删除此标签").expect("delete tag button");
        let after_delete = click(&mut app, delete_pos);
        assert_eq!(app.remote.profiles().len(), 1);
        assert!(find_center(&after_delete, "新主机 2").is_none());
    }

    #[test]
    fn remote_settings_advanced_section_auto_opens_only_when_overrides_exist() {
        use crate::remote::config::{
            RemoteConfig, RemoteConfigStore, RemoteHostProfile, DEFAULT_LIVE_TAIL_FRAMES,
        };

        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        ctx.set_style(style);

        let mut app = Analyzer::new(&cc);
        presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let default_profile = RemoteHostProfile {
            id: "default-host".into(),
            tag: "默认测试".into(),
            config: RemoteConfig {
                host: "example.internal".into(),
                live_tail_frames: DEFAULT_LIVE_TAIL_FRAMES,
                ..RemoteConfig::default()
            },
        };
        let custom_profile = RemoteHostProfile {
            id: "custom-host".into(),
            tag: "自定义主机".into(),
            config: RemoteConfig {
                host: "custom.internal".into(),
                agent_bin: "/opt/pa/protocol-analyzer-agent".into(),
                ssh_identity: "~/.ssh/id_ed25519".into(),
                ..RemoteConfig::default()
            },
        };
        let mut store = RemoteConfigStore::default();
        store.active_id = default_profile.id.clone();
        store.profiles = vec![default_profile, custom_profile];
        app.remote.apply_profile_store(store, false).unwrap();

        let render = |app: &mut Analyzer, events: Vec<egui::Event>| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(520.0, 900.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.remote_settings(ui);
                    });
                },
            )
        };
        let find_center = |out: &egui::FullOutput, needle: &str| {
            out.shapes.iter().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text().contains(needle) => Some(
                    text.galley
                        .mesh_bounds
                        .translate(text.pos.to_vec2())
                        .center(),
                ),
                _ => None,
            })
        };
        let click = |app: &mut Analyzer, pos: egui::Pos2| {
            let pointer = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            let _ = render(app, vec![egui::Event::PointerMoved(pos), pointer(true)]);
            let _ = render(app, vec![pointer(false)]);
            render(app, vec![])
        };

        let _ = render(&mut app, vec![]);
        let default_view = render(&mut app, vec![]);
        assert!(
            find_center(&default_view, "采集代理路径").is_none(),
            "default profile keeps advanced options collapsed"
        );

        let custom_tab = find_center(&default_view, "自定义主机").expect("custom profile tab");
        let custom_view = click(&mut app, custom_tab);
        assert!(
            find_center(&custom_view, "采集代理路径").is_some(),
            "profile with custom overrides auto-opens advanced options"
        );
    }

    #[test]
    fn settings_language_toggle_switches_between_english_and_chinese_live() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        ctx.set_style(style);

        let mut app = Analyzer::new(&cc);
        app.show_settings = true;
        app.initial_placement_pending = false;
        assert_eq!(
            presentation::current(&ctx).language,
            crate::i18n::Language::En
        );
        assert_eq!(crate::i18n::current(&ctx), crate::i18n::Language::En);

        let mut frame = eframe::Frame::_new_kittest();
        let render = |app: &mut Analyzer, frame: &mut eframe::Frame, events: Vec<egui::Event>| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(920.0, 680.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| eframe::App::update(app, ctx, frame),
            )
        };
        let texts = |out: &egui::FullOutput| -> Vec<String> {
            out.shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                    _ => None,
                })
                .collect()
        };
        let find_center = |out: &egui::FullOutput, label: &str| {
            out.shapes.iter().rev().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == label => Some(
                    text.galley
                        .mesh_bounds
                        .translate(text.pos.to_vec2())
                        .center(),
                ),
                _ => None,
            })
        };
        let click = |app: &mut Analyzer, frame: &mut eframe::Frame, pos: egui::Pos2| {
            let pointer = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            let _ = render(
                app,
                frame,
                vec![egui::Event::PointerMoved(pos), pointer(true)],
            );
            let _ = render(app, frame, vec![pointer(false)]);
            render(app, frame, vec![])
        };

        // 1. Real startup defaults to English across Settings window and tabs.
        let _ = render(&mut app, &mut frame, vec![]);
        let en_out = render(&mut app, &mut frame, vec![]);
        let en_labels = texts(&en_out);
        for expected in [
            "Settings",
            "General",
            "Capture",
            "Remote",
            "Language",
            "English",
            "简体中文",
        ] {
            assert!(
                en_labels.iter().any(|t| t == expected),
                "expected English label {expected:?} in Settings; saw: {en_labels:?}"
            );
        }

        // 2. Click "简体中文" -> switches immediately on the next frame without restart.
        let zh_btn = find_center(&en_out, "简体中文").expect("简体中文 button in Settings");
        let zh_out = click(&mut app, &mut frame, zh_btn);
        assert_eq!(
            presentation::current(&ctx).language,
            crate::i18n::Language::ZhCn
        );
        assert_eq!(crate::i18n::current(&ctx), crate::i18n::Language::ZhCn);
        let zh_labels = texts(&zh_out);
        for expected in ["设置", "通用", "采集", "远端", "语言", "English", "简体中文"] {
            assert!(
                zh_labels.iter().any(|t| t == expected),
                "expected Chinese label {expected:?} after switching; saw: {zh_labels:?}"
            );
        }

        // 3. Click "English" -> switches back to English immediately.
        let en_btn = find_center(&zh_out, "English").expect("English button in Settings");
        let back_out = click(&mut app, &mut frame, en_btn);
        assert_eq!(
            presentation::current(&ctx).language,
            crate::i18n::Language::En
        );
        assert_eq!(crate::i18n::current(&ctx), crate::i18n::Language::En);
        let back_labels = texts(&back_out);
        for expected in ["Settings", "General", "Capture", "Remote", "Language"] {
            assert!(
                back_labels.iter().any(|t| t == expected),
                "expected English label {expected:?} after switching back; saw: {back_labels:?}"
            );
        }
        theme::sync_thread_language(&egui::Context::default());
    }

    #[test]
    fn workbench_renders_idiomatic_english_when_language_is_en() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        ctx.set_style(style);

        let mut app = Analyzer::demo_for_test(&cc);
        app.status.clear();
        app.initial_placement_pending = false;
        crate::i18n::set(&ctx, crate::i18n::Language::En);

        let mut frame = eframe::Frame::_new_kittest();
        let render = |app: &mut Analyzer, frame: &mut eframe::Frame| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1280.0, 820.0),
                    )),
                    ..Default::default()
                },
                |ctx| eframe::App::update(app, ctx, frame),
            )
        };
        let collect = |out: &egui::FullOutput| -> Vec<String> {
            out.shapes
                .iter()
                .filter_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                    _ => None,
                })
                .collect()
        };
        let _ = render(&mut app, &mut frame);
        let out = render(&mut app, &mut frame);
        let labels = collect(&out);
        for expected in [
            "Settings",
            "Local",
            "Remote",
            "Topology",
            "Packets",
            "Diagnostics",
            "Timeline",
            "Replay",
            "Bookmark",
            "Filter",
            "View · App",
            "Sample Traffic",
        ] {
            assert!(
                labels.iter().any(|t| t == expected),
                "expected English workbench label {expected:?}; saw: {labels:?}"
            );
        }
        // Ensure legacy Chinese primary chrome does not leak when English is active.
        for forbidden in ["设置", "拓扑", "报文", "连接与诊断", "时间轴", "跟随最新", "演示流量"]
        {
            assert!(
                !labels.iter().any(|t| t == forbidden),
                "unexpected Chinese label {forbidden:?} while Language::En is active; saw: {labels:?}"
            );
        }

        // Now verify a live appending session renders "Follow Live" cleanly in English.
        let raw = crate::source::sample().raw(0).unwrap();
        let mut live = crate::source::Session::new_live(protocol_analyzer_core::SourceMetadata {
            backend: "live-test".into(),
            interface: Some("en0".into()),
            clock: None,
        })
        .unwrap();
        live.append_live(vec![protocol_analyzer_core::Observation {
            timestamp_ticks: Some(1_000),
            ticks_per_second: Some(1_000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: raw.len() as u32,
            data: raw,
        }])
        .unwrap();
        app.load_source(
            live,
            String::new(),
            crate::analyzer::ViewedSource::Capture("en0".into()),
        );
        app.remote_appending = true;
        app.follow_live = true;
        let _ = render(&mut app, &mut frame);
        let live_out = render(&mut app, &mut frame);
        let live_labels = collect(&live_out);
        for expected in ["Settings", "Topology", "Packets", "Diagnostics", "Timeline", "Follow Live"]
        {
            assert!(
                live_labels.iter().any(|t| t == expected),
                "expected English live workbench label {expected:?}; saw: {live_labels:?}"
            );
        }
        assert!(
            !live_labels.iter().any(|t| t == "跟随最新"),
            "unexpected Chinese Follow Live label while Language::En is active"
        );
        theme::sync_thread_language(&egui::Context::default());
    }

    #[test]
    fn appearance_settings_defers_zoom_factor_and_refreshes_language_transients() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        ctx.set_style(style);

        let mut app = Analyzer::new(&cc);
        ctx.data_mut(|d| {
            d.insert_temp(
                Id::new("workbench-preferences"),
                WorkbenchPreferenceState {
                    value: workbench_preferences::WorkbenchPreferences::default(),
                    writable: false,
                },
            );
            let mut draft = RemoteDraft::from_store(app.remote.config_store(), None);
            draft.feedback = Some(RemoteFeedback::Inline("Remote settings saved.".into(), false));
            d.insert_temp(Id::new("remote-settings-draft"), draft);
        });

        let render = |app: &mut Analyzer, events: Vec<egui::Event>| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(620.0, 560.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        app.appearance_settings(ui);
                    });
                },
            )
        };
        let find_center = |out: &egui::FullOutput, label: &str| {
            out.shapes.iter().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == label => Some(
                    text.galley
                        .mesh_bounds
                        .translate(text.pos.to_vec2())
                        .center(),
                ),
                _ => None,
            })
        };
        let click = |app: &mut Analyzer, pos: egui::Pos2| {
            let pointer = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            let _ = render(app, vec![egui::Event::PointerMoved(pos), pointer(true)]);
            render(app, vec![pointer(false)])
        };

        let initial = render(&mut app, vec![]);
        let scale_pos = find_center(&initial, "120%").expect("120% scale button");
        let _ = click(&mut app, scale_pos);
        // Calling `appearance_settings` directly must NOT mutate `zoom_factor` mid-pass;
        // egui applies `set_zoom_factor` at the start of the next pass (`begin_pass`).
        assert!(
            (ctx.zoom_factor() - 1.0).abs() < 0.001,
            "appearance_settings must defer zoom_factor instead of mutating mid-pass"
        );

        // Next pass applies zoom_factor = 1.2 cleanly at begin_pass.
        let after_scale = render(&mut app, vec![]);
        assert!(
            (ctx.zoom_factor() - 1.2).abs() < 0.001,
            "zoom_factor must apply on the next pass"
        );
        let zh_pos = find_center(&after_scale, "简体中文").expect("简体中文 button");
        let _ = click(&mut app, zh_pos);
        let draft = ctx
            .data(|d| d.get_temp::<RemoteDraft>(Id::new("remote-settings-draft")))
            .expect("remote draft preserved");
        assert!(
            draft.feedback.is_none(),
            "switching language must clear stale RemoteDraft feedback"
        );
        assert_eq!(
            ctx.data(|d| d.get_temp::<bool>(Id::new("pa-refresh-storage-lang"))),
            Some(true)
        );
        theme::sync_thread_language(&egui::Context::default());
    }
}
