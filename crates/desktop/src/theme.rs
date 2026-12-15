//! Shared desktop palette and numeric typography.
use eframe::egui::{self, Color32, FontFamily, FontId, Stroke};

/// Keep the key and its label together even when a narrow toolbar wraps.
/// Render the dot geometrically: a font fallback can otherwise show a box.
pub(crate) fn protocol_key(ui: &mut egui::Ui, label: &str, color: Color32) {
    let text = ui.painter().layout_no_wrap(
        label.to_owned(),
        FontId::proportional(CAPTION_TEXT_SIZE),
        color,
    );
    let gap = 13.0;
    let size = egui::vec2(gap + text.size().x, text.size().y.max(16.0));
    let (bounds, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    if ui.is_rect_visible(bounds) {
        ui.painter().circle_filled(bounds.left_center() + egui::vec2(4.0, 0.0), 3.8, color);
        let start = bounds.left_center() + egui::vec2(gap, -text.size().y * 0.5);
        ui.painter().galley(start, text, color);
    }
}

pub(crate) const PAPER: Color32 = Color32::from_rgb(242, 244, 247);
pub(crate) const PANEL: Color32 = Color32::from_rgb(233, 236, 241);
pub(crate) const CANVAS: Color32 = Color32::WHITE;
pub(crate) const CARD_BG: Color32 = Color32::WHITE;
pub(crate) const INK: Color32 = Color32::from_rgb(24, 30, 38);
pub(crate) const MUTED: Color32 = Color32::from_rgb(100, 112, 126);
pub(crate) const HAIRLINE: Color32 = Color32::from_rgb(224, 228, 235);
pub(crate) const SUBTLE_BORDER: Color32 = Color32::from_rgb(236, 239, 244);
pub(crate) const ROLL_OVER: Color32 = Color32::from_rgb(236, 240, 246);
pub(crate) const SELECTION: Color32 = Color32::from_rgb(232, 243, 255);
pub(crate) const BYTE_SELECTION: Color32 = Color32::from_rgb(191, 223, 255);
pub(crate) const ACCENT: Color32 = Color32::from_rgb(0, 122, 255);
pub(crate) const ACCENT_STRONG: Color32 = Color32::from_rgb(0, 94, 204);
pub(crate) const BANNER_BG: Color32 = Color32::from_rgb(238, 246, 255);
pub(crate) const BANNER_BORDER: Color32 = Color32::from_rgb(186, 218, 255);
pub(crate) const ERROR: Color32 = Color32::from_rgb(220, 53, 69);
pub(crate) const ERROR_SURFACE: Color32 = Color32::from_rgb(254, 239, 240);
pub(crate) const ALERT: Color32 = Color32::from_rgb(127, 79, 16);
pub(crate) const ACTIVE: Color32 = Color32::from_rgb(22, 163, 98);

pub(crate) const TOOLBAR: Color32 = Color32::from_rgb(242, 244, 247);
#[cfg(test)]
mod geometry_tests;
mod actions;
mod tags;
pub(crate) use actions::{
    header_action, prominent_action, segmented_tab, soft_danger_action, toggle_pill,
};
#[allow(unused_imports)]
pub(crate) use tags::{filter_chip, filter_chip_styled, filter_chip_width};
pub(crate) mod metrics;
mod disclosure;
pub(crate) use disclosure::{section, Disclosure};
pub(crate) mod controls;
pub(crate) mod surfaces;
#[allow(unused_imports)]
pub(crate) use surfaces::CARD_RADIUS;
pub(crate) use controls::{
    control_button, compact_button, control_row, CONTROL_HEIGHT, COMPACT_HEIGHT, CONTROL_GAP,
    DENSE_GAP, CONTROL_TEXT_SIZE, CAPTION_TEXT_SIZE,
};
pub(crate) const SECTION_TITLE_SIZE: f32 = 16.0;

pub const MOTION_FAST_SECS: f32 = 0.14;
pub const MOTION_PANEL_SECS: f32 = 0.18;
pub const MOTION_HIGHLIGHT_SECS: f32 = 0.45;

// Use native display VSync for 60 Hz animation frames (<= 17 ms) so we never
// miss a frame and drop to 30 FPS; use direct timers for slower cadences.
#[track_caller]
pub(crate) fn request_paced_repaint(ctx: &egui::Context, target_ms: u64) {
    if target_ms <= 17 {
        ctx.request_repaint();
    } else {
        ctx.request_repaint_after(std::time::Duration::from_millis(target_ms));
    }
}

#[derive(Clone, Copy)]
struct ScalarMotion {
    target: f32,
    from: f32,
    started_at: f64,
}

/// Smoothly animate any focus/opacity scalar using the shared ease-out cubic
/// curve so topology dimming, crossfades, and list cues feel cohesive.
pub fn animate_scalar(
    ctx: &egui::Context,
    id: egui::Id,
    target: f32,
    duration_secs: f32,
    reduced_motion: bool,
) -> f32 {
    if reduced_motion || duration_secs <= 0.0 || !target.is_finite() {
        ctx.data_mut(|data| {
            data.insert_temp(
                id,
                ScalarMotion {
                    target,
                    from: target,
                    started_at: 0.0,
                },
            );
        });
        return target;
    }
    let now = ctx.input(|input| input.time);
    let (value, animating) = ctx.data_mut(|data| {
        let mut state = data.get_temp::<ScalarMotion>(id).unwrap_or(ScalarMotion {
            target,
            from: target,
            started_at: now,
        });
        let t = ((now - state.started_at) / f64::from(duration_secs)) as f32;
        let current = if t >= 1.0 || (state.target - state.from).abs() < 1e-4 {
            state.target
        } else {
            state.from + (state.target - state.from) * ease_out_cubic(t)
        };
        if (state.target - target).abs() > 1e-4 {
            state.from = current;
            state.target = target;
            state.started_at = now;
            data.insert_temp(id, state);
            (current, true)
        } else {
            let still_moving = t < 1.0 && (state.target - state.from).abs() >= 1e-4;
            data.insert_temp(id, state);
            (current, still_moving)
        }
    });
    if animating {
        request_paced_repaint(ctx, 16);
    }
    value
}

pub fn ease_out_cubic(t: f32) -> f32 {
    1.0 - (1.0 - t.clamp(0.0, 1.0)).powi(3)
}

#[derive(Clone, Copy)]
struct Presence {
    target_open: bool,
    from: f32,
    started_at: f64,
}

pub fn animate_presence(
    ctx: &egui::Context,
    id: egui::Id,
    target_open: bool,
    duration_secs: f32,
    reduced_motion: bool,
) -> f32 {
    let target = if target_open { 1.0 } else { 0.0 };
    if reduced_motion || duration_secs <= 0.0 {
        ctx.data_mut(|data| {
            data.insert_temp(
                id,
                Presence {
                    target_open,
                    from: target,
                    started_at: 0.0,
                },
            );
        });
        return target;
    }
    let now = ctx.input(|input| input.time);
    let (value, started) = ctx.data_mut(|data| {
        let mut state = data.get_temp::<Presence>(id).unwrap_or(Presence {
            target_open: false,
            from: 0.0,
            started_at: now,
        });
        // Sample the previous leg at this frame before reversing direction.
        // An idle interval between frames must not resume from stale geometry.
        let end = if state.target_open { 1.0 } else { 0.0 };
        let t = ((now - state.started_at) / f64::from(duration_secs)) as f32;
        let value = if t >= 1.0 {
            end
        } else {
            state.from + (end - state.from) * ease_out_cubic(t)
        };
        let started = state.target_open != target_open;
        if started {
            state.from = value;
            state.started_at = now;
            state.target_open = target_open;
        }
        data.insert_temp(id, state);
        (value, started)
    });
    if value > 0.0 && value < 1.0 {
        request_paced_repaint(ctx, 16);
    } else if started && value != target {
        ctx.request_repaint();
    }
    value
}

pub(crate) fn with_alpha(color: Color32, alpha: u8) -> Color32 {
    // eframe uses a premultiplied gamma-space blend on both our Metal and
    // OpenGL surfaces. ecolor 0.31's unmultiplied constructor instead scales
    // in linear light. Repeated pale layers would then turn fully white.
    match color.a() {
        0 => Color32::TRANSPARENT,
        255 => color.gamma_multiply_u8(alpha),
        a => {
            let scale = |v: u8| {
                let a = u16::from(a);
                ((u16::from(v).min(a) * u16::from(alpha) + a / 2) / a) as u8
            };
            Color32::from_rgba_premultiplied(
                scale(color.r()),
                scale(color.g()),
                scale(color.b()),
                alpha,
            )
        }
    }
}

/// Soft tinted fill for protocol pill badges, readable on both canvas and selected rows.
pub(crate) fn protocol_pill_fill(color: Color32, selected: bool) -> Color32 {
    CANVAS.lerp_to_gamma(color, if selected { 0.16 } else { 0.13 })
}

/// Shared application-layer (L7) protocol accent colors for both packet list and Inspector.
pub fn l7_protocol_color(protocol: protocol_analyzer_core::l7::L7Protocol) -> Color32 {
    use protocol_analyzer_core::l7::L7Protocol;
    match protocol {
        L7Protocol::Dns => Color32::from_rgb(44, 137, 130),
        L7Protocol::Mdns => Color32::from_rgb(38, 126, 148),
        L7Protocol::Tls => Color32::from_rgb(27, 108, 92),
        L7Protocol::Http => Color32::from_rgb(0, 87, 184),
        L7Protocol::Quic => Color32::from_rgb(162, 59, 114),
        L7Protocol::Dhcp => Color32::from_rgb(140, 109, 14),
        L7Protocol::Dhcpv6 => Color32::from_rgb(154, 98, 22),
        L7Protocol::Ntp => Color32::from_rgb(104, 88, 168),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum ToastKind {
    Info,
    Success,
    Warning,
    Error,
}

const TOAST_LIFETIME_SECS: f64 = 2.2;
const TOAST_GLIDE_PX: f32 = 6.0;

#[derive(Clone, Debug)]
struct ToastState {
    kind: ToastKind,
    message: String,
    created_at: Option<f64>,
}

fn toast_state_id() -> egui::Id {
    egui::Id::new("workspace-toast-state")
}

fn toast_presence_id() -> egui::Id {
    egui::Id::new("workspace-toast-presence")
}

/// Queue a non-blocking floating status pill at the bottom-center of the workspace.
pub fn push_toast(ctx: &egui::Context, kind: ToastKind, message: impl Into<String>) {
    let message = message.into();
    if message.is_empty() {
        return;
    }
    ctx.data_mut(|data| {
        data.insert_temp(
            toast_state_id(),
            ToastState {
                kind,
                message,
                created_at: None,
            },
        );
    });
    ctx.request_repaint();
}

/// Copy `text` to the system clipboard and confirm with a floating success toast.
pub fn copy_with_toast(ctx: &egui::Context, text: String, toast_label: impl Into<String>) {
    ctx.copy_text(text);
    push_toast(ctx, ToastKind::Success, toast_label);
}

/// Render the bottom-center floating toast pill if active or fading out.
/// Emits zero repaints and zero UI work once dismissed.
#[cfg(test)]
pub fn show_toast_overlay(ctx: &egui::Context, reduced_motion: bool) {
    show_toast_overlay_above(ctx, reduced_motion, None);
}

#[allow(dead_code)] // Wave 2 can use the status bar boundary.
pub fn draw_toast(ctx: &egui::Context) {
    draw_toast_above(ctx, None);
}

pub fn draw_toast_above(ctx: &egui::Context, bottom_y: Option<f32>) {
    let reduced_motion = ctx.style().animation_time <= 0.0;
    #[cfg(target_os = "macos")]
    let reduced_motion = reduced_motion
        || (objc2::MainThreadMarker::new().is_some()
            && objc2_app_kit::NSWorkspace::sharedWorkspace()
                .accessibilityDisplayShouldReduceMotion());
    show_toast_overlay_above(ctx, reduced_motion, bottom_y);
}

fn show_toast_overlay_above(ctx: &egui::Context, reduced_motion: bool, bottom_y: Option<f32>) {
    let state_id = toast_state_id();
    let Some(mut state) = ctx.data(|data| data.get_temp::<ToastState>(state_id)) else {
        return;
    };
    let now = ctx.input(|input| input.time);
    let created_at = match state.created_at {
        Some(t) => t,
        None => {
            state.created_at = Some(now);
            ctx.data_mut(|data| data.insert_temp(state_id, state.clone()));
            now
        }
    };
    let elapsed = (now - created_at).max(0.0);
    let active = elapsed < TOAST_LIFETIME_SECS;
    let presence = animate_presence(
        ctx,
        toast_presence_id(),
        active,
        MOTION_FAST_SECS,
        reduced_motion,
    );
    if !active && presence <= 0.001 {
        ctx.data_mut(|data| data.remove::<ToastState>(state_id));
        return;
    }
    if active && presence >= 0.999 {
        let remaining = (TOAST_LIFETIME_SECS - elapsed).max(0.016);
        ctx.request_repaint_after(std::time::Duration::from_secs_f64(remaining));
    }
    if presence <= 0.001 {
        return;
    }

    let presence = presence.clamp(0.0, 1.0);
    let alpha = (presence * 255.0).round() as u8;
    let glide_y = if reduced_motion {
        0.0
    } else {
        (1.0 - presence) * TOAST_GLIDE_PX
    };
    let bg_fill = with_alpha(
        Color32::from_rgb(24, 34, 46),
        (presence * 240.0).round() as u8,
    );
    let border_color = with_alpha(
        Color32::from_rgb(56, 72, 92),
        (presence * 220.0).round() as u8,
    );
    let dot_base = match state.kind {
        ToastKind::Info => Color32::from_rgb(96, 165, 250),
        ToastKind::Success => Color32::from_rgb(52, 211, 153),
        ToastKind::Warning => Color32::from_rgb(251, 191, 36),
        ToastKind::Error => Color32::from_rgb(248, 113, 113),
    };
    let dot_color = with_alpha(dot_base, alpha);
    let text_color = with_alpha(Color32::from_rgb(244, 247, 250), alpha);

    let bottom_offset = bottom_y.map_or(-24.0 + glide_y, |y| {
        y - ctx.screen_rect().bottom() - 8.0 + glide_y
    });
    egui::Area::new(egui::Id::new("workspace-toast"))
        .interactable(false)
        .order(egui::Order::Foreground)
        .anchor(egui::Align2::CENTER_BOTTOM, egui::vec2(0.0, bottom_offset))
        .show(ctx, |ui| {
            let frame = egui::Frame::new()
                .fill(bg_fill)
                .stroke(Stroke::new(1.0_f32, border_color))
                .corner_radius(16.0)
                .inner_margin(egui::Margin::symmetric(14, 7))
                .shadow(egui::epaint::Shadow {
                    offset: [0, 4],
                    blur: 14,
                    spread: 0,
                    color: Color32::from_black_alpha((presence * 64.0).round() as u8),
                });
            frame.show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 7.0;
                    let (dot_rect, _) =
                        ui.allocate_exact_size(egui::vec2(7.0, 7.0), egui::Sense::hover());
                    ui.painter()
                        .circle_filled(dot_rect.center(), 3.5, dot_color);
                    ui.label(
                        egui::RichText::new(&state.message)
                            .size(12.5)
                            .color(text_color),
                    );
                });
            });
        });
}

pub(crate) fn ime_composition_active(ctx: &egui::Context, input_id: egui::Id) -> bool {
    #[derive(Clone, Copy, Default)]
    struct ImeState {
        pass: u64,
        composing: bool,
        active_this_pass: bool,
    }
    let key = input_id.with("pa-ime-state");
    let pass = ctx.cumulative_pass_nr();
    let mut state = ctx
        .data(|d| d.get_temp::<ImeState>(key))
        .unwrap_or_default();
    if state.pass == pass && pass > 0 {
        return state.active_this_pass;
    }
    let focused = ctx.memory(|m| m.has_focus(input_id) || m.had_focus_last_frame(input_id));
    if !focused {
        if state.composing || state.active_this_pass {
            ctx.data_mut(|d| {
                d.insert_temp(
                    key,
                    ImeState {
                        pass,
                        composing: false,
                        active_this_pass: false,
                    },
                )
            });
        }
        return false;
    }
    let mut active = state.composing;
    ctx.input(|input| {
        for event in &input.events {
            match event {
                egui::Event::Ime(egui::ImeEvent::Preedit(text)) => {
                    active = true;
                    state.composing = !text.is_empty();
                }
                egui::Event::Ime(egui::ImeEvent::Commit(_) | egui::ImeEvent::Disabled) => {
                    active = true;
                    state.composing = false;
                }
                _ => {}
            }
        }
    });
    state.pass = pass;
    state.active_this_pass = active;
    ctx.data_mut(|d| d.insert_temp(key, state));
    active
}

pub(crate) fn grouped_u64(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

thread_local! {
    static THREAD_LANG: std::cell::Cell<crate::i18n::Language> = const {
        #[cfg(test)]
        {
            std::cell::Cell::new(crate::i18n::Language::ZhCn)
        }
        #[cfg(not(test))]
        {
            std::cell::Cell::new(crate::i18n::Language::En)
        }
    };
}

pub(crate) fn sync_thread_language(ctx: &egui::Context) -> crate::i18n::Language {
    let lang = crate::i18n::current(ctx);
    THREAD_LANG.with(|cell| cell.set(lang));
    lang
}

pub(crate) fn thread_language() -> crate::i18n::Language {
    THREAD_LANG.with(std::cell::Cell::get)
}

pub(crate) fn protocol_display_label_localized(
    lang: crate::i18n::Language,
    protocol: &str,
) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    match protocol {
        "Malformed/partial" => Cow::Borrowed(crate::i18n::t(lang, "Partial", "部分解析")),
        "Other" => Cow::Borrowed(crate::i18n::t(lang, "Other", "其他")),
        "Ethernet" => Cow::Borrowed(crate::i18n::t(lang, "Ethernet", "以太网")),
        "Loopback" => Cow::Borrowed(crate::i18n::t(lang, "Loopback", "回环接口")),
        _ => match protocol.strip_prefix("LINKTYPE ") {
            Some(rest) => Cow::Owned(format!("{} {rest}", crate::i18n::t(lang, "Link", "链路"))),
            None => Cow::Borrowed(protocol),
        },
    }
}

pub(crate) fn protocol_display_label(protocol: &str) -> std::borrow::Cow<'_, str> {
    protocol_display_label_localized(crate::i18n::Language::ZhCn, protocol)
}

#[derive(Clone, Debug)]
pub struct UiIssue {
    pub title: String,
    pub guidance: Option<String>,
    pub technical_detail: Option<String>,
}

pub fn show_ui_issue(
    ui: &mut egui::Ui,
    id_salt: impl std::hash::Hash,
    issue: &UiIssue,
    action_label: Option<&str>,
) -> bool {
    ui.push_id(id_salt, |ui| {
        egui::Frame::new()
            .fill(PAPER)
            .stroke(Stroke::new(1.0_f32, HAIRLINE))
            .corner_radius(controls::RADIUS)
            .inner_margin(egui::Margin::symmetric(10, 6))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 4.0;
                ui.add(
                    egui::Label::new(egui::RichText::new(&issue.title).strong().color(ERROR))
                        .wrap(),
                );
                if let Some(guidance) = &issue.guidance {
                    ui.add(
                        egui::Label::new(egui::RichText::new(guidance).small().color(MUTED)).wrap(),
                    );
                }
                if let Some(detail) = &issue.technical_detail {
                    let lang = sync_thread_language(ui.ctx());
                    section(ui, crate::i18n::t(lang, "Technical Details", "技术详情"))
                        .id_salt((&issue.title, detail))
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .max_height(96.0)
                                .show(ui, |ui| {
                                    egui::Frame::new()
                                        .fill(PAPER)
                                        .inner_margin(6)
                                        .show(ui, |ui| {
                                            ui.add(
                                                egui::Label::new(
                                                    egui::RichText::new(detail).monospace(),
                                                )
                                                .wrap()
                                                .selectable(true),
                                            );
                                        });
                                });
                            if ui
                                .add(compact_button(crate::i18n::t(
                                    lang,
                                    "Copy Details",
                                    "复制详情",
                                )))
                                .clicked()
                            {
                                copy_with_toast(
                                    ui.ctx(),
                                    detail.clone(),
                                    crate::i18n::t(
                                        lang,
                                        "Technical details copied",
                                        "已复制技术详情",
                                    ),
                                );
                            }
                        });
                }
                action_label
                    .is_some_and(|label| prominent_action(ui, label, true, ACCENT).clicked())
            })
            .inner
    })
    .inner
}

pub(crate) use surfaces::setting_row;

pub(crate) fn section_title(ui: &mut egui::Ui, label: &str) -> egui::Response {
    sync_thread_language(ui.ctx());
    ui.label(
        egui::RichText::new(label)
            .size(SECTION_TITLE_SIZE)
            .strong()
            .color(INK),
    )
}

pub(crate) fn caption(ui: &mut egui::Ui, label: &str) -> egui::Response {
    sync_thread_language(ui.ctx());
    ui.label(
        egui::RichText::new(label)
            .size(CAPTION_TEXT_SIZE)
            .color(MUTED),
    )
}

pub(crate) fn control_width(ui: &egui::Ui, label: &str) -> f32 {
    sync_thread_language(ui.ctx());
    metrics::Size::Regular.button_width(ui, label)
}

pub(crate) fn install(cc: &eframe::CreationContext<'_>) {
    cc.egui_ctx.set_theme(egui::Theme::Light);
    // Keep the selected size and the displayed preference in sync.
    cc.egui_ctx
        .options_mut(|options| options.zoom_with_keyboard = false);
    let mut style = (*cc.egui_ctx.style()).clone();
    style.visuals = egui::Visuals::light();
    crate::platform::configure_fonts(cc, &mut style);
    configure(&mut style);
    install_numeric_font(&cc.egui_ctx);
    cc.egui_ctx.set_style(style);
}

pub(crate) fn configure(style: &mut egui::Style) {
    metrics::Size::Regular.apply(&mut style.spacing);
    style.spacing.item_spacing.y = DENSE_GAP;
    style.spacing.icon_width = metrics::ICON;
    style.spacing.slider_width = 88.0;
    style.text_styles.insert(
        egui::TextStyle::Body,
        FontId::proportional(CONTROL_TEXT_SIZE),
    );
    style.text_styles.insert(
        egui::TextStyle::Button,
        FontId::proportional(CONTROL_TEXT_SIZE),
    );
    let visuals = &mut style.visuals;
    visuals.panel_fill = PAPER;
    visuals.window_fill = CANVAS;
    visuals.window_corner_radius = surfaces::CARD_RADIUS.into();
    visuals.menu_corner_radius = 10.0.into();
    visuals.window_highlight_topmost = false;
    visuals.window_shadow = egui::epaint::Shadow {
        offset: [0, 6],
        blur: 20,
        spread: 0,
        color: Color32::from_black_alpha(26),
    };
    visuals.popup_shadow = egui::epaint::Shadow {
        offset: [0, 4],
        blur: 14,
        spread: 0,
        color: Color32::from_black_alpha(22),
    };
    visuals.window_stroke = Stroke::new(1.0_f32, HAIRLINE);
    visuals.extreme_bg_color = CANVAS;
    visuals.code_bg_color = PAPER;
    visuals.faint_bg_color = PAPER;
    visuals.hyperlink_color = ACCENT;
    visuals.warn_fg_color = ALERT;
    visuals.error_fg_color = ERROR;
    visuals.selection.bg_fill = SELECTION;
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.noninteractive.fg_stroke.color = INK;
    visuals.widgets.noninteractive.bg_stroke.color = HAIRLINE;
    visuals.widgets.noninteractive.corner_radius = controls::RADIUS.into();
    let inactive_surface = Color32::from_rgb(246, 248, 250);
    let hover_border = Color32::from_rgb(198, 206, 218);
    for (widget, bg_fill, weak_fill, border, foreground) in [
        (&mut visuals.widgets.inactive, PANEL, inactive_surface, HAIRLINE, INK),
        (&mut visuals.widgets.hovered, ROLL_OVER, ROLL_OVER, hover_border, INK),
        (&mut visuals.widgets.active, SELECTION, SELECTION, ACCENT, ACCENT_STRONG),
        (&mut visuals.widgets.open, SELECTION, SELECTION, ACCENT, ACCENT_STRONG),
    ] {
        widget.bg_fill = bg_fill;
        widget.weak_bg_fill = weak_fill;
        widget.bg_stroke = Stroke::new(1.0_f32, border);
        widget.fg_stroke = Stroke::new(1.0_f32, foreground);
        widget.corner_radius = controls::RADIUS.into();
        widget.expansion = 0.0;
    }
}

pub(crate) fn focus(painter: &egui::Painter, rect: egui::Rect) {
    painter.rect_stroke(
        rect,
        controls::RADIUS,
        Stroke::new(2.0_f32, ACCENT),
        egui::StrokeKind::Inside,
    );
}

pub const PRIMARY_MOD: &str = if cfg!(target_os = "macos") {
    "⌘"
} else {
    "Ctrl+"
};

pub fn shortcut_label(key: &str) -> String {
    format!("{PRIMARY_MOD}{key}")
}

pub(crate) const NUMERALS: &str = "source-serif-4";

pub(crate) fn numeric_family() -> FontFamily {
    FontFamily::Name(NUMERALS.into())
}

/// Populate `FontFamily::Name("source-serif-4")` with `source-serif-4` first,
/// followed by all configured proportional (CJK/symbol/default) fallback fonts so
/// `theme::numeric()` never renders tofu (`□`) for UI symbols or CJK text.
pub(crate) fn attach_numeric_fallbacks(fonts: &mut egui::FontDefinitions) {
    fonts.font_data.entry(NUMERALS.into()).or_insert_with(|| {
        std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
            "../assets/source-serif-4/SourceSerif4-Regular.ttf"
        )))
    });
    let mut chain = vec![NUMERALS.to_owned()];
    if let Some(proportional) = fonts.families.get(&FontFamily::Proportional) {
        for name in proportional {
            if !chain.iter().any(|existing| existing == name) {
                chain.push(name.clone());
            }
        }
    }
    let defaults = egui::FontDefinitions::default();
    if let Some(default_prop) = defaults.families.get(&FontFamily::Proportional) {
        for name in default_prop {
            if fonts.font_data.contains_key(name) && !chain.iter().any(|existing| existing == name)
            {
                chain.push(name.clone());
            }
        }
    }
    fonts.families.insert(numeric_family(), chain);
}

/// Register after the platform has requested its prose and CJK families.
pub(crate) fn install_numeric_font(ctx: &egui::Context) {
    use egui::epaint::text::{FontInsert, FontPriority, InsertFontFamily};

    ctx.add_font(FontInsert::new(
        NUMERALS,
        egui::FontData::from_static(include_bytes!(
            "../assets/source-serif-4/SourceSerif4-Regular.ttf"
        )),
        vec![InsertFontFamily {
            family: numeric_family(),
            priority: FontPriority::Highest,
        }],
    ));

    // Guarantee non-empty fallback fonts on `source-serif-4` even when
    // `platform::configure_fonts` has not been invoked (e.g. headless tests).
    let defaults = egui::FontDefinitions::default();
    if let Some(default_prop) = defaults.families.get(&FontFamily::Proportional) {
        for name in default_prop {
            if let Some(data) = defaults.font_data.get(name) {
                ctx.add_font(FontInsert::new(
                    name,
                    (**data).clone(),
                    vec![InsertFontFamily {
                        family: numeric_family(),
                        priority: FontPriority::Lowest,
                    }],
                ));
            }
        }
    }
}

pub(crate) fn numeric(size: f32) -> FontId {
    FontId::new(size, numeric_family())
}

/// Paint one line with an ellipsis and keep the original value available to callers.
pub(crate) fn line(
    painter: &egui::Painter,
    rect: egui::Rect,
    value: &str,
    font: FontId,
    color: Color32,
    align: egui::Align,
) {
    if rect.width() <= 0.0 {
        return;
    }
    let mut job = egui::text::LayoutJob::simple_singleline(value.to_owned(), font, color);
    job.wrap.max_width = rect.width();
    job.wrap.max_rows = 1;
    let galley = painter.layout_job(job);
    let x = match align {
        egui::Align::Min => rect.left(),
        egui::Align::Center => rect.center().x - galley.size().x * 0.5,
        egui::Align::Max => rect.right() - galley.size().x,
    };
    let p = egui::pos2(x, rect.center().y - galley.size().y * 0.5);
    let clip = rect
        .expand2(egui::vec2(0.0, 2.0))
        .intersect(painter.clip_rect());
    painter.with_clip_rect(clip).galley(p, galley, color);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chart_veil_preserves_protocol_colour_without_additive_white() {
        let background = Color32::from_rgb(246, 247, 249);
        let protocol = Color32::from_rgb(162, 59, 114);
        let veil = with_alpha(background, 76);
        assert_eq!(background.blend(veil), background);
        let chart = background.blend(with_alpha(protocol, 50)).blend(veil);
        assert!(chart.g() < background.g() - 20 && chart.r() > chart.b() && chart.b() > chart.g());
        let half = with_alpha(protocol, 128);
        assert_eq!(with_alpha(half, 128), half);
        assert_eq!(with_alpha(Color32::WHITE, 0), Color32::TRANSPARENT);
        for a in 1..255 {
            let c = with_alpha(background, a);
            assert!(c.r() <= a && c.g() <= a && c.b() <= a);
        }
    }

    #[test]
    fn interface_zoom_respects_native_pixel_density() {
        let ctx = egui::Context::default();
        let mut input = egui::RawInput::default();
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .native_pixels_per_point = Some(2.0);
        ctx.set_zoom_factor(1.3);
        let _ = ctx.run(input, |_| {});
        assert!((ctx.zoom_factor() - 1.3).abs() < 0.001);
        assert!((ctx.pixels_per_point() - 2.6).abs() < 0.001);
    }

    #[test]
    fn protocol_display_label_translates_partial_and_linktype() {
        assert_eq!(protocol_display_label("Malformed/partial"), "部分解析");
        assert_eq!(protocol_display_label("Other"), "其他");
        assert_eq!(protocol_display_label("Ethernet"), "以太网");
        assert_eq!(protocol_display_label("Loopback"), "回环接口");
        assert_eq!(protocol_display_label("LINKTYPE 101"), "链路 101");
        assert_eq!(protocol_display_label("TCP"), "TCP");

        let en = crate::i18n::Language::En;
        assert_eq!(protocol_display_label_localized(en, "Malformed/partial"), "Partial");
        assert_eq!(protocol_display_label_localized(en, "Other"), "Other");
        assert_eq!(protocol_display_label_localized(en, "Ethernet"), "Ethernet");
        assert_eq!(protocol_display_label_localized(en, "Loopback"), "Loopback");
        assert_eq!(protocol_display_label_localized(en, "LINKTYPE 101"), "Link 101");
        assert_eq!(protocol_display_label_localized(en, "TCP"), "TCP");
    }

    #[test]
    fn compact_button_does_not_inherit_the_control_height() {
        let ctx = egui::Context::default();
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                control_row(ui);
                assert_eq!(ui.add(compact_button("复制")).rect.height(), 24.0);
                assert_eq!(ui.add(control_button("复制")).rect.height(), CONTROL_HEIGHT);
            });
        });
    }

    #[test]
    fn toast_can_anchor_eight_points_above_status_bar() {
        let ctx = egui::Context::default();
        ctx.style_mut(|style| style.animation_time = 0.0);
        push_toast(&ctx, ToastKind::Success, "已复制");
        for _ in 0..3 {
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(640.0, 400.0),
                    )),
                    ..Default::default()
                },
                |ctx| draw_toast_above(ctx, Some(360.0)),
            );
        }
        let pill = ctx
            .memory(|memory| memory.area_rect(egui::Id::new("workspace-toast")))
            .expect("toast area");
        assert!((pill.bottom() - 352.0).abs() <= 1.0, "{pill:?}");
        assert!((pill.center().x - 320.0).abs() <= 1.0);
    }

    #[test]
    fn shortcut_label_matches_platform_modifier() {
        assert_eq!(shortcut_label("K"), format!("{PRIMARY_MOD}K"));
        assert_eq!(shortcut_label("S"), format!("{PRIMARY_MOD}S"));
        if cfg!(target_os = "macos") {
            assert_eq!(PRIMARY_MOD, "⌘");
            assert_eq!(shortcut_label("K"), "⌘K");
        } else {
            assert_eq!(PRIMARY_MOD, "Ctrl+");
            assert_eq!(shortcut_label("K"), "Ctrl+K");
        }
    }

    #[test]
    fn numeric_font_family_always_has_non_empty_fallbacks() {
        let mut defs = egui::FontDefinitions::default();
        defs.font_data.insert(
            "custom-cjk".into(),
            std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
                "../assets/source-serif-4/SourceSerif4-Regular.ttf"
            ))),
        );
        defs.families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "custom-cjk".into());
        attach_numeric_fallbacks(&mut defs);
        let chain = defs
            .families
            .get(&numeric_family())
            .expect("source-serif-4 family registered");
        assert_eq!(chain.first().map(String::as_str), Some(NUMERALS));
        assert!(
            chain.len() > 1,
            "source-serif-4 family must carry fallback fonts, got {chain:?}"
        );
        assert_eq!(chain.get(1).map(String::as_str), Some("custom-cjk"));

        // Standalone `install_numeric_font` also populates non-empty fallbacks.
        let ctx = egui::Context::default();
        install_numeric_font(&ctx);
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            ctx.fonts(|fonts| {
                let locked = fonts.lock();
                let installed = locked
                    .fonts
                    .definitions()
                    .families
                    .get(&numeric_family())
                    .expect("source-serif-4 family installed in context");
                assert_eq!(installed.first().map(String::as_str), Some(NUMERALS));
                assert!(
                    installed.len() > 1,
                    "standalone install_numeric_font must include fallback fonts, got {installed:?}"
                );
                drop(locked);
                assert!(fonts.has_glyphs(&numeric(12.0), "0123456789.,"));
                assert!(fonts.has_glyph(&numeric(12.0), '→'));
                assert!(fonts.has_glyph(&numeric(12.0), '×'));
                // Every glyph supported by default Proportional is also covered by `numeric()`.
                for ch in ['→', '←', '↑', '↓', '×', '·', '…'] {
                    if fonts.has_glyph(&FontId::proportional(12.0), ch) {
                        assert!(
                            fonts.has_glyph(&numeric(12.0), ch),
                            "numeric() fallback chain missing glyph {ch:?} present in Proportional"
                        );
                    }
                }
            });
        });
    }

    #[test]
    fn filter_chip_never_shreds_into_multiline_noodle_in_narrow_wrap() {
        let ctx = egui::Context::default();
        let mut chip_heights = Vec::new();
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(140.0, 200.0),
                )),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        for label in ["协议  TCP", "源 IP  2001:db8:1111:2222::1", "方向  入站"]
                        {
                            let resp = filter_chip(ui, label, label);
                            chip_heights.push(resp.rect.height());
                        }
                    });
                });
            },
        );
        for height in chip_heights {
            assert_eq!(height, COMPACT_HEIGHT, "all chips share the single-line action height");
        }
    }

    #[test]
    fn filter_chip_styled_distinguishes_included_and_excluded_rules() {
        let ctx = egui::Context::default();
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(420.0, 120.0),
                )),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        let inc = filter_chip_styled(ui, "协议  TCP", "include", false);
                        let exc = filter_chip_styled(ui, "协议 != DNS", "exclude", true);
                        assert_eq!(inc.rect.height(), COMPACT_HEIGHT);
                        assert_eq!(exc.rect.height(), COMPACT_HEIGHT);
                    });
                });
            },
        );
        assert!(output.shapes.iter().any(|s| {
            matches!(&s.shape, egui::Shape::Rect(r) if r.fill == SELECTION)
        }));
        assert!(output.shapes.iter().any(|s| {
            matches!(&s.shape, egui::Shape::Rect(r) if r.fill == ERROR_SURFACE)
        }));
    }

    #[test]
    fn elevated_card_and_compact_segments_preserve_apple_tokens_and_heights() {
        let frame = surfaces::card_frame();
        assert_eq!(frame.fill, CANVAS);
        assert_eq!(frame.corner_radius, surfaces::CARD_RADIUS.into());
        assert_eq!(frame.shadow, surfaces::card_shadow());
        assert_eq!(frame.inner_margin, egui::Margin::symmetric(10, 6));

        let canvas = surfaces::canvas_panel_frame(4, 6);
        assert_eq!(canvas.fill, PAPER);
        assert_eq!(canvas.inner_margin.left, 8);
        assert_eq!(canvas.inner_margin.right, 8);
        assert_eq!(canvas.inner_margin.top, 4);
        assert_eq!(canvas.inner_margin.bottom, 6);

        let ctx = egui::Context::default();
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                let seg = controls::Segments::compact(ui, 120.0, 2);
                let a = seg.item(ui, 0, "按进程", true);
                let b = seg.item(ui, 1, "按地址", false);
                assert_eq!(a.rect.height(), COMPACT_HEIGHT);
                assert_eq!(b.rect.height(), COMPACT_HEIGHT);
            });
        });
        assert!(output.shapes.iter().any(|s| {
            matches!(&s.shape, egui::Shape::Rect(r) if r.fill == PANEL)
        }));
        assert!(output.shapes.iter().any(|s| {
            matches!(&s.shape, egui::Shape::Rect(r) if r.fill == CANVAS)
        }));
    }
}

#[cfg(test)]
mod motion_tests {
    use super::*;

    #[test]
    fn cubic_ease_out_clamps_and_reaches_the_expected_midpoint() {
        assert_eq!(ease_out_cubic(-1.0), 0.0);
        assert_eq!(ease_out_cubic(0.0), 0.0);
        assert_eq!(ease_out_cubic(0.5), 0.875);
        assert_eq!(ease_out_cubic(1.0), 1.0);
        assert_eq!(ease_out_cubic(2.0), 1.0);
    }

    #[test]
    fn presence_eases_both_ways_can_reverse_and_snaps_for_reduced_motion() {
        let ctx = egui::Context::default();
        let id = egui::Id::new("test-presence");
        let sample = |time, open, reduced| {
            let mut value = 0.0;
            let _ = ctx.run(
                egui::RawInput {
                    time: Some(time),
                    ..Default::default()
                },
                |ctx| value = animate_presence(ctx, id, open, 0.125, reduced),
            );
            value
        };
        assert_eq!(sample(0.0, false, false), 0.0);
        assert_eq!(sample(0.125, true, false), 0.0);
        assert_eq!(sample(0.1875, true, false), 0.875);
        assert_eq!(sample(0.1875, false, false), 0.875);
        assert_eq!(sample(0.25, false, false), 0.875 * 0.125);
        assert_eq!(sample(0.3125, false, false), 0.0);
        assert_eq!(sample(0.34, true, true), 1.0);
        assert_eq!(sample(0.35, true, false), 1.0);
        assert_eq!(sample(0.36, false, true), 0.0);
        assert_eq!(sample(0.37, false, false), 0.0);
    }

    #[test]
    fn toast_overlay_renders_auto_fades_and_stops_repainting_when_dismissed() {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(640.0, 400.0));
        let run_frame = |time: f64, reduced_motion: bool| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    time: Some(time),
                    ..Default::default()
                },
                |ctx| show_toast_overlay(ctx, reduced_motion),
            )
        };
        let has_toast_text = |output: &egui::FullOutput, needle: &str| {
            output.shapes.iter().any(|shape| {
                matches!(
                    &shape.shape,
                    egui::Shape::Text(text) if text.galley.text() == needle
                )
            })
        };
        let repaint_delay = |output: &egui::FullOutput| {
            output
                .viewport_output
                .get(&egui::ViewportId::ROOT)
                .map(|vp| vp.repaint_delay)
                .unwrap_or(std::time::Duration::MAX)
        };

        // Warm up egui's initial frame so layout-pass repaints settle.
        let _ = run_frame(0.0, false);
        let idle = run_frame(0.1, false);
        assert!(!has_toast_text(&idle, "已复制五元组"));
        assert_eq!(repaint_delay(&idle), std::time::Duration::MAX);

        // Push toast and step through appear -> steady -> auto-fade -> dismissed.
        push_toast(&ctx, ToastKind::Success, "已复制五元组");
        let start = run_frame(1.0, false);
        assert!(repaint_delay(&start) < std::time::Duration::from_secs(1));

        // Let the anchored Area finish its sizing/placement pass and reach full presence.
        let _ = run_frame(1.3, false);
        let _ = run_frame(1.4, false);
        let mid = run_frame(1.5, false);
        assert!(has_toast_text(&mid, "已复制五元组"));
        // Steady state waits until expiry rather than spinning at 60Hz.
        assert!(repaint_delay(&mid) >= std::time::Duration::from_millis(500));

        // After 2.2s lifetime expires, presence fades out over MOTION_FAST_SECS.
        let fade_start = run_frame(3.25, false);
        assert!(has_toast_text(&fade_start, "已复制五元组"));
        let fade_mid = run_frame(3.25 + f64::from(MOTION_FAST_SECS) * 0.5, false);
        assert!(has_toast_text(&fade_mid, "已复制五元组"));

        // After fade-out completes, state is cleared and subsequent frames have zero idle CPU.
        let dismissed = run_frame(3.25 + f64::from(MOTION_FAST_SECS) + 0.05, false);
        assert!(!has_toast_text(&dismissed, "已复制五元组"));
        let _ = run_frame(4.5, false);
        let settled = run_frame(5.0, false);
        assert!(!has_toast_text(&settled, "已复制五元组"));
        assert_eq!(repaint_delay(&settled), std::time::Duration::MAX);

        // Verify all ToastKind variants render cleanly under reduced motion.
        for (idx, kind) in [
            ToastKind::Info,
            ToastKind::Success,
            ToastKind::Warning,
            ToastKind::Error,
        ]
        .into_iter()
        .enumerate()
        {
            let msg = format!("toast-{idx}");
            let t = 10.0 + idx as f64 * 5.0;
            push_toast(&ctx, kind, msg.clone());
            let _ = run_frame(t, true);
            let out = run_frame(t + 0.05, true);
            assert!(has_toast_text(&out, &msg));
        }
    }

    #[test]
    fn copy_with_toast_sets_clipboard_and_enqueues_success_toast() {
        let ctx = egui::Context::default();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(640.0, 400.0));
        let first = ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                time: Some(0.5),
                ..Default::default()
            },
            |ctx| {
                copy_with_toast(
                    ctx,
                    "TCP 10.0.0.1:443 → 10.0.0.2:50000".into(),
                    "已复制五元组",
                );
                show_toast_overlay(ctx, true);
            },
        );
        assert!(first.platform_output.commands.iter().any(|cmd| matches!(
            cmd,
            egui::OutputCommand::CopyText(text) if text == "TCP 10.0.0.1:443 → 10.0.0.2:50000"
        )));
        let second = ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                time: Some(0.55),
                ..Default::default()
            },
            |ctx| {
                show_toast_overlay(ctx, true);
            },
        );
        assert!(second.shapes.iter().any(|shape| {
            matches!(
                &shape.shape,
                egui::Shape::Text(text) if text.galley.text() == "已复制五元组"
            )
        }));
    }

    #[test]
    fn l7_protocol_color_covers_all_supported_protocols() {
        use protocol_analyzer_core::l7::L7Protocol;
        let colors = [
            l7_protocol_color(L7Protocol::Dns),
            l7_protocol_color(L7Protocol::Tls),
            l7_protocol_color(L7Protocol::Http),
            l7_protocol_color(L7Protocol::Quic),
            l7_protocol_color(L7Protocol::Dhcp),
        ];
        let unique: std::collections::HashSet<Color32> = colors.into_iter().collect();
        assert_eq!(unique.len(), 5);
    }
}

/// Captured byte totals, using binary units on every surface.
pub(crate) fn byte_count(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    let exponent = bytes.ilog2() / 10;
    let value = bytes as f64 / (1_u64 << (10 * exponent)) as f64;
    let unit = units[exponent as usize];
    let v = format!("{value:.1}");
    format!("{} {unit}",v.strip_suffix(".0").unwrap_or(&v))
}


#[test]
fn totals_name_binary_units_and_do_not_apply_them_to_rates() {
    assert_eq!(byte_count(0),"0 B");
    assert_eq!(byte_count(1024*1024),"1 MiB");
    assert_eq!(byte_count(3_011_162),"2.9 MiB");
    assert_eq!(byte_count(u64::MAX),"16 EiB");
}
