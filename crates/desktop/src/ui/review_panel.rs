//! Compact, stable rows. Each claim has either a clickable source frame or
//! a reversible filter. Only a selected measured interval can supply timing.
use super::*;
use eframe::egui::{self, Align, FontId, RichText, Sense, Ui};
use protocol_analyzer_core::TransportFlowKey;
use protocol_analyzer_paged_history::review::{Event, Flow, Kind};

pub(super) enum Action {
    All,
    Freeze,
    Refresh,
    Page(u32),
    Find(u64),
    Filter(TransportFlowKey),
    Pin(TransportFlowKey),
}

fn stamp(ns: i128) -> String {
    capture_clock::format_local(Some(ns), 3, false).unwrap_or_else(|| "—".into())
}
fn amount(bytes: u64) -> String {
    Analyzer::format_paged_bytes(bytes)
}
fn elapsed_localized(lang: crate::i18n::Language, ns: u64) -> String {
    if ns >= 1_000_000_000 {
        if lang.is_en() {
            format!("{:.2} s", ns as f64 / 1e9)
        } else {
            format!("{:.2} 秒", ns as f64 / 1e9)
        }
    } else if ns >= 1_000_000 {
        format!("{:.2} ms", ns as f64 / 1e6)
    } else if ns >= 1000 {
        format!("{:.1} µs", ns as f64 / 1000.)
    } else {
        format!("{ns} ns")
    }
}
fn tag(kind: Kind) -> &'static str {
    match kind {
        Kind::Icmp => "ICMP",
        Kind::Arp | Kind::ChangedMac => "ARP",
        Kind::Handshake | Kind::Reset | Kind::Retransmit | Kind::Window => "TCP",
        Kind::Dns => "DNS",
        Kind::Http => "HTTP",
        Kind::Tls => "TLS",
        Kind::Other => "协议",
        Kind::Checksum => "校验和",
        Kind::Truncated | Kind::Malformed => "采集",
    }
}
fn tag_localized(lang: crate::i18n::Language, kind: Kind) -> &'static str {
    match kind {
        Kind::Other => crate::i18n::t(lang, "Protocol", "协议"),
        Kind::Checksum => crate::i18n::t(lang, "Checksum", "校验和"),
        Kind::Truncated | Kind::Malformed => crate::i18n::t(lang, "Capture", "采集"),
        _ => tag(kind),
    }
}
pub(super) fn draw(
    ui: &mut Ui,
    state: &State,
    view: View,
    generation: u64,
    has_selection: bool,
    selected: Option<u64>,
    latest_through: u64,
) -> (Option<Action>, Option<Rect>) {
    let lang = crate::i18n::current(ui.ctx());
    let mut action = None;
    let Some((key, page)) = state.displayed(view) else {
        theme::surfaces::empty_state(
            ui,
            crate::i18n::t(lang, "Loading selected range…", "正在读取选定时段…"),
            None,
        );
        return (None, None);
    };
    let c = &page.coverage;
    let complete = key.scope.through_id == c.checked;
    let scope = &key.scope;
    let label = if state.whole {
        crate::i18n::t(lang, "Full Capture", "整段录制")
    } else if key.selection {
        crate::i18n::t(lang, "Selection", "当前选区")
    } else {
        crate::i18n::t(lang, "Current Window", "当前视窗")
    };
    let range = format!(
        "{} – {}",
        stamp(scope.start_ns),
        stamp(scope.end_ns.saturating_sub(1))
    );
    let pages = page.total().div_ceil(PAGE as u64).max(1);
    let live = key.live && !key.selection;
    ui.horizontal(|ui| {
        theme::controls::compact_row(ui);
        ui.spacing_mut().item_spacing.x = theme::CONTROL_GAP;
        crate::theme::controls::combo("diagnostic-range")
            .width(142.)
            .truncate()
            .selected_text(label)
            .show_ui(ui, |ui| {
                for (wide, name) in [
                    (
                        false,
                        if has_selection {
                            crate::i18n::t(lang, "Selection", "当前选区")
                        } else {
                            crate::i18n::t(lang, "Current Window", "当前视窗")
                        },
                    ),
                    (true, crate::i18n::t(lang, "Full Capture", "整段录制")),
                ] {
                    if ui.selectable_label(wide == state.whole, name).clicked()
                        && wide != state.whole
                    {
                        action = Some(Action::All);
                    }
                }
            });
        if ui.available_width() > 590. {
            ui.label(
                RichText::new(&range)
                    .font(theme::numeric(12.0))
                    .color(theme::MUTED),
            );
        }
        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = theme::DENSE_GAP;
            if ui
                .add_enabled(
                    complete && u64::from(view.page) + 1 < pages,
                    theme::compact_button(crate::i18n::t(lang, "Next", "下一页")),
                )
                .clicked()
            {
                action = Some(Action::Page(view.page + 1))
            }
            ui.add_sized(
                [70., theme::COMPACT_HEIGHT],
                egui::Label::new(
                    RichText::new(format!("{} / {pages}", view.page + 1))
                        .font(theme::numeric(12.0))
                        .color(theme::MUTED),
                )
                .halign(Align::Center)
                .truncate(),
            );
            if ui
                .add_enabled(
                    view.page > 0,
                    theme::compact_button(crate::i18n::t(lang, "Prev", "上一页")),
                )
                .clicked()
            {
                action = Some(Action::Page(view.page - 1))
            }
            if live && ui.available_width() > 84. {
                if ui
                    .add(theme::compact_button(if state.frozen {
                        crate::i18n::t(lang, "Resume", "继续更新")
                    } else {
                        crate::i18n::t(lang, "Freeze", "固定结果")
                    }))
                    .clicked()
                {
                    action = Some(Action::Freeze)
                }
            }
            if (live || state.frozen)
                && ui.available_width() > 66.
                && ui
                    .add(theme::compact_button(crate::i18n::t(lang, "Refresh", "刷新")))
                    .clicked()
            {
                action = Some(Action::Refresh)
            }
        });
    });
    ui.add_space(2.);
    let status = if !complete {
        let pct = (100. * c.checked as f64 / scope.through_id as f64).min(99.);
        if lang.is_en() {
            format!("Scanning {pct:.0}% · ")
        } else {
            format!("扫描中 {pct:.0}% · ")
        }
    } else if state.show_updating(ui.ctx()) {
        crate::i18n::t(lang, "Updating · ", "更新中 · ").into()
    } else {
        String::new()
    };
    let unit = match view.tab {
        Tab::Flows => crate::i18n::t(lang, " flows", " 组双向通信"),
        Tab::Exchanges => crate::i18n::t(lang, " exchanges", " 条协议记录"),
        Tab::Notices => crate::i18n::t(lang, " anomalies", " 条诊断记录"),
    };
    let primary = if lang.is_en() {
        format!(
            "{status}{} frames  ·  {}{unit}",
            theme::grouped_u64(c.matched),
            theme::grouped_u64(page.total())
        )
    } else {
        format!(
            "{status}{} 帧  ·  {}{unit}",
            theme::grouped_u64(c.matched),
            theme::grouped_u64(page.total())
        )
    };
    let more = if lang.is_en() {
        match view.tab {
            Tab::Flows => format!(
                "{} transport frames  ·  {} handshakes  ·  {} resets",
                theme::grouped_u64(c.transport),
                c.tcp_handshakes,
                c.resets
            ),
            Tab::Exchanges if c.dns_pairs > 0 => format!(
                "{} DNS pairs  ·  avg {}  ·  {} TCP handshakes",
                c.dns_pairs,
                elapsed_localized(lang, c.dns_total_ns / c.dns_pairs),
                c.tcp_handshakes
            ),
            Tab::Exchanges => format!("{} TCP handshakes", c.tcp_handshakes),
            Tab::Notices => format!(
                "{} truncated  ·  {} retransmissions  ·  {} / {} checksum mismatches{}",
                c.truncated,
                c.possible_repeats,
                c.checksum_mismatch,
                c.checksum_checked,
                if c.checksum_mismatch > 16 {
                    " (showing first 16)"
                } else {
                    ""
                }
            ),
        }
    } else {
        match view.tab {
            Tab::Flows => format!(
                "{} 帧有完整传输层  ·  {} 次握手  ·  {} 次重置",
                theme::grouped_u64(c.transport),
                c.tcp_handshakes,
                c.resets
            ),
            Tab::Exchanges if c.dns_pairs > 0 => format!(
                "{} 次 DNS 配对  ·  平均 {}  ·  {} 次 TCP 握手",
                c.dns_pairs,
                elapsed_localized(lang, c.dns_total_ns / c.dns_pairs),
                c.tcp_handshakes
            ),
            Tab::Exchanges => format!("{} 次 TCP 握手", c.tcp_handshakes),
            Tab::Notices => format!(
                "{} 帧截断  ·  {} 次疑似重传  ·  {} / {} 帧校验不符{}",
                c.truncated,
                c.possible_repeats,
                c.checksum_mismatch,
                c.checksum_checked,
                if c.checksum_mismatch > 16 {
                    "，列出前 16 条"
                } else {
                    ""
                }
            ),
        }
    };
    let mut limits = vec![];
    if c.limited_state > 0 {
        limits.push(if lang.is_en() {
            format!("{} untracked", c.limited_state)
        } else {
            format!("{} 次关联未跟踪", c.limited_state)
        });
    }
    if c.skipped > 0 {
        limits.push(if lang.is_en() {
            format!("{} frames missing bytes", c.skipped)
        } else {
            format!("{} 帧无原始字节", c.skipped)
        });
    }
    if c.withheld > 0 {
        limits.push(if lang.is_en() {
            format!("{} counted only", c.withheld)
        } else {
            format!("{} 条仅计数", c.withheld)
        });
    }
    let note = if limits.is_empty() {
        more
    } else {
        format!("{}  ·  {}", limits.join(" · "), more)
    };
    let color = if limits.is_empty() {
        theme::MUTED
    } else {
        theme::ALERT
    };
    let (head, r) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 26.), Sense::hover());
    let caption = format!("{primary}     {note}");
    let mut caption_rect = head;
    if (state.hover_frozen || state.frozen) && head.width() > 360.0 {
        let pending_frames = latest_through.saturating_sub(scope.through_id);
        let pill_text = if state.hover_frozen {
            if pending_frames > 0 {
                if lang.is_en() {
                    format!("Hover Paused · +{}", theme::grouped_u64(pending_frames))
                } else {
                    format!("悬停定格 · +{} 帧", theme::grouped_u64(pending_frames))
                }
            } else {
                crate::i18n::t(lang, "Hover Paused", "悬停定格").to_owned()
            }
        } else if pending_frames > 0 {
            if lang.is_en() {
                format!("Frozen · +{}", theme::grouped_u64(pending_frames))
            } else {
                format!("已固定 · +{} 帧", theme::grouped_u64(pending_frames))
            }
        } else {
            crate::i18n::t(lang, "Frozen", "已固定").to_owned()
        };
        let (fill, stroke_color, text_color) = if state.hover_frozen {
            (theme::BANNER_BG, theme::BANNER_BORDER, theme::ACCENT_STRONG)
        } else {
            (theme::PAPER, theme::HAIRLINE, theme::MUTED)
        };
        let galley = ui
            .painter()
            .layout_job(inspector_ui::tabular_text_job(&pill_text, 11.0, text_color));
        let pill_w = (galley.size().x + 16.0).min(head.width() * 0.42);
        let pill_h = 20.0_f32;
        let pill_rect = Rect::from_min_max(
            egui::pos2(head.right() - pill_w, head.center().y - pill_h * 0.5),
            egui::pos2(head.right(), head.center().y + pill_h * 0.5),
        );
        ui.painter().rect_filled(pill_rect, 10.0, fill);
        ui.painter().rect_stroke(
            pill_rect,
            10.0,
            egui::Stroke::new(1.0_f32, stroke_color),
            egui::StrokeKind::Inside,
        );
        let text_pos = egui::pos2(
            (pill_rect.center().x - galley.size().x * 0.5).max(pill_rect.left() + 6.0),
            pill_rect.center().y - galley.size().y * 0.5,
        );
        ui.painter()
            .with_clip_rect(
                pill_rect
                    .shrink2(egui::vec2(4.0, 0.0))
                    .intersect(ui.clip_rect()),
            )
            .galley(text_pos, galley, text_color);
        caption_rect.max.x = (pill_rect.left() - 10.0).max(caption_rect.left());
    }
    if caption_rect.width() > 0.0 {
        let mut job = inspector_ui::tabular_text_job(&caption, 12.0, color);
        job.wrap.max_width = caption_rect.width();
        job.wrap.max_rows = 1;
        let galley = ui.painter().layout_job(job);
        let pos = egui::pos2(
            caption_rect.left(),
            caption_rect.center().y - galley.size().y * 0.5,
        );
        ui.painter()
            .with_clip_rect(caption_rect.intersect(ui.clip_rect()))
            .galley(pos, galley, color);
    }
    ui.painter().hline(
        head.x_range(),
        head.bottom() - 0.5,
        egui::Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
    );
    let help = match view.tab {
        Tab::Flows => crate::i18n::t(
            lang,
            "Grouped by interface, VLAN, transport protocol, and endpoint pair. Reused ports may share a row.",
            "按接口、VLAN、传输协议和两端地址端口分组。端口复用时，一行可能包含多次通信。",
        ),
        Tab::Exchanges => crate::i18n::t(
            lang,
            "Click a frame number to inspect raw packets. Latencies are computed from matched pairs only.",
            "点击帧号查看原始记录。时间差只来自已匹配的帧。",
        ),
        Tab::Notices => crate::i18n::t(
            lang,
            "Checksum offloading, duplicate capture, or snaplen truncation may affect diagnostics.",
            "校验和卸载、重复采集或截断都可能影响判断。",
        ),
    };
    r.on_hover_text(if lang.is_en() {
        format!("{range} · Captured through #{}\n{caption}\n{help}", scope.through_id)
    } else {
        format!("{range} · 录制至 #{}\n{caption}\n{help}", scope.through_id)
    });
    let count = page.flows.len() + page.events.len();
    if count == 0 {
        let message = if !complete {
            crate::i18n::t(lang, "Scanning matching records…", "正在查找匹配记录…")
        } else if c.matched == 0 {
            crate::i18n::t(lang, "No matching packets in this range", "这个时段没有匹配报文")
        } else {
            match view.tab {
                Tab::Flows => crate::i18n::t(
                    lang,
                    "No TCP or UDP flows with identifiable endpoints and ports",
                    "没有能确认双方地址和端口的 TCP 或 UDP 报文",
                ),
                Tab::Exchanges => crate::i18n::t(
                    lang,
                    "No recognized protocol exchanges in this range",
                    "这个时段没有可识别的协议交互",
                ),
                Tab::Notices => crate::i18n::t(
                    lang,
                    "No anomalies detected in examined packets",
                    "在已检查的报文中未发现异常",
                ),
            }
        };
        theme::surfaces::empty_state(ui, message, None);
        return (action, None);
    }
    let width = ui.available_width();
    let compact = width < 780.;
    // Use full rows when the panel first opens. Free scrolling remains
    // pixel-precise; only the initial row pitch is quantized.
    let base = if compact { 62. } else { 54. };
    let available = ui.available_height();
    let visible = (available / base).floor().max(1.);
    let h = (available / visible).clamp(base, base + 8.);
    let list_rect = ui
        .scope(|ui| {
            ui.spacing_mut().item_spacing.y = 0.;
            egui::ScrollArea::vertical()
                .id_salt(("pa-review", generation, view.tab as usize, view.page))
                .auto_shrink([false, false])
                .show_rows(ui, h, count, |ui, rows| {
                    for row in rows {
                        if let Some(flow) = page.flows.get(row) {
                            if let Some(next) = flow_row(ui, flow, selected, h, compact) {
                                action = Some(next)
                            }
                        } else if let Some(event) = page.events.get(row) {
                            if let Some(next) = event_row(ui, event, selected, h, compact) {
                                action = Some(next)
                            }
                        }
                    }
                })
                .inner_rect
        })
        .inner;
    (action, Some(list_rect))
}

fn background(ui: &mut Ui, height: f32, active: bool) -> Rect {
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), height), Sense::hover());
    let popup_open = ui
        .ctx()
        .memory(|m| m.any_popup_open() || m.top_modal_layer().is_some());
    let hovered = !active
        && !popup_open
        && ui.is_enabled()
        && (response.hovered() || (ui.ui_contains_pointer() && ui.rect_contains_pointer(rect)));
    let painter = ui.painter();
    if active || hovered {
        let row = rect.shrink2(egui::vec2(2., 1.));
        painter.rect_filled(row, 6.0, if active { theme::SELECTION } else { theme::ROLL_OVER });
        if active {
            let accent = Rect::from_min_max(
                egui::pos2(row.left(), row.top() + 5.0),
                egui::pos2(row.left() + 3.0, row.bottom() - 5.0),
            );
            painter.rect_filled(accent, 1.5, theme::ACCENT);
        }
    } else {
        painter.rect_filled(rect, 0., theme::CANVAS);
        let inset = 10.0_f32.min(rect.width() * 0.25);
        painter.hline(
            (rect.left() + inset)..=(rect.right() - inset),
            rect.bottom() - 0.5,
            egui::Stroke::new(1_f32, theme::SUBTLE_BORDER),
        );
    }
    rect.shrink2(egui::vec2(10., 3.))
}
fn slice(rect: Rect, l: f32, r: f32) -> Rect {
    Rect::from_min_max(
        egui::pos2(l, rect.top()),
        egui::pos2(r.max(l), rect.bottom()),
    )
}
fn pair(ui: &mut Ui, rect: Rect, label: &str, bottom: &str, align: Align) {
    let top_font = if align == Align::Max {
        theme::numeric(12.5)
    } else {
        FontId::proportional(13.0)
    };
    let lines = [
        (
            rect.top() + 2.,
            rect.center().y + 1.,
            label,
            top_font,
            theme::INK,
        ),
        (
            rect.center().y + 1.,
            rect.bottom() - 1.,
            bottom,
            FontId::proportional(11.5),
            theme::MUTED,
        ),
    ];
    for (top, base, s, font, col) in lines {
        theme::line(
            ui.painter(),
            Rect::from_min_max(egui::pos2(rect.left(), top), egui::pos2(rect.right(), base)),
            s,
            font,
            col,
            align,
        )
    }
}
fn badge(ui: &Ui, rect: Rect, color_key: &str, s: &str) {
    let c = protocol_color(color_key);
    let painter = ui.painter();
    let font = FontId::proportional(11.0);
    let galley = painter.layout_no_wrap(s.to_owned(), font.clone(), c);
    let pill_w = (galley.size().x + 12.0).min((rect.width() - 4.0).max(16.0));
    let pill_h = 19.0_f32.min((rect.height() - 4.0).max(14.0));
    let pill = Rect::from_min_size(
        egui::pos2(rect.left(), rect.center().y - pill_h * 0.5),
        egui::vec2(pill_w, pill_h),
    );
    painter.rect(
        pill,
        5.0,
        theme::protocol_pill_fill(c, false),
        egui::Stroke::new(0.75_f32, theme::with_alpha(c, 52)),
        egui::StrokeKind::Inside,
    );
    theme::line(
        painter,
        pill.shrink2(egui::vec2(4.0, 0.0)),
        s,
        font,
        c,
        Align::Center,
    );
}
fn describe(ui: &Ui, r: &egui::Response, name: &str) {
    r.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), name));
    if r.has_focus() {
        ui.painter().rect_stroke(
            r.rect.shrink(1.),
            5.,
            egui::Stroke::new(1.5_f32, theme::ACCENT_STRONG),
            egui::StrokeKind::Inside,
        );
        if r.gained_focus() {
            r.scroll_to_me(None);
        }
    }
}
fn evidence(
    ui: &mut Ui,
    rect: Rect,
    frames: &[u64],
    selected: Option<u64>,
    labels: &[&str],
) -> Option<Action> {
    if frames.is_empty() {
        return None;
    }
    let lang = crate::i18n::current(ui.ctx());
    let mut action = None;
    let cell = rect.width() / frames.len() as f32;
    for (slot, &frame) in frames.iter().enumerate() {
        let x = rect.left() + cell * slot as f32;
        let item = slice(rect, x + 2., x + cell - 2.).shrink2(egui::vec2(0., 1.));
        let r = ui.interact(
            item,
            ui.next_auto_id().with(("review-frame", frame, slot)),
            Sense::click(),
        );
        ui.skip_ahead_auto_ids(1);
        let title = labels
            .get(slot)
            .copied()
            .unwrap_or(crate::i18n::t(lang, "Frame", "原始帧"));
        let s = format!("#{frame}");
        let is_selected = selected == Some(frame);
        let (chip_fill, chip_stroke) = if is_selected {
            (
                theme::SELECTION,
                egui::Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 85)),
            )
        } else if r.hovered() {
            (
                theme::ROLL_OVER,
                egui::Stroke::new(1.0_f32, theme::HAIRLINE),
            )
        } else {
            (
                theme::PAPER,
                egui::Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
            )
        };
        ui.painter()
            .rect(item, 6.0, chip_fill, chip_stroke, egui::StrokeKind::Inside);
        let access_name = if lang.is_en() {
            format!("Open {title}, frame #{frame}")
        } else {
            format!("打开{title}，第 {frame} 帧")
        };
        describe(ui, &r, &access_name);
        let mut top = item;
        top.max.y = item.center().y;
        let mut bottom = item;
        bottom.min.y = item.center().y;
        theme::line(
            ui.painter(),
            top,
            title,
            FontId::proportional(11.0),
            theme::MUTED,
            Align::Center,
        );
        theme::line(
            ui.painter(),
            bottom,
            &s,
            theme::numeric(12.5),
            theme::ACCENT_STRONG,
            Align::Center,
        );
        let hover_text = if lang.is_en() {
            format!("Inspect {title} {s}")
        } else {
            format!("查看{title} {s}")
        };
        if r.on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(hover_text)
            .clicked()
        {
            action = Some(Action::Find(frame))
        }
    }
    action
}
fn flow_row(ui: &mut Ui, f: &Flow, selected: Option<u64>, h: f32, compact: bool) -> Option<Action> {
    let lang = crate::i18n::current(ui.ctx());
    let mut frames = vec![f.first];
    if f.last != f.first {
        frames.push(f.last)
    }
    let rect = background(ui, h, selected.is_some_and(|n| frames.contains(&n)));
    let key = f.key;
    let area = slice(rect, rect.left(), rect.left() + 64.);
    badge(ui, area, key.protocol.label(), key.protocol.label());
    let short = rect.width() < 600.;
    let right = slice(
        rect,
        rect.right()
            - if short {
                134.
            } else if compact {
                155.
            } else {
                188.
            },
        rect.right(),
    );
    let size = slice(
        rect,
        right.left() - if compact { 106. } else { 154. },
        right.left() - 8.,
    );
    let inline = !compact && rect.width() >= 890. && key.a != key.b;
    let bar_width = if inline {
        (rect.width() * 0.128).clamp(115., 188.)
    } else {
        0.
    };
    let body = slice(rect, area.right(), size.left() - 10. - bar_width);
    if inline {
        let band = slice(rect, body.right() + 12., size.left() - 12.);
        let span = f.volume().max(1) as f64;
        let y = band.center().y;
        let paint = ui.painter();
        let stroke = egui::Stroke::new(3.0_f32, theme::ACCENT);
        let half = band.width() * 0.5 - 3.0;
        let middle = band.center().x;
        paint.hline(
            band.x_range(),
            y,
            egui::Stroke::new(1_f32, theme::SUBTLE_BORDER),
        );
        let b = half * (f.bytes[1] as f64 / span) as f32;
        let a = half * (f.bytes[0] as f64 / span) as f32;
        if b > 0.0 {
            paint.hline(
                (middle - 2. - b)..=(middle - 2.),
                y,
                egui::Stroke::new(3_f32, theme::MUTED),
            );
        }
        if a > 0.0 {
            paint.hline((middle + 2.)..=(middle + 2. + a), y, stroke);
        }
        paint.vline(
            middle,
            (y - 4.)..=(y + 4.),
            egui::Stroke::new(1_f32, theme::MUTED),
        );
        let bar_paint = paint.with_clip_rect(band.intersect(ui.clip_rect()));
        bar_paint.text(
            egui::pos2(middle, y - 6.),
            egui::Align2::CENTER_BOTTOM,
            format!("→ {}", amount(f.bytes[0])),
            theme::numeric(11.5),
            theme::ACCENT,
        );
        bar_paint.text(
            egui::pos2(middle, y + 6.),
            egui::Align2::CENTER_TOP,
            format!("← {}", amount(f.bytes[1])),
            theme::numeric(11.5),
            theme::MUTED,
        );
    }
    let mut notes = vec![];
    if f.multiple_names {
        notes.push(crate::i18n::t(lang, "Multiple hosts", "多个主机名").into())
    } else if !f.name.is_empty() {
        notes.push(f.name.clone())
    }
    if f.handshakes > 1 {
        notes.push(if lang.is_en() {
            format!("{} handshakes", f.handshakes)
        } else {
            format!("{} 次握手", f.handshakes)
        })
    }
    if let Some(n) = f.handshake_ns {
        notes.push(if lang.is_en() {
            format!("Handshake {}", elapsed_localized(lang, n))
        } else {
            format!("握手 {}", elapsed_localized(lang, n))
        })
    } else if f.handshake.is_some() {
        notes.push(crate::i18n::t(lang, "Handshake seen", "已见握手").into())
    }
    if f.repeats > 0 {
        notes.push(if lang.is_en() {
            format!("retrans {}", f.repeats)
        } else {
            format!("疑似重传 {}", f.repeats)
        })
    }
    if f.resets > 0 {
        notes.push(if lang.is_en() {
            format!("RST {}", f.resets)
        } else {
            format!("重置 {}", f.resets)
        })
    }
    if f.zero_window > 0 {
        notes.push(if lang.is_en() {
            format!("zero-win {}", f.zero_window)
        } else {
            format!("零窗口 {}", f.zero_window)
        })
    }
    let title = format!("{}   ↔   {}", key.a, key.b);
    let direction = if key.a == key.b {
        format!(
            "{}  {}",
            crate::i18n::t(lang, "Same endpoint", "同端点"),
            amount(f.volume())
        )
    } else {
        format!("→ {}   ← {}", amount(f.bytes[0]), amount(f.bytes[1]))
    };
    if !inline {
        notes.insert(0, direction.clone())
    }
    if let Some(vlan) = key.vlan.filter(|v| !v.is_empty()) {
        notes.insert(0, format!("VLAN {vlan}"))
    }
    if notes.is_empty() {
        notes.push(if lang.is_en() {
            format!("{} frames →     {} frames ←", f.packets[0], f.packets[1])
        } else {
            format!("{} 帧  →     {} 帧  ←", f.packets[0], f.packets[1])
        });
    }
    let summary = notes.join("    ");
    pair(ui, body, &title, &summary, Align::Min);
    let frame_count = if lang.is_en() {
        format!("{} frames", theme::grouped_u64(f.frames()))
    } else {
        format!("{} 帧", theme::grouped_u64(f.frames()))
    };
    pair(ui, size, &amount(f.volume()), &frame_count, Align::Max);
    let r = ui.interact(
        slice(rect, rect.left(), right.left()),
        ui.next_auto_id().with(("review-flow", f.first)),
        Sense::click(),
    );
    ui.skip_ahead_auto_ids(1);
    let flow_access = if lang.is_en() {
        format!("Filter bidirectional packets, {title}")
    } else {
        format!("筛选双向报文，{title}")
    };
    describe(ui, &r, &flow_access);
    let flow_hover = if lang.is_en() {
        format!(
            "{title}  ·  Interface {}\n{summary}\nView bidirectional packets",
            key.interface
        )
    } else {
        format!(
            "{title}  ·  接口 {}\n{summary}\n查看双向报文",
            key.interface
        )
    };
    let r = r
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(flow_hover);
    let mut action = r.clicked().then_some(Action::Filter(key));
    r.context_menu(|ui| {
        if ui
            .add(theme::controls::menu_item(crate::i18n::t(
                lang,
                "View Bidirectional",
                "查看双向报文",
            )))
            .clicked()
        {
            action = Some(Action::Filter(key));
            ui.close_menu()
        }
        if ui
            .add(theme::controls::menu_item(crate::i18n::t(
                lang,
                "Pin Track",
                "固定为轨道",
            )))
            .clicked()
        {
            action = Some(Action::Pin(key));
            ui.close_menu()
        }
    });

    let frame_labels: &[&str] = if f.first == f.last {
        if lang.is_en() {
            &["Frame"]
        } else {
            &["原始帧"]
        }
    } else if lang.is_en() {
        &["First", "Last"]
    } else {
        &["首帧", "末帧"]
    };
    evidence(ui, right, &frames, selected, frame_labels).or(action)
}
fn event_row(
    ui: &mut Ui,
    e: &Event,
    selected: Option<u64>,
    h: f32,
    compact: bool,
) -> Option<Action> {
    let lang = crate::i18n::current(ui.ctx());
    let rect = background(ui, h, selected.is_some_and(|n| e.frames.contains(&n)));
    let area = slice(
        rect,
        rect.left(),
        rect.left() + if compact { 68. } else { 82. },
    );
    badge(ui, area, tag(e.kind), tag_localized(lang, e.kind));
    let width = (if compact { 231.0_f32 } else { 292. }).min(rect.width() * 0.48);
    let right = slice(rect, rect.right() - width, rect.right());
    let body = slice(rect, area.right(), right.left() - 8.);
    let duration = e.elapsed_ns.map(|ns| elapsed_localized(lang, ns));
    let time = if body.width() > 250. { 102. } else { 0. };
    let headline = e
        .summary
        .strip_prefix(tag(e.kind))
        .or_else(|| e.summary.strip_prefix(tag_localized(lang, e.kind)))
        .and_then(|s| s.strip_prefix(" · "))
        .unwrap_or(&e.summary);
    let timing = match e.kind {
        Kind::Handshake => crate::i18n::t(lang, "Handshake", "握手耗时"),
        Kind::Http => crate::i18n::t(lang, "Req → Resp", "请求至响应"),
        Kind::Dns | Kind::Icmp | Kind::Arp => crate::i18n::t(lang, "Req → Reply", "请求至应答"),
        _ => crate::i18n::t(lang, "Interval", "相隔"),
    };
    let note = if time == 0. && duration.is_some() {
        format!(
            "{} {}  ·  {}",
            timing,
            duration.as_deref().unwrap_or_default(),
            e.note
        )
    } else {
        e.note.clone()
    };
    pair(
        ui,
        slice(body, body.left(), body.right() - time),
        headline,
        &note,
        Align::Min,
    );
    if let Some(t) = &duration {
        if time > 0. {
            pair(
                ui,
                slice(body, body.right() - time, body.right() - 8.),
                t,
                timing,
                Align::Max,
            )
        }
    }
    let first_frame = e.frames.first().copied();
    let hover = ui.interact(
        slice(rect, rect.left(), right.left()),
        ui.next_auto_id().with(("review-event", first_frame)),
        if first_frame.is_some() {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    ui.skip_ahead_auto_ids(1);
    if let Some(frame) = first_frame {
        let access_name = if lang.is_en() {
            format!("Open {}, frame #{frame}", e.summary)
        } else {
            format!("打开{}，第 {frame} 帧", e.summary)
        };
        describe(ui, &hover, &access_name);
    }
    let hover = if first_frame.is_some() {
        hover.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        hover
    };
    let first = hover
        .on_hover_text(format!(
            "{}\n{}  {}",
            e.summary,
            e.note,
            duration.unwrap_or_default()
        ))
        .clicked()
        .then_some(first_frame)
        .flatten()
        .map(Action::Find);
    let labels: &[&str] = match (e.kind, e.frames.len()) {
        (Kind::Handshake, 3) => &["SYN", "SYN-ACK", "ACK"],
        (Kind::Dns | Kind::Http | Kind::Arp | Kind::Icmp, 2) => {
            if lang.is_en() {
                &["Req", "Resp"]
            } else {
                &["请求", "应答"]
            }
        }
        (Kind::Retransmit | Kind::ChangedMac, 2) => {
            if lang.is_en() {
                &["Prev", "Curr"]
            } else {
                &["此前", "本次"]
            }
        }
        _ => {
            if lang.is_en() {
                &["Frame"]
            } else {
                &["原始帧"]
            }
        }
    };
    evidence(ui, right, &e.frames, selected, labels).or(first)
}
