//! Paged sessions expose an exact protocol distribution. For other fields
//! use typed rules directly; never infer a histogram from the visible page.
use super::{facet_panel, Action, Field, Model, OptionRow};
use crate::{
    packet_filter_ui::{self, Field as Key},
    source::{
        packet_filter::{FilterCondition, FilterPredicate, FilterRelation},
        Address, AddressDirection, AddressMatcher,
    },
    theme,
};
use eframe::egui::{self, Align, FontId, RichText, Sense, Stroke, Ui, Vec2};
use protocol_analyzer_core::PacketDirection;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
enum Section {
    #[default]
    Protocol,
    Addresses,
    Ports,
    Processes,
    Length,
    Direction,
}

const SECTIONS: &[(Section, &str, &[Field])] = &[
    (Section::Protocol, "协议", &[Field::Protocol]),
    (
        Section::Addresses,
        "地址",
        &[
            Field::SourceAddress,
            Field::DestinationAddress,
            Field::SourceMac,
            Field::DestinationMac,
        ],
    ),
    (
        Section::Ports,
        "端口",
        &[Field::SourcePort, Field::DestinationPort],
    ),
    (
        Section::Processes,
        "应用",
        &[Field::ProcessName, Field::ProcessId],
    ),
    (Section::Length, "帧长", &[Field::Length]),
    (Section::Direction, "方向", &[Field::Direction]),
];

#[derive(Default)]
pub(super) struct State {
    tab: usize,
    drafts: [Draft; 6],
}
impl State {
    pub fn page(&self) -> usize {
        self.tab
    }

    pub(super) fn needs_analytics(&self) -> bool {
        matches!(
            SECTIONS.get(self.tab).map(|s| s.0),
            Some(Section::Addresses | Section::Processes | Section::Ports)
        )
    }
}

#[derive(Default)]
struct Draft {
    field: usize,
    input: String,
    exclude: bool,
    error: Option<String>,
}

fn section_label(lang: crate::i18n::Language, section: Section) -> &'static str {
    match section {
        Section::Protocol => crate::i18n::t(lang, "Protocol", "协议"),
        Section::Addresses => crate::i18n::t(lang, "Address", "地址"),
        Section::Ports => crate::i18n::t(lang, "Port", "端口"),
        Section::Processes => crate::i18n::t(lang, "Application", "应用"),
        Section::Length => crate::i18n::t(lang, "Length", "帧长"),
        Section::Direction => crate::i18n::t(lang, "Direction", "方向"),
    }
}

pub(super) fn navigation(ui: &mut Ui, state: &mut State, model: &Model) {
    let lang = crate::i18n::current(ui.ctx());
    let items: Vec<_> = SECTIONS
        .iter()
        .enumerate()
        .map(|(i, &(section, _, fields))| {
            (
                section_label(lang, section),
                super::has_any(model, fields),
                i,
            )
        })
        .collect();
    if let Some(next) = facet_panel::choices(ui, &items, state.tab) {
        state.tab = next;
    }
}

pub(super) fn contents(ui: &mut Ui, state: &mut State, model: &Model, actions: &mut Vec<Action>) {
    let lang = crate::i18n::current(ui.ctx());
    let section = SECTIONS[state.tab].0;
    if section == Section::Protocol {
        protocol_options(ui, model, actions);
        return;
    }
    let draft = &mut state.drafts[state.tab];
    let (keys, hint): (&[Key], &str) = match section {
        Section::Addresses => (
            &[
                Key::EitherAddress,
                Key::SourceAddress,
                Key::DestinationAddress,
            ],
            crate::i18n::t(lang, "IP, CIDR, or MAC", "IP、网段或 MAC"),
        ),
        Section::Ports => (
            &[Key::EitherPort, Key::SourcePort, Key::DestinationPort],
            crate::i18n::t(lang, "443 or 8000–8080", "443 或 8000–8080"),
        ),
        Section::Processes => (
            &[Key::App, Key::Pid],
            if draft.field == 0 {
                crate::i18n::t(lang, "Process name", "进程名称")
            } else {
                crate::i18n::t(lang, "Process ID", "进程 ID")
            },
        ),
        Section::Length => (
            &[Key::CapturedLength],
            crate::i18n::t(lang, "Bytes or range", "字节数或范围"),
        ),
        Section::Direction => (
            &[Key::Direction],
            crate::i18n::t(lang, "Inbound or Outbound", "入站或出站"),
        ),
        Section::Protocol => unreachable!(),
    };
    let wrap = ui.available_width() < 420.;
    let mut submit = false;
    let draw_picker = |ui: &mut Ui, draft: &mut Draft| {
        if keys.len() == 1 {
            ui.label(
                RichText::new(keys[0].label_localized(lang))
                    .size(theme::CAPTION_TEXT_SIZE)
                    .color(theme::MUTED),
            );
        } else {
            let mut choice = draft.field;
            ui.scope(|ui| {
                apply_inline_control_style(ui);
                crate::theme::controls::combo(("field", section))
                    .selected_text(
                        RichText::new(keys[choice].label_localized(lang))
                            .size(theme::CAPTION_TEXT_SIZE)
                            .color(theme::INK),
                    )
                    .width(124.)
                    .truncate()
                    .show_ui(ui, |ui| {
                        theme::controls::compact_row(ui);
                        for (i, key) in keys.iter().enumerate() {
                            ui.selectable_value(&mut choice, i, key.label_localized(lang));
                        }
                    });
            });
            if draft.field != choice {
                draft.field = choice;
                draft.error = None;
                if section == Section::Processes {
                    draft.input.clear();
                }
            }
        }
    };
    if wrap {
        ui.horizontal(|ui| {
            draw_picker(ui, draft);
            exclude_pill(ui, &mut draft.exclude);
        });
    }
    ui.horizontal(|ui| {
        if !wrap {
            draw_picker(ui, draft);
            exclude_pill(ui, &mut draft.exclude);
        }
        let field = keys[draft.field];
        let w = (ui.available_width() - 66.).clamp(44., 405.);
        if field == Key::Direction {
            ui.scope(|ui| {
                apply_inline_control_style(ui);
                let inbound = crate::i18n::t(lang, "Inbound", "入站");
                let outbound = crate::i18n::t(lang, "Outbound", "出站");
                let shown = match draft.input.as_str() {
                    "入站" | "Inbound" => inbound,
                    "出站" | "Outbound" => outbound,
                    other => other,
                };
                let text = if shown.is_empty() {
                    RichText::new(crate::i18n::t(lang, "Direction", "选择方向"))
                        .size(theme::CAPTION_TEXT_SIZE)
                        .color(theme::MUTED)
                } else {
                    RichText::new(shown)
                        .size(theme::CAPTION_TEXT_SIZE)
                        .color(theme::INK)
                };
                crate::theme::controls::combo("packet-direction")
                    .width(w.min(120.))
                    .selected_text(text)
                    .show_ui(ui, |ui| {
                        theme::controls::compact_row(ui);
                        for s in [inbound, outbound] {
                            ui.selectable_value(&mut draft.input, s.to_string(), s);
                        }
                    });
            });
        } else {
            let response = ui
                .scope(|ui| {
                    apply_inline_control_style(ui);
                    ui.add_sized(
                        [w, theme::COMPACT_HEIGHT],
                        crate::theme::metrics::Size::Compact
                            .field(&mut draft.input)
                            .font(FontId::proportional(theme::CAPTION_TEXT_SIZE))
                            .id_salt(("inline-filter", section))
                            .hint_text(hint),
                    )
                })
                .inner;
            let ime_active = crate::theme::ime_composition_active(ui.ctx(), response.id);
            if ime_active && response.lost_focus() {
                ui.memory_mut(|memory| {
                    if memory.focused().is_none() {
                        memory.request_focus(response.id);
                    }
                });
            }
            if response.changed() {
                draft.error = None;
            }
            if ime_active {
                let _ = ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
            } else {
                if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    draft.error = None;
                }
                submit = response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            }
        }
        let ready = !draft.input.trim().is_empty();
        let add_clicked = ui
            .scope(|ui| {
                let widgets = &mut ui.visuals_mut().widgets;
                if ready {
                    widgets.inactive.weak_bg_fill = theme::SELECTION;
                    widgets.inactive.bg_fill = theme::SELECTION;
                    widgets.inactive.bg_stroke =
                        Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 110));
                    widgets.hovered.weak_bg_fill = theme::with_alpha(theme::ACCENT, 36);
                    widgets.hovered.bg_stroke = Stroke::new(1.0_f32, theme::ACCENT);
                } else {
                    widgets.inactive.weak_bg_fill = theme::PAPER;
                    widgets.inactive.bg_stroke = Stroke::new(1.0_f32, theme::SUBTLE_BORDER);
                }
                let text = RichText::new(crate::i18n::t(lang, "Add", "添加"))
                    .size(theme::CAPTION_TEXT_SIZE)
                    .color(if ready {
                        theme::ACCENT_STRONG
                    } else {
                        theme::MUTED
                    });
                let text = if ready { text.strong() } else { text };
                ui.add_enabled(ready, theme::compact_button(text))
                    .on_hover_text(crate::i18n::t(lang, "Add to active filters", "加入当前筛选条件"))
                    .clicked()
            })
            .inner;
        submit |= add_clicked;
    });
    if submit && !draft.input.trim().is_empty() {
        match packet_filter_ui::quick_condition_localized(
            lang,
            keys[draft.field],
            &draft.input,
            draft.exclude,
        ) {
            Ok(condition) => {
                actions.push(Action::AddCondition(condition));
                draft.input.clear();
                draft.error = None;
            }
            Err(message) => draft.error = Some(message),
        }
    }
    if let Some(error) = &draft.error {
        ui.add_space(2.0);
        egui::Frame::new()
            .fill(theme::ERROR_SURFACE)
            .stroke(Stroke::new(1.0_f32, theme::with_alpha(theme::ERROR, 72)))
            .corner_radius(theme::controls::RADIUS)
            .inner_margin(egui::Margin::symmetric(8, 3))
            .show(ui, |ui| {
                ui.label(
                    RichText::new(error)
                        .size(theme::CAPTION_TEXT_SIZE)
                        .color(theme::ERROR),
                );
            });
    }
    ui.add_space(6.0);
    match section {
        Section::Addresses => address_candidates(ui, model, keys[draft.field], draft, actions),
        Section::Processes => process_candidates(ui, model, draft, actions),
        Section::Ports => port_candidates(ui, model, keys[draft.field], draft, actions),
        Section::Length => length_presets(ui, model, draft, actions),
        Section::Direction => direction_presets(ui, model, draft, actions),
        Section::Protocol => unreachable!(),
    }
}

const MAX_CANDIDATES: usize = 64;
const WELL_KNOWN_PORT_PRESETS: &[u16] = &[443, 80, 53, 5353, 22, 8080, 8443, 7890];
const LENGTH_PRESETS: &[(&str, u32, u32)] = &[
    ("0–63 B", 0, 63),
    ("64–127 B", 64, 127),
    ("128–255 B", 128, 255),
    ("256–511 B", 256, 511),
    ("512–1023 B", 512, 1023),
    ("1024–1517 B", 1024, 1517),
    ("1518+ B", 1518, u32::MAX),
];

#[derive(Clone)]
struct CandidateItem {
    id: String,
    label: String,
    frames: u64,
    frames_text: String,
    metrics_with_bytes: String,
    tooltip: String,
    condition: FilterCondition,
}

impl CandidateItem {
    fn new(
        lang: crate::i18n::Language,
        id: String,
        label: String,
        frames: u64,
        bytes: u64,
        condition: FilterCondition,
    ) -> Self {
        let frames_text = theme::grouped_u64(frames);
        let bytes_text = theme::byte_count(bytes);
        let metrics_with_bytes = format!("{frames_text} · {bytes_text}");
        let tooltip = if lang.is_en() {
            format!("{label}\n{frames_text} frames · {bytes_text}")
        } else {
            format!("{label}\n{frames_text} 帧 · {bytes_text}")
        };
        Self {
            id,
            label,
            frames,
            frames_text,
            metrics_with_bytes,
            tooltip,
            condition,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct CandidateCacheKey {
    section: Section,
    language: crate::i18n::Language,
    field_index: usize,
    exclude: bool,
    analytics_fingerprint: u64,
    raw_input: String,
}

#[derive(Clone)]
struct CachedCandidates {
    key: CandidateCacheKey,
    items: Arc<Vec<CandidateItem>>,
    max_frames: u64,
    measured_width: Option<(u32, bool, bool, f32)>,
    #[cfg(test)]
    builds: u64,
}

fn candidate_cache_id(ui: &Ui, section: Section) -> egui::Id {
    ui.id().with(("indexed-candidates-cache", section))
}

fn endpoints_fingerprint(analytics: &crate::remote::range_view::PagedAnalytics) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    analytics.endpoints.len().hash(&mut hasher);
    for row in &analytics.endpoints {
        row.address.hash(&mut hasher);
        row.frames.hash(&mut hasher);
        row.bytes.hash(&mut hasher);
    }
    hasher.finish()
}

fn processes_fingerprint(analytics: &crate::remote::range_view::PagedAnalytics) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    analytics.processes.len().hash(&mut hasher);
    for row in &analytics.processes {
        row.pid.hash(&mut hasher);
        row.name.hash(&mut hasher);
        row.frames.hash(&mut hasher);
        row.bytes.hash(&mut hasher);
    }
    hasher.finish()
}

fn ports_fingerprint(analytics: &crate::remote::range_view::PagedAnalytics) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    analytics.ports.len().hash(&mut hasher);
    for row in &analytics.ports {
        row.port.hash(&mut hasher);
        row.frames.hash(&mut hasher);
        row.bytes.hash(&mut hasher);
    }
    hasher.finish()
}

fn well_known_port_service(port: u16) -> Option<&'static str> {
    match port {
        20 | 21 => Some("FTP"),
        22 => Some("SSH"),
        23 => Some("Telnet"),
        25 => Some("SMTP"),
        53 => Some("DNS"),
        67 | 68 => Some("DHCP"),
        80 => Some("HTTP"),
        110 => Some("POP3"),
        123 => Some("NTP"),
        143 => Some("IMAP"),
        161 | 162 => Some("SNMP"),
        443 => Some("HTTPS/QUIC"),
        465 | 587 => Some("SMTPS"),
        853 => Some("DoT/DoQ"),
        993 => Some("IMAPS"),
        995 => Some("POP3S"),
        1900 => Some("SSDP"),
        3306 => Some("MySQL"),
        5353 => Some("mDNS"),
        5432 => Some("PostgreSQL"),
        6379 => Some("Redis"),
        7890 => Some("Proxy"),
        8080 => Some("HTTP-Alt"),
        8443 => Some("HTTPS-Alt"),
        _ => None,
    }
}

fn port_candidate_label(port: u16) -> String {
    match well_known_port_service(port) {
        Some(service) => format!("{port} · {service}"),
        None => port.to_string(),
    }
}

fn format_mac(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn facet_match(condition: &FilterCondition) -> Option<(Field, String, Option<String>)> {
    if condition.relation != FilterRelation::Is {
        return None;
    }
    use AddressDirection as D;
    use FilterPredicate as P;
    match &condition.predicate {
        P::Address {
            direction: D::Source,
            matcher: AddressMatcher::Exact(Address::Ip(ip)),
        } => Some((Field::SourceAddress, ip.to_string(), None)),
        P::Address {
            direction: D::Destination,
            matcher: AddressMatcher::Exact(Address::Ip(ip)),
        } => Some((Field::DestinationAddress, ip.to_string(), None)),
        P::Address {
            direction: D::Source,
            matcher: AddressMatcher::Exact(Address::Mac(mac)),
        } => Some((Field::SourceMac, format_mac(mac), None)),
        P::Address {
            direction: D::Destination,
            matcher: AddressMatcher::Exact(Address::Mac(mac)),
        } => Some((Field::DestinationMac, format_mac(mac), None)),
        P::Port {
            direction: D::Source,
            range,
        } if range.start() == range.end() => {
            Some((Field::SourcePort, range.start().to_string(), None))
        }
        P::Port {
            direction: D::Destination,
            range,
        } if range.start() == range.end() => {
            Some((Field::DestinationPort, range.start().to_string(), None))
        }
        P::ProcessName(name) => Some((Field::ProcessName, name.clone(), None)),
        P::ProcessId(pid) => Some((Field::ProcessId, format!("PID {pid}"), None)),
        P::Direction(PacketDirection::Inbound) => {
            Some((Field::Direction, "Inbound".to_owned(), Some("入站".to_owned())))
        }
        P::Direction(PacketDirection::Outbound) => Some((
            Field::Direction,
            "Outbound".to_owned(),
            Some("出站".to_owned()),
        )),
        P::CapturedLength(range) => {
            let (en, zh) = if *range.end() == u32::MAX {
                (
                    format!("{} bytes or more", range.start()),
                    format!("{} 字节及以上", range.start()),
                )
            } else {
                (
                    format!("{}–{} bytes", range.start(), range.end()),
                    format!("{}–{} 字节", range.start(), range.end()),
                )
            };
            Some((Field::Length, en, Some(zh)))
        }
        _ => None,
    }
}

fn active_remove_action(model: &Model, condition: &FilterCondition) -> Option<Action> {
    if let Some((field, primary, alt)) = facet_match(condition) {
        if let Some(row) = model
            .fields
            .get(&field)
            .into_iter()
            .flatten()
            .find(|row| {
                row.selected && (row.label == primary || alt.as_deref() == Some(row.label.as_str()))
            })
        {
            return Some(Action::Toggle(field, row.value.clone()));
        }
    }
    for (group, rows) in model.advanced.groups().enumerate() {
        if rows.len() == 1 || rows.iter().all(|row| row.len() == 1) {
            for (index, existing) in rows.iter().flatten().enumerate() {
                if existing == condition {
                    return Some(Action::RemoveAdvanced(group, Some(index)));
                }
            }
        }
    }
    None
}

fn apply_inline_control_style(ui: &mut Ui) {
    let visuals = ui.visuals_mut();
    let radius = egui::CornerRadius::same(theme::controls::RADIUS);
    visuals.extreme_bg_color = theme::CANVAS;
    visuals.widgets.inactive.weak_bg_fill = theme::CANVAS;
    visuals.widgets.inactive.bg_fill = theme::CANVAS;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, theme::SUBTLE_BORDER);
    visuals.widgets.inactive.corner_radius = radius;
    visuals.widgets.hovered.weak_bg_fill = theme::ROLL_OVER;
    visuals.widgets.hovered.bg_fill = theme::ROLL_OVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, theme::HAIRLINE);
    visuals.widgets.hovered.corner_radius = radius;
    visuals.widgets.active.weak_bg_fill = theme::SELECTION;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, theme::ACCENT);
    visuals.widgets.active.corner_radius = radius;
    visuals.widgets.open.weak_bg_fill = theme::SELECTION;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, theme::ACCENT);
    visuals.widgets.open.corner_radius = radius;
    visuals.selection.stroke = Stroke::new(1.0_f32, theme::ACCENT);
}

fn exclude_pill(ui: &mut Ui, exclude: &mut bool) {
    let active = *exclude;
    let clicked = ui
        .scope(|ui| {
            let widgets = &mut ui.visuals_mut().widgets;
            if active {
                widgets.inactive.weak_bg_fill = theme::ERROR_SURFACE;
                widgets.inactive.bg_fill = theme::ERROR_SURFACE;
                widgets.inactive.bg_stroke =
                    Stroke::new(1.0_f32, theme::with_alpha(theme::ERROR, 110));
                widgets.hovered.weak_bg_fill = theme::ERROR_SURFACE;
                widgets.hovered.bg_stroke = Stroke::new(1.0_f32, theme::ERROR);
                widgets.active.weak_bg_fill = theme::ERROR_SURFACE;
                widgets.active.bg_stroke = Stroke::new(1.0_f32, theme::ERROR);
            } else {
                widgets.inactive.weak_bg_fill = theme::CANVAS;
                widgets.inactive.bg_fill = theme::CANVAS;
                widgets.inactive.bg_stroke = Stroke::new(1.0_f32, theme::SUBTLE_BORDER);
                widgets.hovered.weak_bg_fill = theme::ROLL_OVER;
                widgets.hovered.bg_fill = theme::ROLL_OVER;
                widgets.hovered.bg_stroke = Stroke::new(1.0_f32, theme::HAIRLINE);
                widgets.active.weak_bg_fill = theme::SELECTION;
                widgets.active.bg_stroke = Stroke::new(1.0_f32, theme::ACCENT);
            }
            let lang = crate::i18n::current(ui.ctx());
            let text = RichText::new(crate::i18n::t(lang, "Exclude", "排除"))
                .size(theme::CAPTION_TEXT_SIZE)
                .color(if active { theme::ERROR } else { theme::MUTED });
            let text = if active { text.strong() } else { text };
            ui.add(theme::compact_button(text))
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text(crate::i18n::t(
                    lang,
                    "Toggle include / exclude (!=)",
                    "切换包含 / 排除 (!=)",
                ))
                .clicked()
        })
        .inner;
    if clicked {
        *exclude = !*exclude;
    }
}

fn numeric_font(ui: &Ui, size: f32) -> FontId {
    if ui.fonts(|f| f.families().contains(&theme::numeric_family())) {
        theme::numeric(size)
    } else {
        FontId::proportional(size)
    }
}

fn muted_notice(ui: &mut Ui, text: &str) {
    ui.add_space(2.0);
    ui.label(
        RichText::new(text)
            .size(theme::CAPTION_TEXT_SIZE)
            .color(theme::MUTED),
    );
}

fn show_cached_candidates(
    ui: &mut Ui,
    model: &Model,
    section: Section,
    analytics_fp: u64,
    empty_unfiltered: &str,
    empty_filtered: &str,
    draft: &mut Draft,
    actions: &mut Vec<Action>,
    build: impl FnOnce(&str) -> Vec<CandidateItem>,
) {
    let lang = crate::i18n::current(ui.ctx());
    let cache_id = candidate_cache_id(ui, section);
    let existing = ui.ctx().data(|d| d.get_temp::<CachedCandidates>(cache_id));
    let mut dirty = false;
    let mut cached = match existing {
        Some(entry)
            if entry.key.section == section
                && entry.key.language == lang
                && entry.key.field_index == draft.field
                && entry.key.exclude == draft.exclude
                && entry.key.analytics_fingerprint == analytics_fp
                && entry.key.raw_input == draft.input =>
        {
            entry
        }
        _prior => {
            dirty = true;
            let query = draft.input.trim().to_lowercase();
            let items = build(&query);
            let max_frames = items.iter().map(|item| item.frames).max().unwrap_or(0);
            CachedCandidates {
                key: CandidateCacheKey {
                    section,
                    language: lang,
                    field_index: draft.field,
                    exclude: draft.exclude,
                    analytics_fingerprint: analytics_fp,
                    raw_input: draft.input.clone(),
                },
                items: Arc::new(items),
                max_frames,
                measured_width: None,
                #[cfg(test)]
                builds: _prior.map_or(1, |entry| entry.builds.saturating_add(1)),
            }
        }
    };
    if cached.items.is_empty() {
        if dirty {
            ui.ctx().data_mut(|d| d.insert_temp(cache_id, cached));
        }
        muted_notice(
            ui,
            if draft.input.trim().is_empty() {
                empty_unfiltered
            } else {
                empty_filtered
            },
        );
        return;
    }
    render_candidate_grid(ui, model, &mut cached, &mut dirty, draft, actions);
    if dirty {
        ui.ctx().data_mut(|d| d.insert_temp(cache_id, cached));
    }
}

fn address_candidates(
    ui: &mut Ui,
    model: &Model,
    field: Key,
    draft: &mut Draft,
    actions: &mut Vec<Action>,
) {
    let lang = crate::i18n::current(ui.ctx());
    let Some(analytics) = model.paged_analytics.as_ref() else {
        if model.paged_analytics_pending {
            muted_notice(
                ui,
                crate::i18n::t(lang, "Loading candidate addresses…", "正在统计候选地址…"),
            );
        }
        return;
    };
    let field_index = draft.field;
    let exclude = draft.exclude;
    let analytics_fp = endpoints_fingerprint(analytics);
    show_cached_candidates(
        ui,
        model,
        Section::Addresses,
        analytics_fp,
        crate::i18n::t(lang, "No candidate addresses in range", "当前范围未见候选地址"),
        crate::i18n::t(lang, "No matching addresses", "无匹配候选地址"),
        draft,
        actions,
        |query| {
            analytics
                .endpoints
                .iter()
                .filter(|row| query.is_empty() || row.address.to_lowercase().contains(query))
                .take(MAX_CANDIDATES)
                .filter_map(|row| {
                    let condition =
                        packet_filter_ui::quick_condition_localized(lang, field, &row.address, exclude).ok()?;
                    Some(CandidateItem::new(
                        lang,
                        format!("addr:{field_index}:{}", row.address),
                        row.address.clone(),
                        row.frames,
                        row.bytes,
                        condition,
                    ))
                })
                .collect()
        },
    );
}

fn process_candidates(ui: &mut Ui, model: &Model, draft: &mut Draft, actions: &mut Vec<Action>) {
    let lang = crate::i18n::current(ui.ctx());
    let Some(analytics) = model.paged_analytics.as_ref() else {
        if model.paged_analytics_pending {
            muted_notice(
                ui,
                crate::i18n::t(lang, "Loading candidate apps…", "正在统计候选应用…"),
            );
        }
        return;
    };
    let field_index = draft.field;
    let relation = if draft.exclude {
        FilterRelation::IsNot
    } else {
        FilterRelation::Is
    };
    let analytics_fp = processes_fingerprint(analytics);
    show_cached_candidates(
        ui,
        model,
        Section::Processes,
        analytics_fp,
        crate::i18n::t(lang, "No app attribution in range", "当前范围未见应用归属"),
        crate::i18n::t(lang, "No matching apps", "无匹配候选应用"),
        draft,
        actions,
        |query| {
            if field_index == 0 {
                let mut grouped: HashMap<&str, (u64, u64)> = HashMap::new();
                for row in &analytics.processes {
                    if let Some(name) = row
                        .name
                        .as_deref()
                        .map(str::trim)
                        .filter(|name| !name.is_empty())
                    {
                        let entry = grouped.entry(name).or_insert((0, 0));
                        entry.0 = entry.0.saturating_add(row.frames);
                        entry.1 = entry.1.saturating_add(row.bytes);
                    }
                }
                let mut rows: Vec<(&str, u64, u64)> = grouped
                    .into_iter()
                    .filter(|(name, _)| query.is_empty() || name.to_lowercase().contains(query))
                    .map(|(name, (frames, bytes))| (name, frames, bytes))
                    .collect();
                rows.sort_by(|a, b| {
                    b.1.cmp(&a.1)
                        .then_with(|| b.2.cmp(&a.2))
                        .then_with(|| a.0.cmp(b.0))
                });
                rows.truncate(MAX_CANDIDATES);
                rows.into_iter()
                    .map(|(name, frames, bytes)| {
                        CandidateItem::new(
                            lang,
                            format!("proc:{name}"),
                            name.to_owned(),
                            frames,
                            bytes,
                            FilterCondition {
                                relation,
                                predicate: FilterPredicate::ProcessName(name.to_owned()),
                            },
                        )
                    })
                    .collect()
            } else {
                let mut by_pid: HashMap<i32, (Option<&str>, u64, u64)> = HashMap::new();
                for row in &analytics.processes {
                    let Some(pid) = row.pid.filter(|&pid| pid > 0) else {
                        continue;
                    };
                    let name = row
                        .name
                        .as_deref()
                        .map(str::trim)
                        .filter(|name| !name.is_empty());
                    let entry = by_pid.entry(pid).or_insert((name, 0, 0));
                    if entry.0.is_none() {
                        entry.0 = name;
                    }
                    entry.1 = entry.1.saturating_add(row.frames);
                    entry.2 = entry.2.saturating_add(row.bytes);
                }
                let mut rows: Vec<(i32, Option<&str>, u64, u64)> = by_pid
                    .into_iter()
                    .filter(|(pid, (name, _, _))| {
                        query.is_empty()
                            || pid.to_string().contains(query)
                            || format!("pid {pid}").contains(query)
                            || name.is_some_and(|n| n.to_lowercase().contains(query))
                    })
                    .map(|(pid, (name, frames, bytes))| (pid, name, frames, bytes))
                    .collect();
                rows.sort_by(|a, b| {
                    b.2.cmp(&a.2)
                        .then_with(|| b.3.cmp(&a.3))
                        .then_with(|| a.0.cmp(&b.0))
                });
                rows.truncate(MAX_CANDIDATES);
                rows.into_iter()
                    .map(|(pid, name, frames, bytes)| {
                        let label = match name {
                            Some(name) => format!("PID {pid} · {name}"),
                            None => format!("PID {pid}"),
                        };
                        CandidateItem::new(
                            lang,
                            format!("pid:{pid}"),
                            label,
                            frames,
                            bytes,
                            FilterCondition {
                                relation,
                                predicate: FilterPredicate::ProcessId(pid),
                            },
                        )
                    })
                    .collect()
            }
        },
    );
}

fn port_candidates(
    ui: &mut Ui,
    model: &Model,
    field: Key,
    draft: &mut Draft,
    actions: &mut Vec<Action>,
) {
    let direction = match field {
        Key::SourcePort => AddressDirection::Source,
        Key::DestinationPort => AddressDirection::Destination,
        _ => AddressDirection::Either,
    };
    let relation = if draft.exclude {
        FilterRelation::IsNot
    } else {
        FilterRelation::Is
    };
    let lang = crate::i18n::current(ui.ctx());
    if let Some(analytics) = model.paged_analytics.as_ref() {
        if !analytics.ports.is_empty() {
            let field_index = draft.field;
            let analytics_fp = ports_fingerprint(analytics);
            show_cached_candidates(
                ui,
                model,
                Section::Ports,
                analytics_fp,
                crate::i18n::t(lang, "No matching ports", "无匹配候选端口"),
                crate::i18n::t(lang, "No matching ports", "无匹配候选端口"),
                draft,
                actions,
                |query| {
                    analytics
                        .ports
                        .iter()
                        .filter(|row| {
                            query.is_empty()
                                || row.port.to_string().contains(query)
                                || well_known_port_service(row.port)
                                    .is_some_and(|svc| svc.to_lowercase().contains(query))
                        })
                        .take(MAX_CANDIDATES)
                        .map(|row| {
                            let label = port_candidate_label(row.port);
                            CandidateItem::new(
                                lang,
                                format!("port:{field_index}:{}", row.port),
                                label,
                                row.frames,
                                row.bytes,
                                FilterCondition {
                                    relation,
                                    predicate: FilterPredicate::Port {
                                        direction,
                                        range: row.port..=row.port,
                                    },
                                },
                            )
                        })
                        .collect()
                },
            );
            return;
        }
    } else if model.paged_analytics_pending {
        muted_notice(
            ui,
            crate::i18n::t(lang, "Loading candidate ports…", "正在统计候选端口…"),
        );
        return;
    }

    let query = draft.input.trim().to_lowercase();

    // Fallback well-known port presets (no fake counts) when top_ports is empty.
    let presets: Vec<u16> = WELL_KNOWN_PORT_PRESETS
        .iter()
        .copied()
        .filter(|&port| {
            query.is_empty()
                || port.to_string().contains(&query)
                || well_known_port_service(port)
                    .is_some_and(|svc| svc.to_lowercase().contains(&query))
        })
        .collect();
    if presets.is_empty() {
        muted_notice(
            ui,
            crate::i18n::t(lang, "No matching common ports", "无匹配常用端口"),
        );
        return;
    }
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(6.0, 5.0);
        for port in presets {
            let label = port_candidate_label(port);
            let condition = FilterCondition {
                relation,
                predicate: FilterPredicate::Port {
                    direction,
                    range: port..=port,
                },
            };
            let remove = active_remove_action(model, &condition);
            if theme::toggle_pill(ui, &label, remove.is_some(), None, None)
                .on_hover_text(if lang.is_en() {
                    format!("Filter by port {label}")
                } else {
                    format!("按端口 {label} 筛选")
                })
                .clicked()
            {
                draft.error = None;
                actions.push(remove.unwrap_or(Action::AddCondition(condition)));
            }
        }
    });
}

fn length_presets(ui: &mut Ui, model: &Model, draft: &mut Draft, actions: &mut Vec<Action>) {
    let lang = crate::i18n::current(ui.ctx());
    let relation = if draft.exclude {
        FilterRelation::IsNot
    } else {
        FilterRelation::Is
    };
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(6.0, 5.0);
        for &(label, lo, hi) in LENGTH_PRESETS {
            let condition = FilterCondition {
                relation,
                predicate: FilterPredicate::CapturedLength(lo..=hi),
            };
            let remove = active_remove_action(model, &condition);
            if theme::toggle_pill(ui, label, remove.is_some(), None, None)
                .on_hover_text(if lang.is_en() {
                    format!("Frame length {label}")
                } else {
                    format!("帧长区间 {label}")
                })
                .clicked()
            {
                draft.error = None;
                actions.push(remove.unwrap_or(Action::AddCondition(condition)));
            }
        }
    });
}

fn direction_presets(ui: &mut Ui, model: &Model, draft: &mut Draft, actions: &mut Vec<Action>) {
    let lang = crate::i18n::current(ui.ctx());
    let relation = if draft.exclude {
        FilterRelation::IsNot
    } else {
        FilterRelation::Is
    };
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(6.0, 5.0);
        for (label, direction) in [
            (
                crate::i18n::t(lang, "Inbound", "入站"),
                PacketDirection::Inbound,
            ),
            (
                crate::i18n::t(lang, "Outbound", "出站"),
                PacketDirection::Outbound,
            ),
        ] {
            let condition = FilterCondition {
                relation,
                predicate: FilterPredicate::Direction(direction),
            };
            let remove = active_remove_action(model, &condition);
            if theme::toggle_pill(ui, label, remove.is_some(), None, None)
                .on_hover_text(if lang.is_en() {
                    format!("Filter {label} packets")
                } else {
                    format!("一键筛选{label}报文")
                })
                .clicked()
            {
                draft.error = None;
                actions.push(remove.unwrap_or(Action::AddCondition(condition)));
            }
        }
    });
}

fn render_candidate_grid(
    ui: &mut Ui,
    model: &Model,
    cached: &mut CachedCandidates,
    dirty: &mut bool,
    draft: &mut Draft,
    actions: &mut Vec<Action>,
) {
    let items = cached.items.as_slice();
    let max_frames = cached.max_frames;
    let columns = ((ui.available_width() / 220.).floor() as usize)
        .clamp(1, 3)
        .min(items.len());
    let col_width = (ui.available_width() / columns as f32).max(1.0);
    let show_bytes = col_width >= 180.0;
    let has_numeric = ui.fonts(|f| f.families().contains(&theme::numeric_family()));
    let num_font = if has_numeric {
        theme::numeric(theme::CAPTION_TEXT_SIZE)
    } else {
        FontId::proportional(theme::CAPTION_TEXT_SIZE)
    };
    let ppp_bits = ui.ctx().pixels_per_point().to_bits();
    let raw_value_width = match cached.measured_width {
        Some((p, n, b, w)) if p == ppp_bits && n == has_numeric && b == show_bytes => w,
        _ => {
            let measured = if show_bytes {
                ui.fonts(|fonts| {
                    items
                        .iter()
                        .map(|item| {
                            fonts
                                .layout_no_wrap(
                                    item.metrics_with_bytes.clone(),
                                    num_font.clone(),
                                    theme::INK,
                                )
                                .size()
                                .x
                        })
                        .fold(40.0_f32, f32::max)
                })
            } else {
                ui.fonts(|fonts| {
                    fonts
                        .layout_no_wrap(
                            theme::grouped_u64(max_frames),
                            num_font.clone(),
                            theme::INK,
                        )
                        .size()
                        .x
                })
                .max(40.0)
            };
            cached.measured_width = Some((ppp_bits, has_numeric, show_bytes, measured));
            *dirty = true;
            measured
        }
    };
    let value_width = raw_value_width.min(col_width * 0.48) + 12.0;

    ui.spacing_mut().item_spacing = Vec2::new(6.0, 4.0);
    let mut draw = |ui: &mut Ui, item: &CandidateItem| {
        let remove = active_remove_action(model, &item.condition);
        let selected = remove.is_some();
        let metrics = if show_bytes {
            item.metrics_with_bytes.as_str()
        } else {
            item.frames_text.as_str()
        };
        ui.push_id(&item.id, |ui| {
            if candidate_row(
                ui,
                &item.label,
                metrics,
                &num_font,
                item.frames,
                max_frames,
                value_width,
                selected,
                &item.tooltip,
            ) {
                draft.error = None;
                actions.push(remove.unwrap_or_else(|| Action::AddCondition(item.condition.clone())));
            }
        });
    };

    if columns == 1 {
        for item in items {
            draw(ui, item);
        }
    } else {
        for chunk in items.chunks(columns) {
            ui.columns(columns, |cols| {
                for (col, item) in cols.iter_mut().zip(chunk) {
                    col.spacing_mut().item_spacing.y = 4.0;
                    draw(col, item);
                }
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn candidate_row(
    ui: &mut Ui,
    label: &str,
    metrics: &str,
    num_font: &FontId,
    frames: u64,
    max_frames: u64,
    value_width: f32,
    selected: bool,
    tooltip: &str,
) -> bool {
    let width = ui.available_width().max(0.0);
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 34.0), Sense::click());
    if ui.is_rect_visible(rect) {
        let radius = 8.0_f32;
        let (fill, border) = if selected {
            (
                theme::SELECTION,
                Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 115)),
            )
        } else if response.hovered() {
            (theme::ROLL_OVER, Stroke::new(1.0_f32, theme::HAIRLINE))
        } else {
            (theme::CANVAS, Stroke::new(1.0_f32, theme::SUBTLE_BORDER))
        };
        ui.painter()
            .rect(rect, radius, fill, border, egui::StrokeKind::Inside);
        let value_width = value_width.min(width * 0.55);
        let label_rect = egui::Rect::from_min_max(
            rect.min + egui::vec2(8.0, 2.0),
            egui::pos2(
                (rect.right() - value_width - 4.0).max(rect.left() + 8.0),
                rect.top() + 22.0,
            ),
        );
        theme::line(
            ui.painter(),
            label_rect,
            label,
            FontId::proportional(theme::CAPTION_TEXT_SIZE),
            if selected {
                theme::ACCENT_STRONG
            } else {
                theme::INK
            },
            Align::Min,
        );
        let metrics_rect = egui::Rect::from_min_max(
            egui::pos2(rect.right() - value_width, rect.top() + 2.0),
            rect.max - egui::vec2(8.0, 12.0),
        );
        theme::line(
            ui.painter(),
            metrics_rect,
            metrics,
            num_font.clone(),
            if selected {
                theme::ACCENT_STRONG
            } else {
                theme::MUTED
            },
            Align::Max,
        );
        let rail = egui::Rect::from_min_max(
            egui::pos2(label_rect.left(), rect.bottom() - 6.0),
            egui::pos2(rect.right() - 8.0, rect.bottom() - 3.5),
        );
        ui.painter().rect_filled(rail, 1.25, theme::SUBTLE_BORDER);
        if max_frames > 0 && frames > 0 {
            let fraction = (frames as f64 / max_frames as f64).clamp(0.0, 1.0) as f32;
            ui.painter().rect_filled(
                egui::Rect::from_min_size(
                    rail.min,
                    egui::vec2((rail.width() * fraction).max(2.5), rail.height()),
                ),
                1.25,
                if selected {
                    theme::ACCENT_STRONG
                } else {
                    theme::with_alpha(theme::ACCENT, 200)
                },
            );
        }
    }
    if response.has_focus() {
        theme::focus(ui.painter(), rect.shrink(1.0));
    }
    if response.hovered() || response.has_focus() {
        ui.ctx()
            .data_mut(|data| data.insert_temp(egui::Id::new("facet-options-hovered"), true));
    }
    let clicked = response.clicked();
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(tooltip);
    clicked
}

fn protocol_options(ui: &mut Ui, model: &Model, actions: &mut Vec<Action>) {
    let lang = crate::i18n::current(ui.ctx());
    let rows = model
        .fields
        .get(&Field::Protocol)
        .map_or(&[][..], Vec::as_slice);
    if rows.is_empty() {
        muted_notice(
            ui,
            if model.pending {
                crate::i18n::t(lang, "Counting…", "正在统计…")
            } else {
                crate::i18n::t(
                    lang,
                    "No matching packets in this range",
                    "该时段未见匹配报文",
                )
            },
        );
        return;
    }
    let max = rows.iter().map(|r| r.matching_frames).max().unwrap_or(0);
    let columns = ((ui.available_width() / 185.).floor() as usize)
        .clamp(1, 4)
        .min(rows.len());
    let font = numeric_font(ui, theme::CAPTION_TEXT_SIZE);
    let value_width = ui
        .fonts(|fonts| {
            fonts
                .layout_no_wrap(theme::grouped_u64(max), font, theme::INK)
                .size()
                .x
        })
        .max(40.)
        + 14.;
    let draw = |ui: &mut Ui, row: &OptionRow, actions: &mut Vec<Action>| {
        ui.push_id(&row.value, |ui| {
            super::option_row(ui, Field::Protocol, row, max, value_width, actions)
        });
    };
    for chunk in rows.chunks(columns) {
        ui.columns(columns, |cols| {
            for (ui, row) in cols.iter_mut().zip(chunk) {
                draw(ui, row, actions);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::range_view::{PagedAnalytics, ProcessSummaryRow};

    #[test]
    fn ime_composition_suppresses_enter_submit_on_inline_rule_input() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        state.tab = 3; // Processes
        state.drafts[3].input = "微信".to_owned();
        let model = Model {
            indexed: true,
            ..Model::default()
        };

        let mut run = |events: Vec<egui::Event>| -> (egui::FullOutput, Vec<Action>) {
            let mut actions = Vec::new();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(520.0, 220.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        contents(ui, &mut state, &model, &mut actions);
                    });
                },
            );
            (output, actions)
        };

        // Initial render and click into the text input to focus it.
        let (out, _) = run(vec![]);
        let input_pos = out
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == "微信" => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()).center())
                }
                _ => None,
            })
            .expect("inline filter input text");
        let _ = run(vec![
            egui::Event::PointerMoved(input_pos),
            egui::Event::PointerButton {
                pos: input_pos,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
            egui::Event::PointerButton {
                pos: input_pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            },
        ]);
        let focused = ctx.memory(|m| m.focused()).expect("inline input should be focused");

        // Preedit enters IME composition.
        let (_, actions) = run(vec![egui::Event::Ime(egui::ImeEvent::Preedit(
            "weixin".into(),
        ))]);
        assert!(actions.is_empty());

        // Commit + Enter in the same frame must NOT submit the rule and must retain focus.
        let (_, actions) = run(vec![
            egui::Event::Ime(egui::ImeEvent::Commit("输入".into())),
            egui::Event::Key {
                key: egui::Key::Enter,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            },
        ]);
        assert!(
            actions.is_empty(),
            "Enter during IME commit must not submit inline rule"
        );
        assert_eq!(
            ctx.memory(|m| m.focused()),
            Some(focused),
            "IME commit must keep focus on inline input"
        );

        // Plain Enter after composition completes submits the condition.
        let (_, actions) = run(vec![egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }]);
        assert_eq!(actions.len(), 1);
        assert!(matches!(
            &actions[0],
            Action::AddCondition(FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::ProcessName(_),
            })
        ));
    }

    #[test]
    fn process_candidate_cache_reuses_sorted_rows_and_invalidates_on_change() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        state.tab = 3; // Processes
        let mut model = Model {
            indexed: true,
            paged_analytics: Some(PagedAnalytics {
                processes: vec![
                    ProcessSummaryRow {
                        pid: Some(100),
                        name: Some("curl".into()),
                        frames: 20,
                        bytes: 2_000,
                    },
                    ProcessSummaryRow {
                        pid: Some(101),
                        name: Some("curl".into()),
                        frames: 30,
                        bytes: 3_000,
                    },
                    ProcessSummaryRow {
                        pid: Some(200),
                        name: Some("Safari".into()),
                        frames: 10,
                        bytes: 1_000,
                    },
                ],
                ..PagedAnalytics::default()
            }),
            ..Model::default()
        };

        let mut captured_id = None;
        let run = |state: &mut State, model: &Model, captured_id: &mut Option<egui::Id>| {
            let mut actions = Vec::new();
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(520.0, 260.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        *captured_id = Some(candidate_cache_id(ui, Section::Processes));
                        contents(ui, state, model, &mut actions);
                    });
                },
            );
        };

        run(&mut state, &model, &mut captured_id);
        run(&mut state, &model, &mut captured_id);
        run(&mut state, &model, &mut captured_id);
        let cache_id = captured_id.expect("cache id");
        let cached = ctx
            .data(|d| d.get_temp::<CachedCandidates>(cache_id))
            .expect("cached candidates");
        assert_eq!(cached.builds, 1, "unchanged repaints must reuse cached rankings");
        assert_eq!(cached.items.len(), 2);
        assert_eq!(cached.items[0].label, "curl");
        assert_eq!(cached.items[0].frames, 50);
        assert!(cached.measured_width.is_some());

        // Editing query invalidates the cache.
        state.drafts[3].input = "saf".into();
        run(&mut state, &model, &mut captured_id);
        let after_query = ctx
            .data(|d| d.get_temp::<CachedCandidates>(cache_id))
            .expect("cached candidates after query");
        assert_eq!(after_query.builds, 2);
        assert_eq!(after_query.items.len(), 1);
        assert_eq!(after_query.items[0].label, "Safari");

        // Changing analytics invalidates the cache.
        state.drafts[3].input.clear();
        model
            .paged_analytics
            .as_mut()
            .unwrap()
            .processes
            .push(ProcessSummaryRow {
                pid: Some(300),
                name: Some("ssh".into()),
                frames: 90,
                bytes: 9_000,
            });
        run(&mut state, &model, &mut captured_id);
        let after_analytics = ctx
            .data(|d| d.get_temp::<CachedCandidates>(cache_id))
            .expect("cached candidates after analytics update");
        assert_eq!(after_analytics.builds, 3);
        assert_eq!(after_analytics.items[0].label, "ssh");
    }
}
