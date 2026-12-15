//! Native facet controls. The caller supplies counts for the active track and time range.
//!
//! `base_bytes` determines the stable order; `matching_frames` is computed with
//! all *other* fields applied. Zero-count options must remain in the input.
use std::collections::{HashMap, HashSet};

use eframe::egui::{self, Align, Color32, FontId, RichText, Sense, Stroke, Ui, Vec2};

use crate::source::{
    packet_filter::{
        FilterCondition, FilterPredicate, FilterRelation, PacketFilterSet, TopologyExclusion,
        UnknownField,
    },
    Address, AddressDirection, AddressMatcher,
};
use crate::theme;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Field {
    SourceAddress,
    DestinationAddress,
    SourceMac,
    DestinationMac,
    SourcePort,
    DestinationPort,
    Protocol,
    Direction,
    Length,
    ProcessName,
    ProcessId,
    Interface,
    LinkType,
    Feature,
}

impl Field {
    pub(crate) const ALL: [Self; 14] = [
        Self::ProcessName,
        Self::ProcessId,
        Self::SourceAddress,
        Self::DestinationAddress,
        Self::SourceMac,
        Self::DestinationMac,
        Self::SourcePort,
        Self::DestinationPort,
        Self::Protocol,
        Self::Direction,
        Self::Length,
        Self::Interface,
        Self::LinkType,
        Self::Feature,
    ];

    pub(crate) fn label_localized(self, lang: crate::i18n::Language) -> &'static str {
        match self {
            Self::SourceAddress => crate::i18n::t(lang, "Source IP", "源 IP"),
            Self::DestinationAddress => crate::i18n::t(lang, "Dest IP", "目的 IP"),
            Self::SourceMac => crate::i18n::t(lang, "Source MAC", "源 MAC"),
            Self::DestinationMac => crate::i18n::t(lang, "Dest MAC", "目的 MAC"),
            Self::SourcePort => crate::i18n::t(lang, "Source Port", "源端口"),
            Self::DestinationPort => crate::i18n::t(lang, "Dest Port", "目的端口"),
            Self::Protocol => crate::i18n::t(lang, "Protocol", "协议"),
            Self::Direction => crate::i18n::t(lang, "Direction", "方向"),
            Self::Length => crate::i18n::t(lang, "Length", "帧长"),
            Self::ProcessName => crate::i18n::t(lang, "Process", "进程名"),
            Self::ProcessId => "PID",
            Self::Interface => crate::i18n::t(lang, "Interface", "接口"),
            Self::LinkType => crate::i18n::t(lang, "Link Type", "链路"),
            Self::Feature => crate::i18n::t(lang, "Feature", "帧特征"),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn label(self) -> &'static str {
        self.label_localized(crate::i18n::Language::ZhCn)
    }
}

/// `value` is an opaque identifier and is returned unchanged in actions.
#[derive(Clone, Debug)]
pub(crate) struct OptionRow {
    pub value: String,
    pub label: String,
    pub base_bytes: u64,
    pub matching_frames: u64,
    pub selected: bool,
    /// The current bounded snapshot did not provide a count for this row.
    pub stale_counts: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Model {
    pub fields: HashMap<Field, Vec<OptionRow>>,
    /// Fields with an applied facet or advanced predicate, independent of the
    /// current snapshot's bounded candidate rows.
    pub active_fields: HashSet<Field>,
    pub track_filter: Option<PacketFilterSet>,
    pub matching_frames: u64,
    /// Counts are from a previous snapshot while a replacement is computed.
    pub pending: bool,
    /// At least one facet snapshot has been published for this recording.
    pub has_snapshot: bool,
    /// The published snapshot omitted some facet candidates due to its bound.
    pub partial: bool,
    /// Frames in the published snapshot without a captured length.
    pub missing_lengths: u64,
    pub advanced: PacketFilterSet,
    pub advanced_read_only: bool,
    /// Only protocols have exhaustive option counts in the paged provider.
    pub indexed: bool,
    /// Optional analytics candidates (addresses, processes, ports) for indexed mode.
    pub paged_analytics: Option<crate::remote::range_view::PagedAnalytics>,
    /// Whether indexed candidate analytics are currently loading.
    pub paged_analytics_pending: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ChipKey {
    Facet(Field, String),
    Advanced(usize, usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Toggle(Field, String),
    AddCondition(FilterCondition),
    FlipChip(ChipKey),
    ClearFacets,
    EditAdvanced(egui::Rect, bool),
    RemoveAdvanced(usize, Option<usize>),
    ClearAll,
    AddTrack,
    TrackFilterChanged(PacketFilterSet),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum Page {
    Application,
    #[default]
    Endpoints,
    Protocol,
    Length,
    Source,
    Feature,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
enum Endpoints {
    #[default]
    Address,
    Mac,
    Port,
}
#[derive(Default)]
pub(crate) struct State {
    page: Page,
    endpoints: Endpoints,
    application_field: usize,
    source_field: usize,
    queries: HashMap<Field, String>,
    limits: HashMap<Field, usize>,
    paged_initialized: bool,
    quick: indexed_rules::State,
    /// Keep row identity/order steady while the pointer is over an option.
    /// Counts continue updating; the owner can apply the latest rank on exit.
    pub interacting_options: bool,
}

impl State {
    pub(crate) fn ensure_protocol_page_default(&mut self) {
        if !self.paged_initialized {
            self.page = Page::Protocol;
            self.paged_initialized = true;
        }
    }

    pub(crate) fn indexed_needs_analytics(&self) -> bool {
        self.quick.needs_analytics()
    }
}

const PAGE_SIZE: usize = 7;

/// Draw the entire right-hand filter panel. The owner applies returned actions
/// and supplies a new model on the next frame. Advanced and facet predicates
/// remain independent: clearing either never clears the other.
#[cfg(test)]
pub(crate) fn show(ui: &mut Ui, state: &mut State, model: &Model) -> Vec<Action> {
    show_panel(ui, state, model, false)
}

/// Above the result list, keep space for live rows. The side panel takes
/// the full available height.
pub(crate) fn drawer_height(available: f32, indexed: bool, editing_track: bool) -> f32 {
    let extra = if editing_track { theme::CONTROL_HEIGHT + theme::DENSE_GAP } else { 0. };
    let target = if indexed { 188. + extra } else { 220. + extra };
    (available * 0.48 + extra).min(target).min(available.max(0.))
}

pub(crate) fn show_compact(ui: &mut Ui, state: &mut State, model: &Model) -> Vec<Action> {
    show_panel(ui, state, model, true)
}

fn show_panel(ui: &mut Ui, state: &mut State, model: &Model, compact: bool) -> Vec<Action> {
    let mut actions = Vec::new();
    ui.ctx()
        .data_mut(|data| data.insert_temp(egui::Id::new("facet-options-hovered"), false));

    if compact {
        facet_panel::show(ui,state,model,&mut actions);
    } else {
        show_full_header(ui, model, &mut actions);
        ui.horizontal_wrapped(|ui| show_tabs(ui, state, model));
        ui.add_space(4.0);
        show_fields(ui, state, model, &mut actions);
    }

    state.interacting_options = ui.ctx().data(|data| {
        data.get_temp::<bool>(egui::Id::new("facet-options-hovered"))
            .unwrap_or(false)
    });
    if !compact {
        ui.add_space(6.0);
        show_summary(ui, model);
    }
    actions
}

fn show_full_header(ui: &mut Ui, model: &Model, actions: &mut Vec<Action>) {
    let has_facets = model.fields.values().flatten().any(|row| row.selected);
    let has_conditions = has_facets || !model.advanced.is_empty();
    let has_track_filter = model
        .track_filter
        .as_ref()
        .is_some_and(|filter| !filter.is_empty());
    filter_header(ui, model, has_facets, has_conditions, actions);
    if has_conditions {
        let lang = crate::i18n::current(ui.ctx());
        ui.add_space(2.0);
        ui.horizontal_wrapped(|ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            for chip in selected_chips_localized(lang, model, &|_| None) {
                chip.draw(ui, actions);
            }
        });
    }
    if has_track_filter {
        if let Some(filter) = &model.track_filter {
            ui.add_space(2.0);
            if let Some(updated) = crate::packet_filter_ui::show_track_conditions(ui, filter, true)
            {
                actions.push(Action::TrackFilterChanged(updated));
            }
        }
    }
    ui.add_space(if has_conditions || has_track_filter {
        6.0
    } else {
        4.0
    });
}

fn host_chip<'host>(
    name: &str,
    ip: &str,
    resolve_host: &dyn Fn(&str) -> Option<&'host str>,
) -> (String, String) {
    let label = format!(
        "{name}: {}",
        resolve_host(ip)
            .filter(|name| !name.is_empty())
            .unwrap_or(ip)
    );
    (label, format!("{name}: {ip}"))
}

#[cfg(test)]
fn condition_chip<'host>(
    condition: &FilterCondition,
    resolve_host: &dyn Fn(&str) -> Option<&'host str>,
) -> (String, String) {
    condition_chip_localized(crate::i18n::Language::ZhCn, condition, resolve_host)
}

fn condition_chip_localized<'host>(
    lang: crate::i18n::Language,
    condition: &FilterCondition,
    resolve_host: &dyn Fn(&str) -> Option<&'host str>,
) -> (String, String) {
    use AddressDirection::{Destination, Either, Source};
    use FilterPredicate as P;

    if let Some(node) = TopologyExclusion::from_condition(condition) {
        let label = match node {
            TopologyExclusion::Process(name) => {
                format!(
                    "{}: {}",
                    crate::i18n::t(lang, "Exclude App", "排除应用"),
                    name.unwrap_or(crate::i18n::t(lang, "Unattributed", "未归属流量"))
                )
            }
            TopologyExclusion::Host(ip) => {
                format!("{}: {ip}", crate::i18n::t(lang, "Exclude Host", "排除主机"))
            }
            TopologyExclusion::Pair(a, b) => {
                format!("{} {a} ↔ {b}", crate::i18n::t(lang, "Exclude", "排除"))
            }
        };
        return (label.clone(), label);
    }
    let summary = crate::packet_filter_ui::condition_label_localized(lang, condition);
    let label = match (condition.relation, &condition.predicate) {
        (
            FilterRelation::Is,
            P::Address {
                direction,
                matcher: AddressMatcher::Exact(address),
            },
        ) => {
            let name = match direction {
                Either => crate::i18n::t(lang, "Host", "主机"),
                Source => crate::i18n::t(lang, "Src Host", "源主机"),
                Destination => crate::i18n::t(lang, "Dst Host", "目的主机"),
            };
            match address {
                Address::Ip(ip) => return host_chip(name, &ip.to_string(), resolve_host),
                Address::Mac(mac) => {
                    let value = mac.map(|byte| format!("{byte:02x}")).join(":");
                    format!("{name}: {value}")
                }
            }
        }
        (FilterRelation::Is, P::ProcessName(name)) => {
            format!("{}: {name}", crate::i18n::t(lang, "App", "应用"))
        }
        (FilterRelation::Is, P::Application(None) | P::Unknown(UnknownField::ProcessName)) => {
            crate::i18n::t(lang, "App: Unattributed", "应用: 未归属流量").into()
        }
        (FilterRelation::Is, P::Application(Some(key))) => match (&key.name, key.pid) {
            (Some(name), _) => format!("{}: {name}", crate::i18n::t(lang, "App", "应用")),
            (None, Some(pid)) => format!("{}: PID {pid}", crate::i18n::t(lang, "App", "应用")),
            (None, None) => summary.clone(),
        },
        (FilterRelation::Is, P::Protocol(value)) => {
            format!(
                "{}: {}",
                crate::i18n::t(lang, "Protocol", "协议"),
                theme::protocol_display_label_localized(lang, value)
            )
        }
        (FilterRelation::Is, P::Port { direction, range }) if range.start() == range.end() => {
            let name = match direction {
                Either => crate::i18n::t(lang, "Port", "端口"),
                Source => crate::i18n::t(lang, "Src Port", "源端口"),
                Destination => crate::i18n::t(lang, "Dst Port", "目的端口"),
            };
            format!("{name}: {}", range.start())
        }
        (
            FilterRelation::Is,
            P::Address { .. } | P::Port { .. } | P::CapturedLength(_) | P::TextContains(_),
        )
        | (FilterRelation::IsNot, _) => {
            format!("{}: {summary}", crate::i18n::t(lang, "Rule", "条件"))
        }
        _ => summary.clone(),
    };
    (label, summary)
}

struct Chip {
    text: String,
    detail: String,
    excluded: bool,
    remove: Action,
    flip: Option<Action>,
}

impl Chip {
    fn draw(&self, ui: &mut Ui, actions: &mut Vec<Action>) -> bool {
        let lang = crate::i18n::current(ui.ctx());
        let tooltip = if self.flip.is_some() {
            format!(
                "{}\n{}",
                self.detail,
                crate::i18n::t(
                    lang,
                    "Left-click to remove · Right-click or Alt+click to flip include/exclude (!=)",
                    "左键移除 · 右键翻转包含/排除 (!=)（支持 Alt+点击）"
                )
            )
        } else {
            format!(
                "{}\n{}",
                self.detail,
                crate::i18n::t(lang, "Click to remove filter", "点击移除此条件")
            )
        };
        let response = theme::filter_chip_styled(ui, &self.text, &tooltip, self.excluded);
        let alt_click = response.clicked()
            && ui.input(|i| {
                i.modifiers.alt
                    || i.events.iter().any(|e| {
                        matches!(
                            e,
                            egui::Event::PointerButton {
                                button: egui::PointerButton::Primary,
                                pressed: false,
                                modifiers,
                                ..
                            } if modifiers.alt
                        )
                    })
            });
        if let Some(flip) = self
            .flip
            .as_ref()
            .filter(|_| response.secondary_clicked() || alt_click)
        {
            actions.push(flip.clone());
            return true;
        }
        if response.clicked() {
            actions.push(self.remove.clone());
            return true;
        }
        false
    }
}

fn selected_chips<'host>(
    model: &Model,
    resolve_host: &dyn Fn(&str) -> Option<&'host str>,
) -> Vec<Chip> {
    selected_chips_localized(theme::thread_language(), model, resolve_host)
}

fn selected_chips_localized<'host>(
    lang: crate::i18n::Language,
    model: &Model,
    resolve_host: &dyn Fn(&str) -> Option<&'host str>,
) -> Vec<Chip> {
    let mut chips = Vec::new();
    for field in Field::ALL {
        for row in model
            .fields
            .get(&field)
            .into_iter()
            .flatten()
            .filter(|row| row.selected)
        {
            let (text, detail) = match field {
                Field::SourceAddress => host_chip(
                    crate::i18n::t(lang, "Src Host", "源主机"),
                    &row.label,
                    resolve_host,
                ),
                Field::DestinationAddress => host_chip(
                    crate::i18n::t(lang, "Dst Host", "目的主机"),
                    &row.label,
                    resolve_host,
                ),
                _ => {
                    let (name, value) = match field {
                        Field::Protocol => (
                            field.label_localized(lang),
                            theme::protocol_display_label_localized(lang, &row.label),
                        ),
                        Field::ProcessName => (
                            crate::i18n::t(lang, "App", "应用"),
                            row.label.as_str().into(),
                        ),
                        Field::Direction => (
                            field.label_localized(lang),
                            direction_display_label(lang, &row.label).into(),
                        ),
                        _ => (field.label_localized(lang), row.label.as_str().into()),
                    };
                    let text = format!("{name}: {value}");
                    (text.clone(), text)
                }
            };
            chips.push(Chip {
                text,
                detail,
                excluded: false,
                remove: Action::Toggle(field, row.value.clone()),
                flip: Some(Action::FlipChip(ChipKey::Facet(field, row.value.clone()))),
            });
        }
    }
    for (group, rows) in model.advanced.groups().enumerate() {
        if rows.len() == 1 || rows.iter().all(|row| row.len() == 1) {
            for (index, condition) in rows.iter().flatten().enumerate() {
                let (text, detail) = condition_chip_localized(lang, condition, resolve_host);
                chips.push(Chip {
                    text,
                    detail,
                    excluded: condition.relation == FilterRelation::IsNot,
                    remove: Action::RemoveAdvanced(group, Some(index)),
                    flip: Some(Action::FlipChip(ChipKey::Advanced(group, index))),
                });
            }
        } else if let Ok(filter) = PacketFilterSet::from_rows(rows) {
            let summary = crate::packet_filter_ui::filter_label_localized(lang, &filter);
            let excluded = filter
                .groups()
                .flatten()
                .flatten()
                .all(|condition| condition.relation == FilterRelation::IsNot);
            chips.push(Chip {
                text: format!("{}: {summary}", crate::i18n::t(lang, "Rule", "条件")),
                detail: summary,
                excluded,
                remove: Action::RemoveAdvanced(group, None),
                flip: None,
            });
        }
    }
    chips
}

fn direction_display_label<'a>(lang: crate::i18n::Language, label: &'a str) -> &'a str {
    match label {
        "入站" | "Inbound" => crate::i18n::t(lang, "Inbound", "入站"),
        "出站" | "Outbound" => crate::i18n::t(lang, "Outbound", "出站"),
        other => other,
    }
}

#[cfg(test)]
pub(crate) fn show_inline_active_chips(ui: &mut Ui, model: &Model) -> Vec<Action> {
    if model.advanced.is_empty() && !model.fields.values().flatten().any(|row| row.selected) {
        return Vec::new();
    }
    strip::chip_row(ui, model, &|_| None)
}

#[path = "indexed_rules.rs"]
mod indexed_rules;
#[path = "facet_panel.rs"]
mod facet_panel;
#[path = "filter_strip.rs"]
mod strip;
pub(super) use strip::{show_filter_banner, BannerConfig};
fn facet_tabs(lang: crate::i18n::Language) -> [(Page, &'static str); 6] {
    [
        (Page::Application, crate::i18n::t(lang, "App", "应用")),
        (Page::Endpoints, crate::i18n::t(lang, "Endpoints", "两端")),
        (
            Page::Protocol,
            crate::i18n::t(lang, "Protocol & Dir", "协议与方向"),
        ),
        (Page::Length, crate::i18n::t(lang, "Length", "帧长")),
        (Page::Source, crate::i18n::t(lang, "Source", "来源")),
        (Page::Feature, crate::i18n::t(lang, "Features", "帧特征")),
    ]
}

fn show_tabs(ui: &mut Ui, state: &mut State, model: &Model) {
    let lang = crate::i18n::current(ui.ctx());
    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
    for (page, label) in facet_tabs(lang) {
        category_tab(
            ui,
            &mut state.page,
            page,
            label,
            has_any(model, page_fields(page)),
        );
    }
}

fn show_fields(ui: &mut Ui, state: &mut State, model: &Model, actions: &mut Vec<Action>) {
    let lang = crate::i18n::current(ui.ctx());
    match state.page {
        Page::Endpoints => {
            ui.horizontal(|ui| {
                ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                category_tab(
                    ui,
                    &mut state.endpoints,
                    Endpoints::Address,
                    "IP",
                    has_any(model, &[Field::SourceAddress, Field::DestinationAddress]),
                );
                category_tab(
                    ui,
                    &mut state.endpoints,
                    Endpoints::Mac,
                    "MAC",
                    has_any(model, &[Field::SourceMac, Field::DestinationMac]),
                );
                category_tab(
                    ui,
                    &mut state.endpoints,
                    Endpoints::Port,
                    crate::i18n::t(lang, "Port", "端口"),
                    has_any(model, &[Field::SourcePort, Field::DestinationPort]),
                );
            });
            let fields = match state.endpoints {
                Endpoints::Address => [Field::SourceAddress, Field::DestinationAddress],
                Endpoints::Mac => [Field::SourceMac, Field::DestinationMac],
                Endpoints::Port => [Field::SourcePort, Field::DestinationPort],
            };
            if ui.available_width() < 280.0 {
                for (idx, field) in fields.into_iter().enumerate() {
                    if idx > 0 {
                        ui.add_space(6.0);
                    }
                    field_list(ui, state, model, field, true, actions);
                }
            } else {
                ui.columns(2, |columns| {
                    for (column, field) in columns.iter_mut().zip(fields) {
                        field_list(column, state, model, field, true, actions);
                    }
                });
            }
        }
        Page::Protocol => {
            if ui.available_width() < 280.0 {
                field_list(ui, state, model, Field::Protocol, false, actions);
                ui.add_space(6.0);
                field_list(ui, state, model, Field::Direction, false, actions);
            } else {
                ui.columns(2, |columns| {
                    field_list(
                        &mut columns[0],
                        state,
                        model,
                        Field::Protocol,
                        false,
                        actions,
                    );
                    field_list(
                        &mut columns[1],
                        state,
                        model,
                        Field::Direction,
                        false,
                        actions,
                    );
                });
            }
        }
        Page::Length => field_list(ui, state, model, Field::Length, false, actions),
        Page::Application | Page::Source => {
            let selected = match state.page {
                Page::Application => &mut state.application_field,
                _ => &mut state.source_field,
            };
            let fields = page_fields(state.page);
            ui.horizontal(|ui| {
                for (index, &field) in fields.iter().enumerate() {
                    category_tab(
                        ui,
                        selected,
                        index,
                        field.label_localized(lang),
                        has_any(model, &[field]),
                    );
                }
            });
            let field = fields[*selected];
            field_list(ui, state, model, field, true, actions);
        }
        Page::Feature => field_list(ui, state, model, Field::Feature, false, actions),
    }
}

fn show_summary(ui: &mut Ui, model: &Model) {
    let lang = crate::i18n::current(ui.ctx());
    ui.horizontal(|ui| {
        let count_label = if model.pending && !model.has_snapshot {
            crate::i18n::t(lang, "Computing…", "正在计算…").to_owned()
        } else if lang.is_en() {
            format!("{} matched frames", grouped(model.matching_frames))
        } else {
            format!("{} 帧匹配", grouped(model.matching_frames))
        };
        let summary = ui.label(RichText::new(count_label).strong());
        let mut summary_notes = Vec::new();
        if model.pending && !model.has_snapshot {
            summary_notes.push(
                crate::i18n::t(
                    lang,
                    "Computing initial filter snapshot; counts not ready yet",
                    "正在计算首个筛选快照，当前尚无统计结果",
                )
                .to_owned(),
            );
        } else if model.pending {
            summary_notes.push(
                crate::i18n::t(
                    lang,
                    "Counts are from the previous snapshot while updating",
                    "匹配数来自上一快照，当前筛选统计仍在更新",
                )
                .to_owned(),
            );
        }
        if model.has_snapshot && model.matching_frames == 0 {
            summary_notes.push(
                crate::i18n::t(
                    lang,
                    "No matching frames in this snapshot; adjust filters or time range",
                    "该快照没有匹配帧，可调整筛选条件或时间范围",
                )
                .to_owned(),
            );
        }
        if !summary_notes.is_empty() {
            summary.on_hover_text(summary_notes.join("\n"));
        }
        let mut caveat_notes = Vec::new();
        if model.partial {
            caveat_notes.push(
                crate::i18n::t(
                    lang,
                    "Some fields have too many candidates; use Advanced Filter for exact lookup",
                    "部分字段的候选值过多，仅显示部分结果；可用高级筛选精确查找",
                )
                .to_owned(),
            );
        }
        if model.missing_lengths != 0 {
            caveat_notes.push(
                crate::i18n::t(
                    lang,
                    "Some frames are missing captured length; byte stats may be incomplete",
                    "部分帧缺少捕获长度，字节统计及排序不完整",
                )
                .to_owned(),
            );
        }
        if !caveat_notes.is_empty() {
            ui.label(
                RichText::new(crate::i18n::t(lang, "Partial", "部分"))
                    .small()
                    .color(theme::MUTED),
            )
            .on_hover_text(caveat_notes.join("\n"));
        }
        if model.pending && model.has_snapshot {
            ui.label(
                RichText::new(crate::i18n::t(lang, "Updating", "更新中"))
                    .small()
                    .color(theme::MUTED),
            );
        }
    });
}

fn filter_header(
    ui: &mut Ui,
    model: &Model,
    has_facets: bool,
    has_conditions: bool,
    actions: &mut Vec<Action>,
) {
    let lang = crate::i18n::current(ui.ctx());
    let title = |ui: &mut Ui| {
        ui.label(
            RichText::new(crate::i18n::t(lang, "Filter", "筛选"))
                .strong()
                .size(theme::SECTION_TITLE_SIZE),
        )
        .on_hover_text(crate::i18n::t(
            lang,
            "Sorted by matching frames (ties broken by bytes)",
            "按其他筛选条件命中的帧数排序 · 字节数用于并列排序",
        ));
    };
    if ui.available_width() < 320.0 {
        ui.horizontal(|ui| {
            title(ui);
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                advanced_button(ui, model, actions);
            });
        });
        ui.horizontal_wrapped(|ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            condition_actions(ui, has_facets, has_conditions, actions);
        });
    } else {
        ui.horizontal(|ui| {
            title(ui);
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                advanced_button(ui, model, actions);
                condition_actions(ui, has_facets, has_conditions, actions);
            });
        });
    }
}

fn advanced_button(ui: &mut Ui, model: &Model, actions: &mut Vec<Action>) {
    let lang = crate::i18n::current(ui.ctx());
    let response = ui
        .add_enabled(
            !model.advanced_read_only,
            theme::compact_button(if !model.advanced.is_empty() {
                RichText::new(crate::i18n::t(lang, "• Advanced…", "• 高级筛选…"))
                    .size(theme::CAPTION_TEXT_SIZE)
                    .color(theme::ACCENT)
            } else {
                RichText::new(crate::i18n::t(lang, "Advanced…", "高级筛选…"))
                    .size(theme::CAPTION_TEXT_SIZE)
            }),
        )
        .on_disabled_hover_text(crate::i18n::t(
            lang,
            "This filter contains read-only conditions; use Clear to remove",
            "此筛选包含只读条件，可使用清除操作移除",
        ));
    actions.push(Action::EditAdvanced(response.rect, response.clicked()));
}

fn condition_actions(
    ui: &mut Ui,
    has_facets: bool,
    has_conditions: bool,
    actions: &mut Vec<Action>,
) {
    let lang = crate::i18n::current(ui.ctx());
    if ui
        .add_enabled(
            has_facets,
            theme::compact_button(
                RichText::new(crate::i18n::t(lang, "Clear Quick", "清除快捷条件"))
                    .size(theme::CAPTION_TEXT_SIZE),
            ),
        )
        .on_hover_text(crate::i18n::t(
            lang,
            "Clear conditions selected from quick facets",
            "清除通过快捷筛选选中的条件",
        ))
        .on_disabled_hover_text(crate::i18n::t(lang, "No quick conditions active", "当前没有快捷条件"))
        .clicked()
    {
        actions.push(Action::ClearFacets);
    }
    if ui
        .add_enabled(
            has_conditions,
            theme::compact_button(
                RichText::new(crate::i18n::t(lang, "Pin Track", "钉选监控"))
                    .size(theme::CAPTION_TEXT_SIZE),
            ),
        )
        .on_hover_text(crate::i18n::t(
            lang,
            "Pin as a timeline comparison track and optional status bar monitor",
            "同时固定为时间轴对比轨道与状态栏独立盯盘项（均可独立开关）",
        ))
        .on_disabled_hover_text(crate::i18n::t(
            lang,
            "Add quick or advanced filter conditions first",
            "请先添加快捷条件或高级筛选条件",
        ))
        .clicked()
    {
        actions.push(Action::AddTrack);
    }
}

fn field_list(
    ui: &mut Ui,
    state: &mut State,
    model: &Model,
    field: Field,
    searchable: bool,
    actions: &mut Vec<Action>,
) {
    facet_panel::field_header(ui,state,field,searchable);
    let query = state
        .queries
        .get(&field)
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_default();
    let lang = crate::i18n::current(ui.ctx());
    let rows: Vec<_> = model
        .fields
        .get(&field)
        .into_iter()
        .flatten()
        .filter(|row| {
            if query.is_empty() {
                return true;
            }
            row.label.to_lowercase().contains(&query)
                || (field == Field::Protocol
                    && (theme::protocol_display_label_localized(lang, &row.label)
                        .to_lowercase()
                        .contains(&query)
                        || theme::protocol_display_label(&row.label)
                            .to_lowercase()
                            .contains(&query)))
                || (field == Field::Direction
                    && direction_display_label(lang, &row.label)
                        .to_lowercase()
                        .contains(&query))
        })
        .collect();
    // The model is ranked at snapshot publication and when interaction ends.
    let limit = *state.limits.get(&field).unwrap_or(&PAGE_SIZE);
    let max_frames = rows
        .iter()
        .map(|row| row.matching_frames)
        .max()
        .unwrap_or(0);
    if rows.is_empty() {
        let lang = crate::i18n::current(ui.ctx());
        let empty_text = if model.pending && !model.has_snapshot {
            crate::i18n::t(lang, "Counting…", "正在统计…")
        } else {
            crate::i18n::t(lang, "No matching options", "无匹配选项")
        };
        ui.label(RichText::new(empty_text).small().color(theme::MUTED));
    }
    let count_width = if rows.is_empty() {
        56.0
    } else {
        ui.fonts(|fonts| {
            fonts
                .layout_no_wrap(grouped(max_frames), theme::numeric(13.0), theme::INK)
                .size()
                .x
        })
        .max(42.0)
            + 14.0
    };
    let visible: Vec<_> = rows
        .iter()
        .take(limit)
        .copied()
        .chain(rows.iter().skip(limit).filter(|row| row.selected).copied())
        .collect();
    for row in visible {
        ui.push_id(&row.value, |ui| {
            option_row(ui, field, row, max_frames, count_width, actions);
        });
    }
    if rows.len() > limit {
        let remaining = rows.iter().skip(limit).filter(|row| !row.selected).count();
        if remaining > 0 {
            let more_text = if crate::i18n::is_en(ui.ctx()) {
                format!("More ({remaining})")
            } else {
                format!("更多（{remaining}）")
            };
            if ui
                .add(theme::compact_button(
                    RichText::new(more_text).size(theme::CAPTION_TEXT_SIZE),
                ))
                .clicked()
            {
                state.limits.insert(field, limit.saturating_add(PAGE_SIZE));
            }
        }
    }
}

fn category_tab<T: Copy + PartialEq>(
    ui: &mut Ui,
    selected: &mut T,
    value: T,
    label: &str,
    active: bool,
) {
    let response = theme::segmented_tab(ui, label, *selected == value)
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if response.clicked() {
        *selected = value;
    }
    if active {
        ui.painter().circle_filled(
            egui::pos2(response.rect.right() - 4.0, response.rect.top() + 4.0),
            2.2,
            theme::ACCENT,
        );
        let tip = if crate::i18n::is_en(ui.ctx()) {
            format!("{label}: filter active")
        } else {
            format!("{label}：已应用筛选条件")
        };
        response.on_hover_text(tip);
    }
}

fn has_any(model: &Model, fields: &[Field]) -> bool {
    fields
        .iter()
        .any(|field| model.active_fields.contains(field))
}

fn page_fields(page: Page) -> &'static [Field] {
    match page {
        Page::Application => &[Field::ProcessName, Field::ProcessId],
        Page::Endpoints => &[
            Field::SourceAddress,
            Field::DestinationAddress,
            Field::SourceMac,
            Field::DestinationMac,
            Field::SourcePort,
            Field::DestinationPort,
        ],
        Page::Protocol => &[Field::Protocol, Field::Direction],
        Page::Length => &[Field::Length],
        Page::Source => &[Field::Interface, Field::LinkType],
        Page::Feature => &[Field::Feature],
    }
}

fn option_row(
    ui: &mut Ui,
    field: Field,
    row: &OptionRow,
    max_frames: u64,
    count_width: f32,
    actions: &mut Vec<Action>,
) {
    let lang = crate::i18n::current(ui.ctx());
    let width = ui.available_width().max(0.0);
    let (rect, response) = ui.allocate_exact_size(Vec2::new(width, 36.0), Sense::click());
    let display_label = if field == Field::Protocol {
        theme::protocol_display_label_localized(lang, &row.label)
    } else if field == Field::Direction {
        std::borrow::Cow::Borrowed(direction_display_label(lang, &row.label))
    } else {
        std::borrow::Cow::Borrowed(row.label.as_str())
    };
    if ui.is_rect_visible(rect) {
        let fill = if row.selected {
            theme::SELECTION
        } else if response.hovered() {
            theme::ROLL_OVER
        } else {
            Color32::TRANSPARENT
        };
        ui.painter().rect_filled(rect, 4, fill);
        if row.selected {
            ui.painter().rect_stroke(
                rect,
                4,
                Stroke::new(1.0_f32, theme::ACCENT),
                egui::StrokeKind::Inside,
            );
        }
        let text_color = if row.matching_frames == 0 && !row.selected && !row.stale_counts {
            theme::MUTED
        } else {
            theme::INK
        };
        let count_width = count_width.min(width);
        let label_rect = egui::Rect::from_min_max(
            rect.min + egui::vec2(7.0, 1.0),
            egui::pos2(
                (rect.right() - count_width - 5.0).max(rect.left() + 7.0),
                rect.top() + 22.0,
            ),
        );
        theme::line(
            ui.painter(),
            label_rect,
            &display_label,
            FontId::proportional(13.0),
            text_color,
            Align::Min,
        );
        let count_rect = egui::Rect::from_min_max(
            egui::pos2(rect.right() - count_width, rect.top() + 1.0),
            rect.max - egui::vec2(7.0, 14.0),
        );
        let count_label = if row.stale_counts {
            "—".to_owned()
        } else {
            grouped(row.matching_frames)
        };
        theme::line(
            ui.painter(),
            count_rect,
            &count_label,
            theme::numeric(13.0),
            text_color,
            Align::Max,
        );
        let rail = egui::Rect::from_min_max(
            egui::pos2(label_rect.left(), rect.bottom() - 8.0),
            egui::pos2(label_rect.right(), rect.bottom() - 5.0),
        );
        ui.painter().rect_filled(rail, 1, theme::HAIRLINE);
        if max_frames > 0 && row.matching_frames > 0 && !row.stale_counts {
            let fraction = (row.matching_frames as f64 / max_frames as f64).clamp(0.0, 1.0) as f32;
            ui.painter().rect_filled(
                egui::Rect::from_min_size(
                    rail.min,
                    egui::vec2(rail.width() * fraction, rail.height()),
                ),
                1,
                if field == Field::Protocol {super::protocol_color(&row.label)} else {theme::ACCENT},
            );
        }
    }
    if response.has_focus() {
        theme::focus(ui.painter(), rect.shrink(2.0));
    }
    if response.hovered() || response.has_focus() {
        // Captured by the owning state through the UI context below.
        ui.ctx()
            .data_mut(|data| data.insert_temp(egui::Id::new("facet-options-hovered"), true));
    }
    if response.clicked() {
        actions.push(Action::Toggle(field, row.value.clone()));
    }
    response
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(if row.stale_counts {
            if lang.is_en() {
                format!("{display_label}\nStatistics unavailable in current snapshot")
            } else {
                format!("{display_label}\n当前快照暂未提供该项统计")
            }
        } else if lang.is_en() {
            format!(
                "{display_label}\nBaseline {} bytes · {} matching frames",
                grouped(row.base_bytes),
                grouped(row.matching_frames)
            )
        } else {
            format!(
                "{display_label}\n基准 {} 字节 · 符合其他条件 {} 帧",
                grouped(row.base_bytes),
                grouped(row.matching_frames)
            )
        });
}

fn grouped(n: u64) -> String {
    theme::grouped_u64(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(
        ctx: &egui::Context,
        state: &mut State,
        model: &Model,
        events: Vec<egui::Event>,
    ) -> (egui::FullOutput, Vec<Action>) {
        let mut actions = Vec::new();
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(900.0, 800.0),
                )),
                events,
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| actions = show(ui, state, model));
            },
        );
        (output, actions)
    }

    fn text_position(output: &egui::FullOutput, expected: &str) -> egui::Pos2 {
        output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == expected => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()).center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing {expected}"))
    }

    fn text_rect(output: &egui::FullOutput, expected: &str) -> egui::Rect {
        output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == expected => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()))
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing {expected}"))
    }

    #[test]
    fn condition_chips_use_human_labels_and_keep_the_resolved_ip_in_the_tooltip() {
        use AddressDirection::{Destination, Either, Source};
        use FilterPredicate as P;

        let ip = "198.51.100.42";
        let hosts = HashMap::from([(ip.to_owned(), "opencode.ai".to_owned())]);
        let resolve = |ip: &str| hosts.get(ip).map(String::as_str);
        let address = |direction| P::Address {
            direction,
            matcher: ip.parse().unwrap(),
        };
        let port = |direction| P::Port {
            direction,
            range: 443..=443,
        };
        let positive = |predicate| FilterCondition {
            relation: FilterRelation::Is,
            predicate,
        };
        for (predicate, expected) in [
            (address(Either), "主机: 198.51.100.42"),
            (address(Source), "源主机: 198.51.100.42"),
            (address(Destination), "目的主机: 198.51.100.42"),
            (P::ProcessName("verge-mihomo".into()), "应用: verge-mihomo"),
            (P::Application(None), "应用: 未归属流量"),
            (P::Unknown(UnknownField::ProcessName), "应用: 未归属流量"),
            (P::Protocol("TCP".into()), "协议: TCP"),
            (port(Source), "源端口: 443"),
            (port(Destination), "目的端口: 443"),
        ] {
            assert_eq!(condition_chip(&positive(predicate), &|_| None).0, expected);
        }
        assert_eq!(
            condition_chip(&positive(address(Either)), &resolve),
            ("主机: opencode.ai".into(), "主机: 198.51.100.42".into())
        );
        let excluded = FilterCondition {
            relation: FilterRelation::IsNot,
            predicate: address(Either),
        };
        let range = positive(P::Port {
            direction: Source,
            range: 80..=443,
        });
        for condition in [excluded, range] {
            let label = condition_chip(&condition, &resolve).0;
            assert!(label.starts_with("条件: "));
            assert!(!label.contains("高级条件"));
        }
        let en = crate::i18n::Language::En;
        assert_eq!(
            condition_chip_localized(en, &positive(address(Either)), &resolve),
            ("Host: opencode.ai".into(), "Host: 198.51.100.42".into())
        );
        assert_eq!(
            condition_chip_localized(en, &positive(address(Source)), &|_| None).0,
            "Src Host: 198.51.100.42"
        );
        assert_eq!(
            condition_chip_localized(en, &positive(address(Destination)), &|_| None).0,
            "Dst Host: 198.51.100.42"
        );
        assert_eq!(
            condition_chip_localized(en, &positive(P::ProcessName("curl".into())), &|_| None).0,
            "App: curl"
        );
        assert_eq!(
            condition_chip_localized(
                en,
                &positive(P::Protocol("Malformed/partial".into())),
                &|_| None
            )
            .0,
            "Protocol: Partial"
        );
    }

    #[test]
    fn compact_panel_bounds_facet_body_and_keeps_header_on_one_row() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut model = Model::default();
        model.fields.insert(
            Field::SourceAddress,
            (0..12)
                .map(|i| OptionRow {
                    value: i.to_string(),
                    label: format!("192.0.2.{i}"),
                    base_bytes: 1,
                    matching_frames: 1,
                    selected: i == 0,
                    stale_counts: false,
                })
                .collect(),
        );
        model.matching_frames = 12;
        let mut state = State::default();
        for width in [330.0, 520.0] {
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 400.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let panel = ui.scope(|ui| {
                            let cap = drawer_height(ui.available_height(), model.indexed, false);
                            ui.set_max_height(cap);
                            show_compact(ui, &mut state, &model)
                        });
                        assert!(
                            panel.response.rect.height() <= 220.0,
                            "{:?}",
                            panel.response.rect
                        );
                    });
                },
            );
            let app = text_position(&output, "应用");
            let endpoints = text_position(&output, "两端");
            let advanced = text_position(&output, "高级筛选…");
            assert!(
                app.x < endpoints.x && endpoints.x < advanced.x,
                "{app:?} {endpoints:?} {advanced:?}"
            );
            assert!((app.y - advanced.y).abs() < 2.0);
            // The persistent selection strip already reports this total.
            assert!(!output.shapes.iter().any(|shape|
                matches!(&shape.shape, egui::Shape::Text(t) if t.galley.text() == "12 帧匹配")
            ));
            assert!(!output.shapes.iter().any(|shape| {
                matches!(&shape.shape, egui::Shape::Text(text) if
                    text.galley.text() == "筛选" || text.galley.text().ends_with('×'))
            }));
        }
    }

    #[test]
    fn inline_chips_stay_on_one_row_and_return_shared_actions() {
        let ctx = egui::Context::default();
        let mut model = Model::default();
        let render = |model: &Model, events| {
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
                        actions = show_inline_active_chips(ui, model);
                    });
                },
            );
            (output, actions)
        };
        let (empty, _) = render(&model, vec![]);
        assert!(!empty
            .shapes
            .iter()
            .any(|shape| matches!(shape.shape, egui::Shape::Text(_))));
        model.fields.insert(
            Field::ProcessName,
            vec![OptionRow {
                value: "process".into(),
                label: "tailscaled".into(),
                base_bytes: 0,
                matching_frames: 0,
                selected: true,
                stale_counts: true,
            }],
        );
        let (output, _) = render(&model, vec![]);
        let chip = text_position(&output, "应用: tailscaled  ×");
        let pin = text_position(&output, "钉选监控");
        let clear = text_position(&output, "清空");
        assert!(chip.x < pin.x && pin.x < clear.x);
        assert!((chip.y - pin.y).abs() < 2.0 && (pin.y - clear.y).abs() < 2.0);
        let pointer = |pressed| egui::Event::PointerButton {
            pos: chip,
            pressed,
            button: egui::PointerButton::Primary,
            modifiers: egui::Modifiers::NONE,
        };
        render(&model, vec![egui::Event::PointerMoved(chip), pointer(true)]);
        let (_, actions) = render(&model, vec![pointer(false)]);
        assert_eq!(
            actions,
            vec![Action::Toggle(Field::ProcessName, "process".into())]
        );
        let pointer = |pressed| egui::Event::PointerButton {
            pos: clear,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(
            &model,
            vec![egui::Event::PointerMoved(clear), pointer(true)],
        );
        let (_, actions) = render(&model, vec![pointer(false)]);
        assert_eq!(actions, vec![Action::ClearAll]);
        let pointer = |pressed| egui::Event::PointerButton {
            pos: pin,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(
            &model,
            vec![egui::Event::PointerMoved(pin), pointer(true)],
        );
        let (_, actions) = render(&model, vec![pointer(false)]);
        assert_eq!(actions, vec![Action::AddTrack]);
    }

    #[test]
    fn category_indicators_follow_applied_fields_even_without_rows() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let mut model = Model::default();
        model.active_fields.insert(Field::SourceMac);
        assert!(has_any(&model, page_fields(Page::Endpoints)));
        assert!(has_any(&model, &[Field::SourceMac, Field::DestinationMac]));
        assert!(!has_any(
            &model,
            &[Field::SourceAddress, Field::DestinationAddress]
        ));
        assert!(!has_any(&model, page_fields(Page::Protocol)));
        let (output, _) = frame(&ctx, &mut state, &model, vec![]);
        assert!(output.shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::Shape::Circle(circle) if circle.fill == theme::ACCENT)
        }));
    }

    #[test]
    fn narrow_filter_header_wraps_controls_without_overlap_or_overflow() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(210.0, 300.0));
        let model = Model::default();
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    filter_header(ui, &model, false, false, &mut Vec::new());
                });
            },
        );
        let title = text_rect(&output, "筛选");
        let add = text_rect(&output, "钉选监控");
        let clear = text_rect(&output, "清除快捷条件");
        let advanced = text_rect(&output, "高级筛选…");
        let actions_top = add.top().min(clear.top());
        assert!(!title.intersects(add));
        assert!(!title.intersects(clear));
        assert!(!title.intersects(advanced));
        assert!(!add.intersects(clear));
        assert!((0.0..50.0).contains(&(actions_top - title.bottom())));
        assert!(screen.contains(add.min) && screen.contains(add.max));
        assert!(screen.contains(clear.min) && screen.contains(clear.max));
        assert!(screen.contains(advanced.min) && screen.contains(advanced.max));
    }

    #[test]
    fn keyboard_focus_keeps_row_interaction_locked() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let mut model = Model::default();
        model.fields.insert(
            Field::SourceAddress,
            vec![OptionRow {
                value: "source".into(),
                label: "192.0.2.1".into(),
                base_bytes: 200,
                matching_frames: 5,
                selected: false,
                stale_counts: false,
            }],
        );
        let tab = |pressed| egui::Event::Key {
            key: egui::Key::Tab,
            physical_key: Some(egui::Key::Tab),
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        for _ in 0..40 {
            frame(&ctx, &mut state, &model, vec![tab(true)]);
            frame(&ctx, &mut state, &model, vec![tab(false)]);
            if state.interacting_options {
                break;
            }
        }
        assert!(state.interacting_options);
    }

    #[test]
    fn empty_filters_omit_placeholder_chrome_and_show_track_conditions_when_present() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let empty_model = Model::default();
        let (empty_output, _) = frame(&ctx, &mut state, &empty_model, vec![]);
        for removed in ["当前条件", "全部通信", "轨道范围"] {
            assert!(
                !empty_output.shapes.iter().any(|shape| matches!(
                    &shape.shape,
                    egui::Shape::Text(text) if text.galley.text() == removed
                )),
                "unexpected placeholder label: {removed}"
            );
        }
        let filter = crate::source::packet_filter::PacketFilterSet::new(
            crate::source::packet_filter::FilterMode::All,
            vec![crate::source::packet_filter::FilterCondition {
                relation: crate::source::packet_filter::FilterRelation::Is,
                predicate: crate::source::packet_filter::FilterPredicate::Protocol("tcp".into()),
            }],
        )
        .unwrap();
        let model = Model {
            track_filter: Some(filter),
            ..Default::default()
        };
        let (output, _) = frame(&ctx, &mut state, &model, vec![]);
        text_position(&output, "轨道条件");
        assert!(!output.shapes.iter().any(|shape| matches!(
            &shape.shape,
            egui::Shape::Text(text) if text.galley.text() == "轨道范围"
        )));
    }

    #[test]
    fn pending_preserves_snapshot_rows_and_summary_geometry() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let mut model = Model {
            matching_frames: 9,
            pending: true,
            has_snapshot: true,
            ..Default::default()
        };
        model.fields.insert(
            Field::SourceAddress,
            vec![OptionRow {
                value: "source".into(),
                label: "192.0.2.1".into(),
                base_bytes: 200,
                matching_frames: 9,
                selected: true,
                stale_counts: false,
            }],
        );
        let (output, _) = frame(&ctx, &mut state, &model, vec![]);
        let option = text_rect(&output, "192.0.2.1");
        let stale_count = text_rect(&output, "9 帧匹配");
        text_position(&output, "更新中");
        let pending_header = text_rect(&output, "筛选");
        assert!(model.fields[&Field::SourceAddress][0].selected);
        model.pending = false;
        let (output, _) = frame(&ctx, &mut state, &model, vec![]);
        assert_eq!(text_rect(&output, "192.0.2.1").min, option.min);
        assert_eq!(text_rect(&output, "9 帧匹配").min, stale_count.min);
        assert_eq!(text_rect(&output, "筛选").min, pending_header.min);
        text_position(&output, "9 帧匹配");
    }

    #[test]
    fn initial_pending_has_compact_status_in_the_count_row() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let model = Model {
            pending: true,
            ..Default::default()
        };
        let (output, _) = frame(&ctx, &mut state, &model, vec![]);
        let status = text_rect(&output, "正在计算…");
        let header = text_rect(&output, "筛选");
        assert!(status.center().y > header.center().y);
        let finished = Model {
            has_snapshot: true,
            ..Default::default()
        };
        let (output, _) = frame(&ctx, &mut state, &finished, vec![]);
        assert_eq!(status.min, text_rect(&output, "0 帧匹配").min);
        assert!(!output.shapes.iter().any(|shape| matches!(
            &shape.shape, egui::Shape::Text(text) if text.galley.text() == "请调整筛选条件或时间范围"
        )));
    }

    #[test]
    fn caveat_marker_and_zero_result_help_keep_summary_geometry_stable() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let mut model = Model {
            has_snapshot: true,
            partial: true,
            missing_lengths: 1,
            ..Default::default()
        };
        let (fresh, _) = frame(&ctx, &mut state, &model, vec![]);
        let count = text_rect(&fresh, "0 帧匹配");
        let marker = text_rect(&fresh, "部分");
        let header = text_rect(&fresh, "筛选");
        assert!(count.top() <= marker.center().y && marker.center().y <= count.bottom());
        assert!(marker.left() >= count.right());
        assert!(!fresh.shapes.iter().any(|shape| matches!(
            &shape.shape, egui::Shape::Text(text) if text.galley.text() == "请调整筛选条件或时间范围"
        )));

        model.pending = true;
        let (pending, _) = frame(&ctx, &mut state, &model, vec![]);
        assert_eq!(text_rect(&pending, "0 帧匹配").min, count.min);
        assert_eq!(text_rect(&pending, "部分").min, marker.min);
        assert_eq!(text_rect(&pending, "筛选").min, header.min);
        assert!(!pending.shapes.iter().any(|shape| matches!(
            &shape.shape, egui::Shape::Text(text) if text.galley.text() == "请调整筛选条件或时间范围"
        )));
    }

    #[test]
    fn condition_actions_follow_current_selections_even_while_pending() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let mut model = Model {
            pending: true,
            ..Default::default()
        };
        fn click(
            ctx: &egui::Context,
            state: &mut State,
            model: &Model,
            label: &str,
        ) -> Vec<Action> {
            let (output, _) = frame(ctx, state, model, vec![]);
            let pos = text_position(&output, label);
            let pointer = |pressed| egui::Event::PointerButton {
                pos,
                pressed,
                button: egui::PointerButton::Primary,
                modifiers: egui::Modifiers::NONE,
            };
            frame(
                ctx,
                state,
                model,
                vec![egui::Event::PointerMoved(pos), pointer(true)],
            );
            frame(ctx, state, model, vec![pointer(false)]).1
        }
        assert!(!click(&ctx, &mut state, &model, "清除快捷条件").contains(&Action::ClearFacets));
        assert!(!click(&ctx, &mut state, &model, "钉选监控").contains(&Action::AddTrack));
        model.advanced = PacketFilterSet::from_rows(vec![vec![FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::TextContains("dns".into()),
        }]])
        .unwrap();
        assert!(!click(&ctx, &mut state, &model, "清除快捷条件").contains(&Action::ClearFacets));
        assert!(click(&ctx, &mut state, &model, "钉选监控").contains(&Action::AddTrack));
        model.advanced = PacketFilterSet::default();
        model.fields.insert(
            Field::SourceAddress,
            vec![OptionRow {
                value: "ip".into(),
                label: "192.0.2.1".into(),
                base_bytes: 1,
                matching_frames: 0,
                selected: true,
                stale_counts: false,
            }],
        );
        assert!(click(&ctx, &mut state, &model, "清除快捷条件").contains(&Action::ClearFacets));
        assert!(click(&ctx, &mut state, &model, "钉选监控").contains(&Action::AddTrack));
    }

    #[test]
    fn facet_bars_scale_by_matching_frames_and_omit_zero_match_fill() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let mut model = Model {
            has_snapshot: true,
            matching_frames: 15,
            ..Default::default()
        };
        model.fields.insert(
            Field::SourceAddress,
            vec![
                OptionRow {
                    value: "a".into(),
                    label: "192.0.2.10".into(),
                    base_bytes: 1_000,
                    matching_frames: 10,
                    selected: false,
                    stale_counts: false,
                },
                OptionRow {
                    value: "b".into(),
                    label: "192.0.2.20".into(),
                    base_bytes: 100_000,
                    matching_frames: 5,
                    selected: false,
                    stale_counts: false,
                },
                OptionRow {
                    value: "c".into(),
                    label: "192.0.2.30".into(),
                    base_bytes: 500_000,
                    matching_frames: 0,
                    selected: false,
                    stale_counts: false,
                },
            ],
        );
        let (output, _) = frame(&ctx, &mut state, &model, vec![]);
        let rails: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect)
                    if rect.fill == theme::HAIRLINE && (rect.rect.height() - 3.0).abs() < 0.2 =>
                {
                    Some(rect.rect)
                }
                _ => None,
            })
            .collect();
        let fills: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Rect(rect)
                    if rect.fill == theme::ACCENT && (rect.rect.height() - 3.0).abs() < 0.2 =>
                {
                    Some(rect.rect)
                }
                _ => None,
            })
            .collect();
        assert_eq!(rails.len(), 3, "every row draws a subtle hairline rail");
        assert_eq!(
            fills.len(),
            2,
            "0-matching row must draw zero accent bar fill"
        );
        let full_width = rails[0].width();
        assert!((fills[0].width() - full_width).abs() < 0.5);
        assert!((fills[1].width() - full_width * 0.5).abs() < 0.5);
        // 0-matching unselected row dims its label color to MUTED.
        let zero_label_color = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == "192.0.2.30" => {
                    Some(text.override_text_color.or_else(|| {
                        text.galley
                            .job
                            .sections
                            .first()
                            .map(|section| section.format.color)
                    }))
                }
                _ => None,
            })
            .flatten();
        assert_eq!(zero_label_color, Some(theme::MUTED));
    }

    #[test]
    fn chip_right_click_and_alt_click_emit_flip_chip_action() {
        let ctx = egui::Context::default();
        let mut model = Model::default();
        model.fields.insert(
            Field::Protocol,
            vec![OptionRow {
                value: "proto-dns".into(),
                label: "DNS".into(),
                base_bytes: 0,
                matching_frames: 0,
                selected: true,
                stale_counts: true,
            }],
        );
        model.advanced = PacketFilterSet::from_rows(vec![vec![FilterCondition {
            relation: FilterRelation::IsNot,
            predicate: FilterPredicate::ProcessName("WeType".into()),
        }]])
        .unwrap();
        let render = |events| {
            let mut actions = Vec::new();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(720.0, 220.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        actions = show_inline_active_chips(ui, &model);
                    });
                },
            );
            (output, actions)
        };
        let (output, _) = render(vec![]);
        let dns_chip = text_position(&output, "协议: DNS  ×");
        let adv_chip = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text().contains("WeType") => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()).center())
                }
                _ => None,
            })
            .expect("advanced exclusion chip");

        // Right-click on facet chip emits FlipChip(Facet).
        let click = |pos, button, modifiers| {
            let event = |pressed| egui::Event::PointerButton {
                pos,
                button,
                pressed,
                modifiers,
            };
            render(vec![egui::Event::PointerMoved(pos), event(true)]);
            render(vec![event(false)]).1
        };
        assert_eq!(
            click(dns_chip, egui::PointerButton::Secondary, egui::Modifiers::NONE),
            vec![Action::FlipChip(ChipKey::Facet(
                Field::Protocol,
                "proto-dns".into()
            ))]
        );
        // Alt+primary-click on facet chip also emits FlipChip(Facet) without removing.
        assert_eq!(
            click(dns_chip, egui::PointerButton::Primary, egui::Modifiers::ALT),
            vec![Action::FlipChip(ChipKey::Facet(
                Field::Protocol,
                "proto-dns".into()
            ))]
        );
        // Right-click on advanced chip emits FlipChip(Advanced).
        assert_eq!(
            click(adv_chip, egui::PointerButton::Secondary, egui::Modifiers::NONE),
            vec![Action::FlipChip(ChipKey::Advanced(0, 0))]
        );
    }

    #[test]
    fn field_list_renders_cleanly_with_4096_rows() {
        let ctx = egui::Context::default();
        theme::install_numeric_font(&ctx);
        let mut state = State::default();
        let mut model = Model {
            has_snapshot: true,
            matching_frames: 4_096 * 100,
            ..Default::default()
        };
        let make_rows = |prefix: &str| -> Vec<OptionRow> {
            (0..4_096u64)
                .map(|i| OptionRow {
                    value: format!("{prefix}-{i}"),
                    label: format!("{prefix}.{}.{}", (i / 256) % 256, i % 256),
                    base_bytes: (4_096 - i) * 1_024,
                    matching_frames: (4_096 - i) * 100,
                    selected: i == 2_048,
                    stale_counts: false,
                })
                .collect()
        };
        model
            .fields
            .insert(Field::SourceAddress, make_rows("10.0"));
        model
            .fields
            .insert(Field::DestinationAddress, make_rows("192.168"));

        let (output, actions) = frame(&ctx, &mut state, &model, vec![]);
        assert!(
            actions
                .iter()
                .all(|action| matches!(action, Action::EditAdvanced(_, false)))
        );
        // Top row, selected overflow row, and "更多" button all render cleanly.
        let texts: Vec<_> = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some((text.galley.text().to_owned(), text.galley.elided)),
                _ => None,
            })
            .collect();
        assert!(texts.iter().any(|(t, _)| t == "10.0.0.0"));
        assert!(texts.iter().any(|(t, _)| t == "10.0.8.0"));
        assert!(texts.iter().any(|(t, _)| t == "192.168.0.0"));
        assert!(texts.iter().any(|(t, _)| t == "更多（4088）"));
        // Max count label fits without ellipsis.
        assert!(
            texts
                .iter()
                .any(|(t, elided)| t == "409,600" && !elided),
            "formatted max count should render without elision"
        );
    }

    #[test]
    fn condition_and_compound_chips_localize_bidirectionally() {
        use crate::i18n::Language;
        use crate::source::packet_filter::{
            DecodedField, FilterCondition, FilterPredicate, FilterRelation,
        };

        let excluded_dns = FilterCondition {
            relation: FilterRelation::IsNot,
            predicate: FilterPredicate::Protocol("DNS".into()),
        };
        let (en_label, en_detail) =
            condition_chip_localized(Language::En, &excluded_dns, &|_| None);
        assert_eq!(en_label, "Rule: Protocol is not DNS");
        assert_eq!(en_detail, "Protocol is not DNS");
        let (zh_label, zh_detail) =
            condition_chip_localized(Language::ZhCn, &excluded_dns, &|_| None);
        assert_eq!(zh_label, "条件: 协议 不等于 DNS");
        assert_eq!(zh_detail, "协议 不等于 DNS");

        let sni = FilterCondition {
            relation: FilterRelation::Is,
            predicate: DecodedField::TlsSni.predicate("TLS SNI", "example.com"),
        };
        let compound = PacketFilterSet::from_rows(vec![
            vec![excluded_dns, sni],
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("TCP".into()),
            }],
        ])
        .unwrap();
        let model = Model {
            advanced: compound,
            ..Model::default()
        };
        let en_chips = selected_chips_localized(Language::En, &model, &|_| None);
        assert_eq!(
            en_chips[0].text,
            "Rule: (Protocol is not DNS AND Server Name (TLS SNI) is example.com) OR Protocol is TCP"
        );
        let zh_chips = selected_chips_localized(Language::ZhCn, &model, &|_| None);
        assert_eq!(
            zh_chips[0].text,
            "条件: （协议 不等于 DNS 且 服务器名称（TLS SNI） 等于 example.com） 或 协议 等于 TCP"
        );
    }
}
