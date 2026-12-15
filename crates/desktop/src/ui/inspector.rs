use super::*;
use crate::theme;
use egui::{Align, Align2, FontId, Id, Response, Ui, WidgetInfo, WidgetType};
use protocol_analyzer_core::{
    l7::{L7Field, L7Layer, L7Protocol},
    BitField, ProtocolKind, ProtocolLayer,
};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    sync::Arc,
};

#[path = "inspector_analysis.rs"]
mod inspector_analysis;
#[path = "inspector_flow.rs"]
mod inspector_flow;
#[path = "inspector_stream.rs"]
mod inspector_stream;
pub(super) use inspector_analysis::{build_paged_range_summary_markdown, escape_md_text, PagedRangeSummaryInput};
pub(super) use inspector_analysis::{AnalysisMode, MarkdownReport};

#[cfg(test)]
pub(super) use inspector_analysis::{build_markdown_report, completed_analysis};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReportAction {
    CopyReportMarkdown,
    ExportReportMarkdown,
}

const EDGE: f32 = 14.0;
const FIELD_HEIGHT: f32 = 22.0;
const FIELD_HEADER_HEIGHT: f32 = 24.0;
const BIT_FIELD_HEIGHT: f32 = 19.0;
const GROUP_HEIGHT: f32 = 25.0;
const HEX_HEIGHT: f32 = 19.0;
const SPLITTER_HEIGHT: f32 = 9.0;
const DEFAULT_INSPECTOR_SPLIT: f32 = 0.56;
const NARROW_FIELDS_WIDTH: f32 = 420.0;
const FIELD_FOOTER_HEIGHT: f32 = 23.0;
const RAW_BYTES_COLLAPSED_BAR_HEIGHT: f32 = 28.0;
pub(in crate::analyzer) const RAW_BYTES_DRAWER_ID_KEY: &str = "raw-bytes-drawer-open";
pub(in crate::analyzer) const COPY_TOAST_KEY: &str = "inspector-copy-toast";

fn copy_with_feedback(ctx: &egui::Context, text: String, label: &'static str) {
    theme::copy_with_toast(ctx, text, label);
    ctx.data_mut(|data| data.insert_temp(egui::Id::new(COPY_TOAST_KEY), label.to_owned()));
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::analyzer) enum InspectorUiAction {
    FilterCondition(crate::source::packet_filter::FilterCondition),
    #[allow(dead_code)]
    FilterFlow(protocol_analyzer_core::TransportFlowKey),
    #[allow(dead_code)]
    FilterEndpoints {
        protocol: String,
        a: String,
        b: String,
    },
    SwitchToPackets,
}

const INSPECTOR_UI_ACTIONS_ID: &str = "inspector-ui-actions-queue";

pub(super) fn push_inspector_action(ctx: &egui::Context, action: InspectorUiAction) {
    let id = egui::Id::new(INSPECTOR_UI_ACTIONS_ID);
    ctx.data_mut(|data| {
        data.get_temp_mut_or_default::<Vec<InspectorUiAction>>(id)
            .push(action);
    });
    ctx.request_repaint();
}

pub(in crate::analyzer) fn take_inspector_actions(ctx: &egui::Context) -> Vec<InspectorUiAction> {
    let id = egui::Id::new(INSPECTOR_UI_ACTIONS_ID);
    ctx.data_mut(|data| {
        data.remove_temp::<Vec<InspectorUiAction>>(id)
            .unwrap_or_default()
    })
}

/// Build a `LayoutJob` that renders ASCII numeric runs in `theme::numeric(size)`
/// (tabular figures) while keeping CJK/prose in the proportional font so live
/// counters, byte counts, and RTTs never horizontally shake adjacent text.
pub(super) fn tabular_text_job(text: &str, size: f32, color: Color32) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    let num_fmt = egui::TextFormat::simple(theme::numeric(size), color);
    let prose_fmt = egui::TextFormat::simple(FontId::proportional(size), color);
    let is_num_char =
        |c: char| c.is_ascii_digit() || matches!(c, '#' | '/' | '.' | ',' | '%' | '+' | '-');
    let mut start = 0;
    let mut current_num: Option<bool> = None;
    for (idx, ch) in text.char_indices() {
        let num = is_num_char(ch);
        if let Some(prev) = current_num {
            if prev != num {
                job.append(
                    &text[start..idx],
                    0.0,
                    if prev {
                        num_fmt.clone()
                    } else {
                        prose_fmt.clone()
                    },
                );
                start = idx;
                current_num = Some(num);
            }
        } else {
            current_num = Some(num);
        }
    }
    if start < text.len() {
        let prev = current_num.unwrap_or(false);
        job.append(&text[start..], 0.0, if prev { num_fmt } else { prose_fmt });
    }
    job
}

pub(super) use crate::source::packet_filter::detect_l7;
use crate::source::packet_filter::{extract_transport_payload, quoted_layer};

fn l7_protocol_color(protocol: L7Protocol) -> Color32 {
    theme::l7_protocol_color(protocol)
}

fn l7_group_title(layer: &L7Layer) -> &'static str {
    match layer.protocol {
        L7Protocol::Dns => "DNS",
        L7Protocol::Mdns => "mDNS",
        L7Protocol::Tls => "TLS",
        L7Protocol::Http => "HTTP/1.x",
        L7Protocol::Quic => "QUIC",
        L7Protocol::Dhcp => "DHCP",
        L7Protocol::Dhcpv6 => "DHCPv6",
        L7Protocol::Ntp => "NTP",
    }
}

#[derive(Clone, Copy, Default)]
enum InspectorFilterScope {
    #[default]
    Session,
    // Local history and remote workbench_v2 share the same query compiler.
    Indexed,
    RemotePaged,
    RemoteHeaders,
}

#[derive(Clone, Default)]
struct PacketInspector {
    frame: Option<(u64, usize)>,
    frame_raw_len: usize,
    filter_scope: InspectorFilterScope,
    field: Option<usize>,
    selected_bit: Option<(usize, usize)>,
    field_focus: Option<(usize, Id)>,
    related: Vec<usize>,
    span: Option<(usize, usize)>,
    byte_selection: Option<ByteSelection>,
    byte_drag: Option<ByteDrag>,
    byte_layout: Option<ByteHitLayout>,
    index: Option<Arc<FieldIndex>>,
    first_byte: usize,
    row_width: usize,
    focus_hex_expand: bool,
}

impl PacketInspector {
    fn select_bytes(&mut self, selection: ByteSelection, index: &FieldIndex) -> Option<usize> {
        let field = index.field_at(selection.head);
        self.field = field;
        self.selected_bit = None;
        self.related = index.in_span(selection.span());
        self.byte_selection = Some(selection);
        field
    }

    fn select_field(&mut self, field: Option<usize>) {
        self.field = field;
        self.selected_bit = None;
        self.related.clear();
        self.byte_selection = None;
        self.byte_drag = None;
    }

    fn select_bit(&mut self, parent_field: usize, bit_index: usize) {
        self.field = Some(parent_field);
        self.selected_bit = Some((parent_field, bit_index));
        self.related.clear();
        self.byte_selection = None;
        self.byte_drag = None;
    }
}

#[derive(Clone, Copy)]
struct ByteSelection {
    anchor: usize,
    head: usize,
}

impl ByteSelection {
    fn span(self) -> (usize, usize) {
        (
            self.anchor.min(self.head),
            self.anchor.abs_diff(self.head) + 1,
        )
    }
}

#[derive(Clone, Copy)]
struct ByteDrag {
    lane: ByteLane,
    manual: bool,
}

struct ByteInput {
    selection: ByteSelection,
    whole_field: bool,
    follow: Option<usize>,
}

struct FieldSegment {
    bytes: Range<usize>,
    owner: usize,
}

struct FieldIndex {
    extra: Vec<source::Field>,
    l7_fields: Vec<source::Field>,
    l7_depths: Vec<usize>,
    l7_layer: Option<L7Layer>,
    field_bits: BTreeMap<usize, Vec<BitField>>,
    gaps: Vec<source::Field>,
    segments: Vec<FieldSegment>,
    group_fields: Vec<Vec<usize>>,
}

fn append_l7_fields(
    fields: &[L7Field],
    depth: usize,
    rows: &mut Vec<source::Field>,
    depths: &mut Vec<usize>,
) {
    for field in fields {
        rows.push(source::Field {
            name: field.name.clone(),
            value: field.value.clone(),
            offset: field.offset,
            len: field.len,
        });
        depths.push(depth);
        append_l7_fields(&field.children, depth + 1, rows, depths);
    }
}

impl FieldIndex {
    fn new(fields: &[source::Field], layers: &[ProtocolLayer], raw: &[u8]) -> Self {
        let raw_len = raw.len();
        let mut owners = vec![None; fields.len()];
        let mut depths = Vec::with_capacity(layers.len());
        let mut field_bits: BTreeMap<usize, Vec<BitField>> = BTreeMap::new();
        for (index, layer) in layers.iter().enumerate() {
            let depth = layer
                .parent
                .filter(|&parent| parent < index)
                .map_or(1, |parent| depths[parent] + 1);
            depths.push(depth);
            for &field in &layer.field_indices {
                if let Some(owner) = owners.get_mut(field) {
                    if owner.is_none_or(|previous| depth > depths[previous]) {
                        *owner = Some(index);
                    }
                }
            }
            for bit in &layer.bit_fields {
                field_bits
                    .entry(bit.field_index)
                    .or_default()
                    .push(bit.clone());
            }
        }
        let max_depth = depths.iter().copied().max().unwrap_or(0);
        let (udp_group, extra) = protocol_analyzer_core::inspect_udp_fields(raw, layers).unzip();
        let extra = extra.unwrap_or_default();
        owners.resize(fields.len() + extra.len(), udp_group);

        let l7_layer = detect_l7(raw, layers);
        let mut l7_fields = Vec::new();
        let mut l7_depths = Vec::new();
        if let Some(l7) = &l7_layer {
            append_l7_fields(&l7.fields, 0, &mut l7_fields, &mut l7_depths);
        }
        let l7_group_index = layers.len();
        let unassigned_group_index = layers.len() + 1;
        let gap_group_index = layers.len() + 2;
        owners.resize(
            fields.len() + extra.len() + l7_fields.len(),
            Some(l7_group_index),
        );

        let mut group_fields = vec![Vec::new(); layers.len() + 3];
        let mut events = Vec::new();
        for (field_index, field) in fields.iter().chain(&extra).chain(&l7_fields).enumerate() {
            let owner = owners[field_index];
            let target_group = owner.unwrap_or(unassigned_group_index);
            group_fields[target_group].push(field_index);
            if let Some((start, len)) = capture_span(Some((field.offset, field.len)), raw_len) {
                let layer_depth = match owner {
                    Some(layer) if layer < layers.len() => depths[layer],
                    Some(_) => max_depth + 1 + l7_depths[field_index - fields.len() - extra.len()],
                    None => 0,
                };
                // A byte hit has no bit coordinate. Equal spans in the same layer
                // resolve to the first row, while direct row clicks keep their identity.
                let rank = (Reverse(layer_depth), field.len, field_index);
                events.push((start, true, rank));
                events.push((start + len, false, rank));
            }
        }
        events.sort_unstable();
        let mut active = BTreeSet::new();
        let mut gaps = Vec::new();
        let mut segments: Vec<FieldSegment> = Vec::new();
        let mut start = 0;
        let mut intervals = events.into_iter().peekable();
        loop {
            let end = intervals
                .peek()
                .map_or(raw_len, |(position, _, _)| *position);
            if end > start {
                let owner = active
                    .first()
                    .map(|&(_, _, field)| field)
                    .unwrap_or_else(|| {
                        let index = owners.len() + gaps.len();
                        gaps.push(source::Field {
                            name: "未解析字节".into(),
                            value: "—".into(),
                            offset: start,
                            len: end - start,
                        });
                        group_fields[gap_group_index].push(index);
                        index
                    });
                if let Some(previous) = segments
                    .last_mut()
                    .filter(|previous| previous.owner == owner)
                {
                    previous.bytes.end = end;
                } else {
                    segments.push(FieldSegment {
                        bytes: start..end,
                        owner,
                    });
                }
            }
            if end == raw_len {
                break;
            }
            while let Some((_, entering, rank)) = intervals.next_if(|event| event.0 == end) {
                if entering {
                    active.insert(rank);
                } else {
                    active.remove(&rank);
                }
            }
            start = end;
        }
        Self {
            extra,
            l7_fields,
            l7_depths,
            l7_layer,
            field_bits,
            gaps,
            segments,
            group_fields,
        }
    }

    fn decoded_count(&self, base_len: usize) -> usize {
        base_len + self.extra.len() + self.l7_fields.len()
    }

    fn field_indent(&self, base_len: usize, field: usize) -> usize {
        field
            .checked_sub(base_len + self.extra.len())
            .and_then(|index| self.l7_depths.get(index))
            .copied()
            .unwrap_or(0)
    }

    fn field_at(&self, byte: usize) -> Option<usize> {
        let index = self
            .segments
            .partition_point(|segment| segment.bytes.end <= byte);
        self.segments.get(index).map(|segment| segment.owner)
    }

    fn in_span(&self, (start, len): (usize, usize)) -> Vec<usize> {
        let index = self
            .segments
            .partition_point(|segment| segment.bytes.end <= start);
        let mut fields: Vec<_> = self.segments[index..]
            .iter()
            .take_while(|segment| segment.bytes.start < start + len)
            .map(|segment| segment.owner)
            .collect();
        fields.sort_unstable();
        fields.dedup();
        fields
    }
}

pub(super) fn panel_frame() -> egui::Frame {
    egui::Frame::new().fill(theme::CANVAS)
}

pub(super) fn release_cache(ctx: &egui::Context, ui_id: Id) {
    let state_id = ui_id.with("packet-inspector-state");
    ctx.data_mut(|data| {
        if let Some(mut state) = data.remove_temp::<PacketInspector>(state_id) {
            state.index = None;
            state.byte_layout = None;
            state.byte_drag = None;
            data.insert_temp(state_id, state);
        }
    });
    inspector_flow::clear_state(ctx, ui_id);
}

impl Analyzer {
    pub(super) fn inspector(&mut self, ui: &mut Ui) {
        let cache_released_id = ui.make_persistent_id("inspector-cache-released");
        if !self.drawer_open {
            if !ui.data(|data| data.get_temp::<bool>(cache_released_id).unwrap_or(false)) {
                release_cache(ui.ctx(), ui.id());
                ui.data_mut(|data| data.insert_temp(cache_released_id, true));
            }
            return;
        }
        ui.data_mut(|data| data.remove_temp::<bool>(cache_released_id));
        self.inspector_contents(ui);
    }

    pub(super) fn inspector_contents(&mut self, ui: &mut Ui) {
        ui.painter().rect_filled(ui.max_rect(), 0, theme::CANVAS);
        ui.spacing_mut().item_spacing.y = 0.0;
        let has_events = self.journey.as_ref().is_some_and(|j| !j.events.is_empty());
        let has_report = self.observed_report().is_some();
        if (self.inspector_tab == InspectorTab::Journey && !has_events)
            || (self.inspector_tab == InspectorTab::Retis && !has_report)
        {
            self.inspector_tab = InspectorTab::Packet;
        }
        if self.selected.is_none() && self.inspector_tab == InspectorTab::Packet {
            self.inspector_mode_bar(ui);
            if self.show_analysis_inspector(ui) {
                return;
            }
        } else if self.inspector_tab == InspectorTab::Packet {
            self.unified_packet_header(ui);
            if self.analysis_return(ui) {
                return;
            }
        } else {
            self.inspector_mode_bar(ui);
            let lang = crate::i18n::current(ui.ctx());
            let (title, summary) = match self.inspector_tab {
                InspectorTab::Journey => (
                    crate::i18n::t(lang, "App Events", "应用事件"),
                    crate::i18n::t(
                        lang,
                        "Local process events · System clock",
                        "本机进程记录 · 系统时钟",
                    ),
                ),
                InspectorTab::Retis => (
                    crate::i18n::t(lang, "Kernel Report", "内核报告"),
                    crate::i18n::t(lang, "Retis observations", "Retis 观测记录"),
                ),
                InspectorTab::Packet => unreachable!(),
            };
            summary_header(ui, title, summary, None);
        }
        if has_events || has_report {
            inspector_tabs(ui, &mut self.inspector_tab, has_events, has_report);
        }
        if self.inspector_tab != InspectorTab::Packet {
            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 5.0);
                    self.inspector_evidence(ui);
                });
            return;
        }
        if let Some(index) = self.selected {
            self.show_remote_hydration_note(ui, index);
        }
        let relations = self
            .detail_snapshot
            .as_ref()
            .is_some_and(|packet| Some(packet.index) == self.selected)
            .then(|| self.current_relations(ui.ctx()));
        let Some(packet) = self
            .detail_snapshot
            .as_ref()
            .filter(|packet| Some(packet.index) == self.selected)
        else {
            let lang = crate::i18n::current(ui.ctx());
            ui.add_space(12.0);
            let message = match self.selected {
                Some(index) => self.frame_loading_message_localized(lang, index),
                None => crate::i18n::t(
                    lang,
                    "Select a packet from the list.",
                    "从工作台的报文列表选择一条记录。",
                )
                .to_owned(),
            };
            if let Some((index, error)) = self.selected.zip(
                self.viewport_provider
                    .as_ref()
                    .and_then(|provider| provider.error.as_deref()),
            ) {
                let title = if lang.is_en() {
                    format!("Unable to load frame #{} details", self.remote_packet_id(index))
                } else {
                    format!("无法读取帧 #{} 详情", self.remote_packet_id(index))
                };
                theme::show_ui_issue(
                    ui,
                    ("paged-inspector-error", index),
                    &theme::UiIssue {
                        title,
                        guidance: None,
                        technical_detail: Some(error.to_owned()),
                    },
                    None,
                );
            } else if self.selected.is_none() {
                theme::surfaces::empty_state(ui, &message, None);
            } else {
                pane_message(ui, &message, false);
            }
            if self.selected.is_none() {
                ui.vertical_centered(|ui| {
                    if ui
                        .add(theme::compact_button(crate::i18n::t(
                            lang,
                            "Switch to Packets",
                            "切换到报文列表",
                        )))
                        .on_hover_text(crate::i18n::t(
                            lang,
                            "Switch to the packet list to select a frame",
                            "切换到工作台报文列表选择要查看的帧",
                        ))
                        .clicked()
                    {
                        push_inspector_action(ui.ctx(), InspectorUiAction::SwitchToPackets);
                    }
                });
            }
            return;
        };
        let embedded = self.use_embedded_inspector();
        let has_flow = packet_list::is_stream_protocol(&packet.protocol);
        if std::mem::take(&mut self.pending_open_stream_disclosure) && has_flow {
            let flow_id = ui.make_persistent_id("same-flow-disclosure");
            ui.data_mut(|data| data.insert_temp(flow_id, true));
        }
        let lang = crate::i18n::current(ui.ctx());
        let stream_label = has_flow.then(|| {
            packet_list::stream_action_label_localized(
                lang,
                self.viewport_provider.is_some()
                    || self.remote_hydration.body_omitted.get(packet.index) == Some(&true),
            )
        });
        let (meta_id, meta_open) = packet_disclosure_bar(
            ui,
            packet,
            embedded,
            self.packet_from_analysis,
            stream_label,
        );
        let causal = relations
            .as_deref()
            .and_then(|relations| relations.causal_link(packet.index))
            .and_then(|link| {
                let peer = link.peer_index;
                if self.remote_base_offset == 0 {
                    show_causal_link_strip(ui, &link.label, peer)
                } else {
                    let label = link.label.replacen(
                        &format!("#{}", peer + 1),
                        &format!("#{}", self.remote_packet_id(peer)),
                        1,
                    );
                    show_causal_link_strip(ui, &label, peer)
                }
            });
        animated_disclosure(ui, meta_id, meta_open, |ui| {
            packet_metadata_body(ui, packet, self.inspector_filter_scope(packet));
        });
        // The detached viewer and embedded pane both run on the UI thread.
        // Only the expanded section needs the indexed neighbours. Opening a
        // packet, inspecting a byte, or receiving a new watermark must not
        // start an unrelated flow search.
        if has_flow && self.drawer_open {
            let flow_id = ui.make_persistent_id("same-flow-disclosure");
            if ui.data(|data| data.get_temp::<bool>(flow_id)) == Some(true) {
                if let Some(provider) = self.viewport_provider.as_mut().filter(|p| p.is_local()) {
                    let id = packet.index as u64 + 1;
                    if provider.error.is_none()
                        && provider.detail.as_ref().is_some_and(|d| d.row.packet_id == id)
                        && matches!(provider.local_flow_snapshot(id), (None, false))
                    {
                        provider.request_local_flow(id);
                        ui.ctx().request_repaint_of(egui::ViewportId::ROOT);
                    }
                }
            }
        }
        let related = match has_flow.then(|| self.inspector_flow(ui, packet)).flatten() {
            Some(inspector_flow::FlowAction::Open(id)) => Some(id),
            Some(inspector_flow::FlowAction::Refresh(id)) => {
                if let Some(provider) = self.viewport_provider.as_mut() {
                    provider.request_local_flow(id);
                    ui.ctx().request_repaint_of(egui::ViewportId::ROOT);
                }
                None
            }
            None => None,
        };
        self.packet_inspector_panes(ui);
        if let Some(id) = causal.or(related) {
            if causal.is_some() {
                self.pending_scroll_to_selected = Some(id);
            }
            self.open_inspector_frame(id, self.packet_from_analysis);
            self.maybe_request_remote_full_packet(ui.ctx());
            self.refresh_detail_snapshot();
            ui.ctx().request_repaint();
        }
    }

    fn inspector_filter_scope(&self, packet: &DetailSnapshot) -> InspectorFilterScope {
        match self.viewport_provider.as_ref() {
            Some(provider) if provider.is_local() => InspectorFilterScope::Indexed,
            Some(_) => InspectorFilterScope::RemotePaged,
            None if self.remote_hydration.body_omitted.get(packet.index) == Some(&true) => {
                InspectorFilterScope::RemoteHeaders
            }
            None => InspectorFilterScope::Session,
        }
    }

    fn frame_loading_message_localized(&self, lang: crate::i18n::Language, index: usize) -> String {
        if lang.is_en() {
            format!("Loading frame #{} details…", self.remote_packet_id(index))
        } else {
            format!("正在读取帧 #{} 详情…", self.remote_packet_id(index))
        }
    }

    fn show_remote_hydration_note(&mut self, ui: &mut Ui, index: usize) {
        let lang = crate::i18n::current(ui.ctx());
        let hydration = &self.remote_hydration;
        let inflight = hydration.inflight == Some(index);
        let error = hydration
            .error
            .as_ref()
            .filter(|(i, _)| *i == index)
            .map(|(_, err)| err.as_str());
        if !inflight && error.is_none() {
            return;
        }
        let label = |message: &'static str| {
            if self.remote_base_offset == 0 {
                std::borrow::Cow::Borrowed(message)
            } else {
                std::borrow::Cow::Owned(format!("#{} · {message}", self.remote_packet_id(index)))
            }
        };
        let retry_clicked = egui::Frame::new()
            .inner_margin(egui::Margin::symmetric(12, 3))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if let Some(err) = error {
                        let retry = ui.link(crate::i18n::t(lang, "Retry", "重试")).clicked();
                        let normalized = err.trim_start().to_ascii_lowercase();
                        let rpc = normalized.strip_prefix("远端：").unwrap_or(&normalized);
                        let message = if rpc.starts_with("busy:") {
                            crate::i18n::t(
                                lang,
                                "Remote is busy; please retry shortly",
                                "远端正忙，请稍后点击重试",
                            )
                        } else if normalized.contains("timed out") || normalized.contains("timeout")
                        {
                            crate::i18n::t(
                                lang,
                                "Timed out loading full frame; please retry",
                                "加载完整帧超时，请重试",
                            )
                        } else if rpc.starts_with("not_found:") || normalized.contains("not found")
                        {
                            crate::i18n::t(
                                lang,
                                "Frame not found on remote; please retry",
                                "远端找不到该帧，请重试",
                            )
                        } else if normalized.contains("closed") {
                            crate::i18n::t(
                                lang,
                                "Remote connection closed; please retry",
                                "远端连接已关闭，请重试",
                            )
                        } else if normalized.contains("refused") {
                            crate::i18n::t(
                                lang,
                                "Remote refused connection; please retry",
                                "远端拒绝连接，请重试",
                            )
                        } else {
                            crate::i18n::t(
                                lang,
                                "Failed to load full frame; please retry",
                                "加载完整帧失败，请重试",
                            )
                        };
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(label(message))
                                    .small()
                                    .color(theme::ERROR),
                            )
                            .truncate(),
                        )
                        .on_hover_text(err);
                        retry
                    } else {
                        ui.label(
                            egui::RichText::new(label(crate::i18n::t(
                                lang,
                                "Loading full payload…",
                                "正在加载完整载荷…",
                            )))
                            .small()
                            .color(theme::MUTED),
                        );
                        false
                    }
                })
                .inner
            })
            .inner;
        if retry_clicked {
            self.remote_hydration.error = None;
            self.maybe_request_remote_full_packet(ui.ctx());
            ui.ctx().request_repaint();
        }
    }

    fn inspector_mode_actions(&mut self, ui: &mut Ui, embedded: bool) {
        let lang = crate::i18n::current(ui.ctx());
        ui.spacing_mut().item_spacing.x = 4.0;
        if embedded
            && ui
                .add(theme::compact_button(crate::i18n::t(lang, "Close", "关闭")))
                .on_hover_text(crate::i18n::t(lang, "Close inspector (Esc)", "关闭详情面板 (Esc)"))
                .clicked()
        {
            self.drawer_open = false;
            ui.ctx().request_repaint();
        }
        let toggle_label = if embedded {
            crate::i18n::t(lang, "Detach", "独立窗口")
        } else {
            crate::i18n::t(lang, "Dock", "嵌入主窗")
        };
        let can_detach = !self.viewport_embedded_unsupported;
        let button = ui
            .add_enabled(!embedded || can_detach, theme::compact_button(toggle_label))
            .on_hover_text(if embedded && !can_detach {
                crate::i18n::t(
                    lang,
                    "Embedded inspector only in this environment",
                    "当前环境仅支持主窗内嵌详情面板",
                )
            } else if embedded {
                crate::i18n::t(lang, "Open inspector in a separate window", "将详情切换为独立窗口")
            } else {
                crate::i18n::t(lang, "Dock inspector into the main window", "将详情嵌入主窗口")
            });
        if button.clicked() {
            self.toggle_inspector_embedded(ui.ctx());
        }
    }

    fn inspector_mode_bar(&mut self, ui: &mut Ui) {
        let lang = crate::i18n::current(ui.ctx());
        let embedded = self.use_embedded_inspector();
        egui::Frame::new()
            .fill(theme::CANVAS)
            .inner_margin(egui::Margin::symmetric(12, 6))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(if embedded {
                            crate::i18n::t(lang, "Inspector · Docked", "详情 · 主窗内嵌")
                        } else {
                            crate::i18n::t(lang, "Inspector · Window", "详情 · 独立窗口")
                        })
                        .size(theme::CAPTION_TEXT_SIZE)
                        .strong()
                        .color(theme::INK),
                    );
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        self.inspector_mode_actions(ui, embedded);
                    });
                });
            });
        let (rect, p) = strip(ui, 1.0);
        line_bottom(&p, rect);
    }

    fn unified_packet_header(&mut self, ui: &mut Ui) {
        let embedded = self.use_embedded_inspector();
        let total_width = ui.available_width();
        let lang = crate::i18n::current(ui.ctx());
        let packet_info = self.detail_snapshot.as_ref().map(|packet| {
            let captured = packet.raw.as_ref().ok().map(Vec::len);
            let truncated = captured.is_some_and(|n| n < packet.original_len as usize);
            let proto = theme::protocol_display_label_localized(lang, &packet.protocol).into_owned();
            let color = protocol_color(&packet.protocol);
            let byte_text = match captured {
                Some(n) if truncated => format!("{n} / {}", packet.original_len),
                Some(n) => format!("{} B", theme::grouped_u64(n as u64)),
                None => "—".to_owned(),
            };
            (
                self.remote_packet_id(packet.index),
                proto,
                color,
                byte_text,
                truncated,
                packet.source.clone(),
                packet.destination.clone(),
                packet.l7.clone(),
            )
        });
        let selected = self.selected;
        let margin = if embedded {
            egui::Margin::symmetric(12, 6)
        } else {
            egui::Margin::symmetric(14, 8)
        };
        let mut toggle_embedded = false;
        let mut close_drawer = false;
        let can_detach = !self.viewport_embedded_unsupported;
        egui::Frame::new()
            .fill(theme::CANVAS)
            .inner_margin(margin)
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = 4.0;
                let inline_endpoints = embedded && total_width >= 460.0;
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    if let Some((frame_num, proto, color, byte_text, truncated, src, dst, l7)) =
                        packet_info.as_ref()
                    {
                        if embedded {
                            let pill_text = if *truncated {
                                format!("#{frame_num} · {proto} · {byte_text} B")
                            } else {
                                format!("#{frame_num} · {proto} · {byte_text}")
                            };
                            let pill_color = if *truncated { theme::ALERT } else { *color };
                            if ui.available_width() > 140.0 {
                                egui::Frame::new()
                                    .fill(theme::protocol_pill_fill(*color, false))
                                    .stroke(Stroke::new(0.75_f32, theme::with_alpha(*color, 52)))
                                    .corner_radius(6.0)
                                    .inner_margin(egui::Margin::symmetric(7, 2))
                                    .show(ui, |ui| {
                                        ui.add(
                                            egui::Label::new(tabular_text_job(
                                                &pill_text, 11.5, pill_color,
                                            ))
                                            .truncate(),
                                        );
                                    });
                            }
                            if inline_endpoints && ui.available_width() > 170.0 {
                                let reserve = if l7.is_some() { 230.0 } else { 116.0 };
                                let max_ep_w = (ui.available_width() - reserve).max(80.0).floor();
                                ui.allocate_ui_with_layout(
                                    Vec2::new(max_ep_w, 20.0),
                                    egui::Layout::left_to_right(Align::Center),
                                    |ui| {
                                        endpoint_inline_label(ui, proto, src, dst);
                                    },
                                );
                                if let Some(l7) = l7 {
                                    if ui.available_width() > 175.0 {
                                        l7_summary_pill(ui, l7);
                                    }
                                }
                            }
                        } else {
                            // Independent window: crisp single identity line with exact `#N` and byte count.
                            ui.label(
                                egui::RichText::new(format!("#{frame_num}"))
                                    .font(theme::numeric(16.0))
                                    .strong()
                                    .color(theme::INK),
                            );
                            egui::Frame::new()
                                .fill(theme::protocol_pill_fill(*color, false))
                                .stroke(Stroke::new(0.75_f32, theme::with_alpha(*color, 52)))
                                .corner_radius(5.0)
                                .inner_margin(egui::Margin::symmetric(6, 1))
                                .show(ui, |ui| {
                                    ui.label(
                                        egui::RichText::new(proto)
                                            .size(12.0)
                                            .strong()
                                            .color(*color),
                                    );
                                });
                            if *truncated {
                                ui.label(
                                    egui::RichText::new(byte_text)
                                        .font(theme::numeric(theme::CAPTION_TEXT_SIZE))
                                        .color(theme::ALERT),
                                );
                                ui.label(
                                    egui::RichText::new(crate::i18n::tr(
                                        ui.ctx(),
                                        "B (truncated)",
                                        "B（截断）",
                                    ))
                                    .size(theme::CAPTION_TEXT_SIZE - 1.0)
                                    .color(theme::ALERT),
                                );
                            } else {
                                ui.label(
                                    egui::RichText::new(byte_text)
                                        .font(theme::numeric(theme::CAPTION_TEXT_SIZE))
                                        .color(theme::MUTED),
                                );
                            }
                        }
                    } else {
                        let lang = crate::i18n::current(ui.ctx());
                        let subtitle = match selected {
                            Some(index) => self.frame_loading_message_localized(lang, index),
                            None => crate::i18n::t(lang, "No packet selected", "尚未选择报文")
                                .to_owned(),
                        };
                        if !embedded {
                            ui.label(
                                egui::RichText::new(crate::i18n::t(
                                    lang,
                                    "Packet Details",
                                    "报文详情",
                                ))
                                .size(theme::CAPTION_TEXT_SIZE)
                                .strong()
                                .color(theme::INK),
                            );
                        }
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(subtitle)
                                    .size(theme::CAPTION_TEXT_SIZE - 0.5)
                                    .color(theme::MUTED),
                            )
                            .truncate(),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        let lang = crate::i18n::current(ui.ctx());
                        ui.spacing_mut().item_spacing.x = 4.0;
                        if embedded
                            && ui
                                .add(theme::compact_button(crate::i18n::t(lang, "Close", "关闭")))
                                .on_hover_text(crate::i18n::t(
                                    lang,
                                    "Close inspector (Esc)",
                                    "关闭详情面板 (Esc)",
                                ))
                                .clicked()
                        {
                            close_drawer = true;
                        }
                        let toggle_label = if embedded {
                            crate::i18n::t(lang, "Detach", "独立窗口")
                        } else {
                            crate::i18n::t(lang, "Dock", "嵌入主窗")
                        };
                        let button = ui
                            .add_enabled(
                                !embedded || can_detach,
                                theme::compact_button(toggle_label),
                            )
                            .on_hover_text(if embedded && !can_detach {
                                crate::i18n::t(
                                    lang,
                                    "Embedded inspector only in this environment",
                                    "当前环境仅支持主窗内嵌详情面板",
                                )
                            } else if embedded {
                                crate::i18n::t(
                                    lang,
                                    "Open inspector in a separate window",
                                    "将详情切换为独立窗口",
                                )
                            } else {
                                crate::i18n::t(
                                    lang,
                                    "Dock inspector into the main window",
                                    "将详情嵌入主窗口",
                                )
                            });
                        if button.clicked() {
                            toggle_embedded = true;
                        }
                    });
                });
                if let Some((_, proto, _, _, _, src, dst, l7)) = packet_info.as_ref() {
                    if !inline_endpoints {
                        let lang = crate::i18n::current(ui.ctx());
                        let stacked_endpoints = total_width < 320.0 || src.len() + dst.len() > 42;
                        if stacked_endpoints {
                            for (direction, value) in [
                                (crate::i18n::t(lang, "Src", "源"), src.as_str()),
                                (crate::i18n::t(lang, "Dst", "目的"), dst.as_str()),
                            ]
                            {
                                ui.horizontal(|ui| {
                                    ui.add_sized(
                                        Vec2::new(28.0, theme::CAPTION_TEXT_SIZE + 5.0),
                                        egui::Label::new(
                                            egui::RichText::new(direction)
                                                .size(theme::CAPTION_TEXT_SIZE - 0.5)
                                                .color(theme::MUTED),
                                        ),
                                    );
                                    let response = ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(value)
                                                .font(FontId::monospace(
                                                    theme::CAPTION_TEXT_SIZE - 0.5,
                                                ))
                                                .color(theme::INK),
                                        )
                                        .wrap()
                                        .selectable(true),
                                    );
                                    endpoint_copy_menu(&response, proto, src, dst);
                                });
                            }
                            if let Some(l7) = l7 {
                                ui.horizontal(|ui| {
                                    l7_summary_pill(ui, l7);
                                });
                            }
                        } else {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                endpoint_inline_label(ui, proto, src, dst);
                                if let Some(l7) = l7 {
                                    if ui.available_width() > 90.0 {
                                        l7_summary_pill(ui, l7);
                                    }
                                }
                            });
                        }
                    }
                }
            });
        if close_drawer {
            self.drawer_open = false;
            ui.ctx().request_repaint();
        }
        if toggle_embedded {
            self.toggle_inspector_embedded(ui.ctx());
        }
        let (rect, p) = strip(ui, 1.0);
        line_bottom(&p, rect);
    }

    fn inspector_evidence(&self, ui: &mut Ui) {
        let lang = crate::i18n::current(ui.ctx());
        if self.inspector_tab == InspectorTab::Journey {
            if let Some(journey) = &self.journey {
                theme::surfaces::grouped_card(ui, None, |ui| {
                    ui.label(
                        egui::RichText::new(crate::i18n::t(
                            lang,
                            "Local process events · System clock",
                            "本机进程记录 · 系统时钟",
                        ))
                        .size(theme::CAPTION_TEXT_SIZE)
                        .color(theme::MUTED),
                    );
                    if let Some(i) = self.selected_journey_event {
                        if let Some(event) = journey.events.get(i) {
                            if lang.is_en() {
                                ui.label(format!("Event: {}", event.source));
                                ui.label(format!("Process PID: {}", event.pid));
                                ui.label(format!("Unix time: {} ns", event.unix_ns));
                            } else {
                                ui.label(format!("事件：{}", event.source));
                                ui.label(format!("进程 PID：{}", event.pid));
                                ui.label(format!("Unix 时间：{} ns", event.unix_ns));
                            }
                        }
                    } else {
                        ui.label(crate::i18n::t(
                            lang,
                            "Click a node on the app events timeline to inspect details.",
                            "点击应用事件时间轴上的节点查看详情。",
                        ));
                    }
                });
            } else {
                theme::surfaces::empty_state(
                    ui,
                    crate::i18n::t(
                        lang,
                        "No app events yet. Run the local demo or open an events file.",
                        "尚无应用事件。可运行本机演示或打开事件文件。",
                    ),
                    None,
                );
            }
            return;
        }
        if self.inspector_tab == InspectorTab::Retis {
            if let Some(report) = &self.retis {
                let unknown = crate::i18n::t(lang, "Unknown", "未知");
                theme::surfaces::grouped_card(ui, None, |ui| {
                    if lang.is_en() {
                        ui.label(format!("Source: {} (from report)", report.mode));
                        ui.label(format!(
                            "Capture lost: {} · Kernel lost: {}",
                            report
                                .capture_reported_lost
                                .map_or(unknown.into(), |x| x.to_string()),
                            report
                                .kernel_reported_lost
                                .map_or(unknown.into(), |x| x.to_string())
                        ));
                    } else {
                        ui.label(format!("来源标记：{}（由报告提供）", report.mode));
                        ui.label(format!(
                            "捕获丢失：{} · 内核丢失：{}",
                            report
                                .capture_reported_lost
                                .map_or(unknown.into(), |x| x.to_string()),
                            report
                                .kernel_reported_lost
                                .map_or(unknown.into(), |x| x.to_string())
                        ));
                    }
                    ui.label(
                        egui::RichText::new(crate::i18n::t(
                            lang,
                            "Entries below are from the report and are not correlated to packet or app clocks.",
                            "以下为报告内记录；未与报文或应用时钟关联。",
                        ))
                        .size(theme::CAPTION_TEXT_SIZE)
                        .color(theme::MUTED),
                    );
                });
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .max_height(ui.available_height().max(0.0).floor())
                    .show(ui, |ui| {
                        for (i, case) in report.cases.iter().enumerate() {
                            let case_title = if lang.is_en() {
                                format!("Case {} · {}", i + 1, case.link)
                            } else {
                                format!("案例 {} · {}", i + 1, case.link)
                            };
                            theme::section(ui, case_title).show(ui, |ui| {
                                if lang.is_en() {
                                    ui.label(format!("Send cases: {:?}", case.send_cases));
                                    ui.label(format!("Baseline: {}", case.baseline));
                                    ui.label(format!("Diagnosis: {}", case.diagnosis));
                                } else {
                                    ui.label(format!("发送案例：{:?}", case.send_cases));
                                    ui.label(format!("基线：{}", case.baseline));
                                    ui.label(format!("诊断：{}", case.diagnosis));
                                }
                                for event in &case.events {
                                    ui.add_space(4.0);
                                    let (line_rect, line_painter) = strip(ui, 1.0);
                                    line_bottom(&line_painter, line_rect);
                                    ui.add_space(4.0);
                                    if lang.is_en() {
                                        ui.label(format!(
                                            "Line {} · {} · {}",
                                            event.source_line, event.probe, event.decode
                                        ));
                                        ui.label(format!(
                                            "Kernel time: {} ns",
                                            event
                                                .kernel_timestamp_ns
                                                .map_or(unknown.into(), |x| x.to_string())
                                        ));
                                        if let Some(reason) = &event.reason {
                                            ui.label(format!(
                                                "Reason: {} {}",
                                                event.reason_subsystem.as_deref().unwrap_or(""),
                                                reason
                                            ));
                                        }
                                    } else {
                                        ui.label(format!(
                                            "行 {} · {} · {}",
                                            event.source_line, event.probe, event.decode
                                        ));
                                        ui.label(format!(
                                            "内核时间：{} ns",
                                            event
                                                .kernel_timestamp_ns
                                                .map_or(unknown.into(), |x| x.to_string())
                                        ));
                                        if let Some(reason) = &event.reason {
                                            ui.label(format!(
                                                "原因：{} {}",
                                                event.reason_subsystem.as_deref().unwrap_or(""),
                                                reason
                                            ));
                                        }
                                    }
                                }
                            });
                        }
                    });
            } else {
                theme::surfaces::empty_state(
                    ui,
                    crate::i18n::t(lang, "No report opened.", "尚未打开报告。"),
                    None,
                );
            }
        }
    }

    fn packet_inspector_panes(&mut self, ui: &mut Ui) {
        let Some(packet) = &self.detail_snapshot else {
            return;
        };
        let state_id = ui.make_persistent_id("packet-inspector-state");
        let mut state = ui
            .data(|d| d.get_temp::<PacketInspector>(state_id))
            .unwrap_or_default();
        let frame = Some((packet.generation, packet.index));
        let raw_len = packet.raw.as_ref().map_or(0, Vec::len);
        let changed_frame = frame != state.frame || raw_len != state.frame_raw_len;
        if changed_frame {
            state = PacketInspector {
                frame,
                frame_raw_len: raw_len,
                ..Default::default()
            };
        }
        state.filter_scope = self.inspector_filter_scope(packet);
        let raw_open_id = egui::Id::new(RAW_BYTES_DRAWER_ID_KEY);
        let expand_id = ui.make_persistent_id("raw-bytes-collapsed-bar");
        let mut raw_open = ui
            .data(|d| d.get_temp::<bool>(raw_open_id))
            .unwrap_or(false);
        let progress = theme::animate_presence(
            ui.ctx(),
            raw_open_id.with("presence"),
            raw_open,
            theme::MOTION_PANEL_SECS,
            reduce_workbench_motion(ui.ctx()),
        );
        let (_, rect) = ui.allocate_space(ui.available_size_before_wrap());
        let bar_height = RAW_BYTES_COLLAPSED_BAR_HEIGHT
            .min(rect.height().max(0.0))
            .floor();
        let split_id = ui.make_persistent_id("detail-pane-split");
        if !raw_open || progress < 1.0 || !ui.is_enabled() {
            ui.memory_mut(|memory| memory.surrender_focus(split_id));
        }
        if progress > 0.0 {
            let total = (rect.height() - SPLITTER_HEIGHT).max(0.0);
            let ratio = ui
                .data(|d| d.get_temp::<f32>(split_id))
                .unwrap_or(DEFAULT_INSPECTOR_SPLIT);
            let min_tree = (total * 0.35).min(90.0);
            let min_bytes = (total * 0.35).min(120.0);
            let tree_height = (total * ratio)
                .clamp(min_tree, (total - min_bytes).max(min_tree))
                .floor();
            let expanded_height = (rect.height() - tree_height).max(bar_height);
            let drawer_height = (bar_height + progress * (expanded_height - bar_height)).floor();
            let cutter_top = (rect.bottom() - drawer_height).floor().max(rect.top());
            let splitter_height = SPLITTER_HEIGHT.min(drawer_height);
            let cutter = Rect::from_min_size(
                Pos2::new(rect.left(), cutter_top),
                Vec2::new(rect.width(), splitter_height),
            );
            let (held, focused) = if raw_open && progress == 1.0 && ui.is_enabled() {
                let lang = crate::i18n::current(ui.ctx());
                let grip = ui
                    .interact(cutter, split_id, Sense::click_and_drag())
                    .on_hover_text(crate::i18n::t(
                        lang,
                        "Resize fields and raw bytes panes. Use ↑ / ↓ to adjust, Home or double-click to reset.",
                        "调整字段和原始字节面板高度。↑ / ↓ 调整，Home 或双击复位。",
                    ));
                grip.widget_info(|| {
                    WidgetInfo::labeled(
                        WidgetType::Slider,
                        true,
                        crate::i18n::t(
                            lang,
                            "Fields and raw bytes splitter",
                            "字段与原始字节分隔线",
                        ),
                    )
                });
                if grip.clicked() || grip.drag_started() {
                    grip.request_focus();
                }
                let step = if grip.has_focus() {
                    ui.memory_mut(|memory| {
                        memory.set_focus_lock_filter(
                            split_id,
                            egui::EventFilter {
                                vertical_arrows: true,
                                ..Default::default()
                            },
                        )
                    });
                    ui.input_mut(|input| {
                        let modifiers = if input.modifiers.shift {
                            egui::Modifiers::SHIFT
                        } else {
                            egui::Modifiers::NONE
                        };
                        let step = if modifiers.shift { 24.0 } else { 8.0 };
                        if input.consume_key(egui::Modifiers::NONE, egui::Key::Home) {
                            Some(DEFAULT_INSPECTOR_SPLIT)
                        } else if total > 0.0 && input.consume_key(modifiers, egui::Key::ArrowUp) {
                            Some((tree_height - step).max(min_tree) / total)
                        } else if total > 0.0 && input.consume_key(modifiers, egui::Key::ArrowDown)
                        {
                            Some(
                                (tree_height + step).min((total - min_bytes).max(min_tree)) / total,
                            )
                        } else {
                            None
                        }
                    })
                } else {
                    None
                };
                let adjusted = if grip.double_clicked() {
                    Some(DEFAULT_INSPECTOR_SPLIT)
                } else if total > 0.0 && grip.dragged() {
                    grip.interact_pointer_pos().map(|pointer| {
                        ((pointer.y - rect.top() - SPLITTER_HEIGHT / 2.0) / total).clamp(0.15, 0.85)
                    })
                } else {
                    step
                };
                if let Some(adjusted) = adjusted {
                    ui.data_mut(|d| d.insert_temp(split_id, adjusted));
                    ui.ctx().request_repaint();
                }
                let held = grip.hovered() || grip.dragged();
                if held {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
                }
                (held, grip.has_focus())
            } else {
                (false, false)
            };
            let p = ui.painter_at(cutter);
            p.hline(
                cutter.x_range(),
                cutter.center().y,
                Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
            );
            p.rect_filled(
                Rect::from_center_size(cutter.center(), Vec2::new(28.0, 3.0)),
                1.5,
                if held || focused {
                    theme::ACCENT
                } else {
                    theme::HAIRLINE
                },
            );
            if focused {
                theme::focus(&p, cutter.shrink2(Vec2::new(2.0, 1.0)));
            }
            let tree_rect = Rect::from_min_max(rect.min, Pos2::new(rect.right(), cutter.top()));
            let byte_rect = Rect::from_min_max(Pos2::new(rect.left(), cutter.bottom()), rect.max);
            let mut tree = clipped_child(ui, "protocol-tree", tree_rect);
            let mut bytes = clipped_child(ui, "raw-bytes", byte_rect);
            inspect_packet(
                &mut tree,
                Some((&mut bytes, Some(&mut raw_open))),
                &packet.fields,
                &packet.layers,
                &packet.raw,
                packet.linktype,
                changed_frame,
                &mut state,
                &mut self.selected_field,
            );
            if ui
                .data(|d| d.get_temp::<bool>(raw_open_id))
                .unwrap_or(false)
                != raw_open
            {
                state.focus_hex_expand = !raw_open;
                ui.data_mut(|d| d.insert_temp(raw_open_id, raw_open));
                ui.ctx().request_repaint();
            }
        } else {
            let tree_bottom = (rect.bottom() - bar_height).max(rect.top()).floor();
            let tree_rect = Rect::from_min_max(rect.min, Pos2::new(rect.right(), tree_bottom));
            let bar_rect = Rect::from_min_max(Pos2::new(rect.left(), tree_bottom), rect.max);
            state.byte_layout = None;
            state.byte_drag = None;
            let mut tree = clipped_child(ui, "protocol-tree", tree_rect);
            inspect_packet(
                &mut tree,
                None,
                &packet.fields,
                &packet.layers,
                &packet.raw,
                packet.linktype,
                changed_frame,
                &mut state,
                &mut self.selected_field,
            );
            if std::mem::take(&mut state.focus_hex_expand) {
                ui.memory_mut(|memory| memory.request_focus(expand_id));
            }
            if raw_bytes_collapsed_bar(
                ui,
                bar_rect,
                expand_id,
                packet.raw.as_ref().ok().map(Vec::len),
                capture_span(self.selected_field, raw_len),
            ) {
                ui.data_mut(|d| d.insert_temp(raw_open_id, true));
                ui.ctx().request_repaint();
            }
        }
        ui.data_mut(|d| d.insert_temp(state_id, state));
    }
}

fn format_byte_span_badge((start, len): (usize, usize)) -> String {
    match len {
        1 => format!("0x{start:04X} · 1 B"),
        _ => format!("0x{start:04X}–{:04X} · {len} B", start + len - 1),
    }
}

fn raw_bytes_title(lang: crate::i18n::Language, arrow: char, raw_len: Option<usize>) -> String {
    raw_len.map_or_else(
        || crate::i18n::t(lang, "Failed to read raw bytes", "原始字节读取失败").to_owned(),
        |len| {
            format!(
                "{arrow} {} · {} B",
                crate::i18n::t(lang, "Bytes", "原始字节"),
                theme::grouped_u64(len as u64)
            )
        },
    )
}

fn raw_bytes_collapsed_bar(
    ui: &mut Ui,
    rect: Rect,
    id: Id,
    raw_len: Option<usize>,
    selected: Option<(usize, usize)>,
) -> bool {
    if rect.height() <= 0.0 {
        return false;
    }
    let lang = crate::i18n::current(ui.ctx());
    let response = ui
        .interact(rect, id, Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .on_hover_text(crate::i18n::t(
            lang,
            "Expand raw bytes Hex / ASCII view",
            "展开原始字节 Hex / ASCII 视图",
        ));
    let p = ui.painter_at(rect);
    let fill = if response.hovered() || response.has_focus() {
        theme::ROLL_OVER
    } else {
        theme::PAPER
    };
    p.rect_filled(rect, 0, fill);
    p.hline(
        rect.x_range(),
        rect.top() + 0.5,
        Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
    );
    if response.has_focus() {
        theme::focus(&p, rect.shrink2(Vec2::new(2.0, 2.0)));
    }
    let left = rect.left() + EDGE;
    let right = rect.right() - EDGE;
    let hint = if selected.is_some() {
        crate::i18n::t(lang, "· Click to inspect selected bytes", "· 点击查看所选字节")
    } else {
        crate::i18n::t(lang, "Click to expand", "点击展开")
    };
    let hint_width = p
        .layout_no_wrap(
            hint.to_owned(),
            FontId::proportional(theme::CAPTION_TEXT_SIZE - 1.5),
            theme::MUTED,
        )
        .size()
        .x
        .ceil();
    let hint_left = (right - hint_width).max(left);
    theme::line(
        &p,
        lane(rect, hint_left, right),
        hint,
        FontId::proportional(theme::CAPTION_TEXT_SIZE - 1.5),
        theme::MUTED,
        Align::Max,
    );
    let title = raw_bytes_title(lang, '▲', raw_len);
    let title_color = if raw_len.is_none() {
        theme::ERROR
    } else if response.hovered() || response.has_focus() {
        theme::ACCENT_STRONG
    } else {
        theme::INK
    };
    let badge_right = (hint_left - 10.0).max(left);
    let title_right = if let Some(span) = selected {
        let badge = format_byte_span_badge(span);
        let badge_width = p
            .layout_no_wrap(badge.clone(), theme::numeric(12.0), theme::ACCENT)
            .size()
            .x
            .ceil();
        let badge_left = (badge_right - badge_width).max(left + 150.0);
        if badge_right > badge_left + 10.0 {
            figure(
                &p,
                lane(rect, badge_left, badge_right),
                &badge,
                12.0,
                theme::ACCENT,
                Align::Max,
            );
            (badge_left - 8.0).max(left)
        } else {
            badge_right
        }
    } else {
        badge_right
    };
    label(
        &p,
        lane(rect, left, title_right),
        &title,
        theme::CAPTION_TEXT_SIZE - 0.5,
        title_color,
    );
    response
        .widget_info(|| WidgetInfo::selected(WidgetType::CollapsingHeader, true, false, &title));
    response.clicked()
}

#[allow(clippy::too_many_arguments)]
fn inspect_packet(
    tree: &mut Ui,
    mut bytes_pane: Option<(&mut Ui, Option<&mut bool>)>,
    fields: &Result<Vec<source::Field>, String>,
    layers: &[ProtocolLayer],
    raw: &Result<Vec<u8>, String>,
    linktype: Option<u32>,
    frame_changed: bool,
    state: &mut PacketInspector,
    selected_span: &mut Option<(usize, usize)>,
) {
    let decoded = fields.as_deref().unwrap_or_default();
    let captured = raw.as_deref().unwrap_or_default();
    let raw_len = captured.len();
    let index = Arc::clone(
        state
            .index
            .get_or_insert_with(|| Arc::new(FieldIndex::new(decoded, layers, captured))),
    );
    let external_selection = *selected_span != state.span;
    if external_selection {
        let field = selected_span.and_then(|span| {
            decoded
                .iter()
                .chain(&index.extra)
                .chain(&index.l7_fields)
                .position(|field| (field.offset, field.len) == span)
        });
        state.select_field(field);
    }

    let input_id = bytes_pane
        .as_ref()
        .map(|(bytes, _)| bytes.make_persistent_id("select-raw-bytes"));
    // egui resolves input against the previous frame's widget geometry.
    // Reading it here lets both panes reflect the same input before painting.
    let (reveal, follow_byte) =
        if let (Some((bytes, _)), Some(input_id)) = (bytes_pane.as_mut(), input_id) {
            if let Some(input) = byte_input(bytes, input_id, raw_len, state) {
                let reveal = state.select_bytes(input.selection, &index);
                *selected_span = if input.whole_field {
                    reveal.and_then(|field| {
                        let row = indexed_field(decoded, &index, field);
                        capture_span(Some((row.offset, row.len)), raw_len)
                    })
                } else {
                    Some(input.selection.span())
                };
                (reveal, input.follow.map(ByteScroll::Reveal))
            } else {
                (external_selection.then_some(state.field).flatten(), None)
            }
        } else {
            (external_selection.then_some(state.field).flatten(), None)
        };
    let tree_rect = tree.available_rect_before_wrap();
    let footer = (tree_rect.width() < NARROW_FIELDS_WIDTH
        && selected_span.is_some()
        && tree_rect.height()
            >= FIELD_HEADER_HEIGHT
                + GROUP_HEIGHT
                + FIELD_HEIGHT
                + FIELD_FOOTER_HEIGHT
                + 2.0 * tree.spacing().item_spacing.y)
        .then(|| {
            Rect::from_min_max(
                Pos2::new(
                    tree_rect.left(),
                    (tree_rect.bottom() - FIELD_FOOTER_HEIGHT).max(tree_rect.top()),
                ),
                tree_rect.max,
            )
        });
    let body_rect = footer.map_or(tree_rect, |footer| {
        Rect::from_min_max(tree_rect.min, Pos2::new(tree_rect.right(), footer.top()))
    });
    let body = &mut clipped_child(tree, "protocol-field-body", body_rect);
    let lang = crate::i18n::current(body.ctx());
    let issue = if let Err(error) = raw {
        Some((
            crate::i18n::t(lang, "Unable to read raw bytes", "无法读取原始字节"),
            None,
            Some(error.clone()),
        ))
    } else if linktype.is_none() {
        Some((
            crate::i18n::t(
                lang,
                "Frame is missing link type; cannot decode fields",
                "此帧缺少链路类型，无法解析字段",
            ),
            Some(crate::i18n::t(
                lang,
                "Expand Raw Bytes to view and copy Hex.",
                "可展开原始字节面板查看和复制 Hex。",
            )),
            fields.as_ref().err().cloned(),
        ))
    } else {
        fields.as_ref().err().map(|error| {
            (
                crate::i18n::t(lang, "Unable to decode packet fields", "无法解析报文字段"),
                None,
                Some(error.clone()),
            )
        })
    };
    if let Some((title, guidance, technical_detail)) = &issue {
        theme::show_ui_issue(
            body,
            "packet-field-issue",
            &theme::UiIssue {
                title: (*title).to_owned(),
                guidance: guidance.map(str::to_owned),
                technical_detail: technical_detail.clone(),
            },
            None,
        );
    }
    let picked = if issue.is_none() || !decoded.is_empty() || !index.gaps.is_empty() {
        field_tree(
            body,
            fields,
            layers,
            linktype,
            captured,
            &index,
            state,
            reveal,
            frame_changed,
        )
    } else {
        None
    };
    let mut target_byte = follow_byte;
    if let Some(picked_item) = picked {
        match picked_item {
            TreePick::Field(field) => {
                let row = indexed_field(decoded, &index, field);
                *selected_span = Some((row.offset, row.len));
                state.select_field(Some(field));
            }
            TreePick::Bit {
                parent_field,
                bit_index,
                span,
            } => {
                *selected_span = Some(span);
                state.select_bit(parent_field, bit_index);
            }
        }
        tree.ctx().request_repaint();
        target_byte =
            capture_span(*selected_span, raw_len).map(|(start, _)| ByteScroll::StartAt(start));
    } else if external_selection || (bytes_pane.is_some() && state.byte_layout.is_none()) {
        target_byte = target_byte.or_else(|| {
            capture_span(*selected_span, raw_len).map(|(start, _)| ByteScroll::StartAt(start))
        });
    }
    if let Some(footer) = footer {
        let painter = tree.painter_at(footer);
        painter.rect_filled(footer, 0, theme::PAPER);
        painter.hline(
            footer.x_range(),
            footer.top() + 0.5,
            Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
        );
        if let Some((offset, len)) = *selected_span {
            let lang = crate::i18n::current(tree.ctx());
            let footer_text = if lang.is_en() {
                format!("Offset 0x{offset:04X} · Length {len} B")
            } else {
                format!("偏移 0x{offset:04X} · 长度 {len} B")
            };
            label(
                &painter,
                footer.shrink2(Vec2::new(EDGE, 0.0)),
                &footer_text,
                theme::CAPTION_TEXT_SIZE - 1.0,
                theme::INK,
            );
        }
    }
    if let (Some((bytes, collapse_toggle)), Some(input_id)) = (bytes_pane, input_id) {
        raw_bytes(
            bytes,
            raw,
            *selected_span,
            frame_changed,
            target_byte,
            input_id,
            state,
            collapse_toggle,
        );
    }
    state.span = *selected_span;
}

fn clipped_child(ui: &mut Ui, id: &'static str, rect: Rect) -> Ui {
    let mut child = ui.new_child(egui::UiBuilder::new().id_salt(id).max_rect(rect));
    child.set_clip_rect(ui.clip_rect().intersect(rect));
    child
}

fn strip(ui: &mut Ui, height: f32) -> (Rect, egui::Painter) {
    let (_, rect) = ui.allocate_space(Vec2::new(ui.available_width(), height));
    (rect, ui.painter_at(rect))
}

fn lane(rect: Rect, left: f32, right: f32) -> Rect {
    Rect::from_min_max(Pos2::new(left, rect.top()), Pos2::new(right, rect.bottom()))
}

fn line_bottom(p: &egui::Painter, rect: Rect) {
    p.hline(
        rect.x_range(),
        rect.bottom() - 0.5,
        Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
    );
}

fn label(p: &egui::Painter, rect: Rect, value: &str, size: f32, color: Color32) {
    theme::line(
        p,
        rect,
        value,
        FontId::proportional(size),
        color,
        Align::Min,
    );
}

fn figure(p: &egui::Painter, rect: Rect, value: &str, size: f32, color: Color32, align: Align) {
    theme::line(p, rect, value, theme::numeric(size), color, align);
}

fn endpoint_copy_menu(response: &Response, proto: &str, src: &str, dst: &str) {
    response.context_menu(|ui| {
        let lang = crate::i18n::current(ui.ctx());
        theme::controls::menu_layout(ui, 4);
        if ui
            .add(theme::controls::menu_item(crate::i18n::t(
                lang,
                "Copy 5-Tuple",
                "复制五元组",
            )))
            .clicked()
        {
            copy_with_feedback(
                ui.ctx(),
                format!("{proto} {src} → {dst}"),
                crate::i18n::t(lang, "Copied 5-tuple", "已复制五元组"),
            );
            ui.close_menu();
        }
        ui.separator();
        for (label, value, toast) in [
            (
                crate::i18n::t(lang, "Copy Source", "复制源地址"),
                src,
                crate::i18n::t(lang, "Copied source address", "已复制源地址"),
            ),
            (
                crate::i18n::t(lang, "Copy Destination", "复制目的地址"),
                dst,
                crate::i18n::t(lang, "Copied destination address", "已复制目的地址"),
            ),
        ] {
            if ui.add(theme::controls::menu_item(label)).clicked() {
                copy_with_feedback(ui.ctx(), value.to_owned(), toast);
                ui.close_menu();
            }
        }
    });
}

fn endpoint_inline_label(ui: &mut Ui, proto: &str, src: &str, dst: &str) {
    let endpoint_text = format!("{src}  →  {dst}");
    let response = ui.add(
        egui::Label::new(
            egui::RichText::new(&endpoint_text)
                .font(FontId::monospace(theme::CAPTION_TEXT_SIZE - 0.5))
                .color(theme::INK),
        )
        .truncate()
        .selectable(true),
    );
    endpoint_copy_menu(&response, proto, src, dst);
}

fn l7_summary_pill(ui: &mut Ui, l7: &L7Layer) {
    let color = l7_protocol_color(l7.protocol);
    let inner = egui::Frame::new()
        .fill(theme::protocol_pill_fill(color, false))
        .stroke(Stroke::new(0.75_f32, theme::with_alpha(color, 58)))
        .corner_radius(6.0)
        .inner_margin(egui::Margin::symmetric(7, 2))
        .show(ui, |ui| {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(&l7.summary)
                        .size(11.5)
                        .strong()
                        .color(color),
                )
                .truncate()
                .sense(Sense::click()),
            )
            .on_hover_text(&l7.summary)
        });
    inner.inner.union(inner.response).context_menu(|ui| {
        let lang = crate::i18n::current(ui.ctx());
        if ui
            .add(theme::controls::menu_item(crate::i18n::t(
                lang,
                "Copy App Summary",
                "复制应用层摘要",
            )))
            .clicked()
        {
            copy_with_feedback(
                ui.ctx(),
                l7.summary.clone(),
                crate::i18n::t(lang, "Copied app summary", "已复制应用层摘要"),
            );
            ui.close_menu();
        }
    });
}

fn summary_header(
    ui: &mut Ui,
    title: &str,
    subtitle: &str,
    _packet: Option<(&str, &str, Color32, bool, Option<&L7Layer>)>,
) {
    let (rect, p) = strip(ui, 56.0);
    p.rect_filled(rect, 0, theme::CANVAS);
    let left = rect.left() + EDGE;
    let right = rect.right() - EDGE;
    let text_left = left + 44.0;
    summary_icon(&p, Pos2::new(left, rect.top() + 9.0), theme::ACCENT);
    let top = Rect::from_min_max(
        Pos2::new(text_left, rect.top() + 7.0),
        Pos2::new(right, rect.top() + 33.0),
    );
    let bottom = Rect::from_min_max(
        Pos2::new(text_left, rect.top() + 34.0),
        Pos2::new(right, rect.bottom() - 3.0),
    );
    label(&p, top, title, 18.0, theme::INK);
    label(&p, bottom, subtitle, 12.0, theme::MUTED);
    line_bottom(&p, rect);
}

fn summary_icon(p: &egui::Painter, origin: Pos2, tint: Color32) {
    let icon = Rect::from_min_size(origin, Vec2::splat(38.0));
    p.rect_filled(icon, 10.0, theme::PAPER);
    p.rect_stroke(
        icon,
        10.0,
        Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
        egui::StrokeKind::Inside,
    );
    let stroke = Stroke::new(1.1_f32, tint);
    let front = Rect::from_center_size(icon.center() + Vec2::new(1.5, -1.5), Vec2::new(15.0, 12.0));
    p.rect_stroke(front, 2.5, stroke, egui::StrokeKind::Inside);
    p.line(
        vec![
            front.left_center() + Vec2::new(-3.0, -1.0),
            front.left_bottom() + Vec2::new(-3.0, 2.0),
            front.right_bottom() + Vec2::new(-4.0, 2.0),
        ],
        stroke,
    );
    p.hline(
        (front.left() + 4.0)..=(front.right() - 4.0),
        front.center().y,
        stroke,
    );
}

fn inspector_tabs(ui: &mut Ui, tab: &mut InspectorTab, has_events: bool, has_report: bool) {
    let lang = crate::i18n::current(ui.ctx());
    let mut items = Vec::with_capacity(3);
    items.push((InspectorTab::Packet, crate::i18n::t(lang, "Packet", "报文")));
    if has_events {
        items.push((
            InspectorTab::Journey,
            crate::i18n::t(lang, "App Events", "应用事件"),
        ));
    }
    if has_report {
        items.push((
            InspectorTab::Retis,
            crate::i18n::t(lang, "Kernel Report", "内核报告"),
        ));
    }
    egui::Frame::new()
        .fill(theme::CANVAS)
        .inner_margin(egui::Margin::symmetric(12, 5))
        .show(ui, |ui| {
            if let Some(next) = workbench_bar::segmented_tabs(ui, *tab, &items, true) {
                *tab = next;
            }
        });
    let (rect, p) = strip(ui, 1.0);
    line_bottom(&p, rect);
}

fn chevron(p: &egui::Painter, center: Pos2, open: bool) {
    let s = Stroke::new(1.2_f32, theme::MUTED);
    let points = if open {
        [
            Vec2::new(-3.2, -1.6),
            Vec2::new(0.0, 1.7),
            Vec2::new(3.2, -1.6),
        ]
    } else {
        [
            Vec2::new(-1.6, -3.2),
            Vec2::new(1.7, 0.0),
            Vec2::new(-1.6, 3.2),
        ]
    };
    p.line_segment([center + points[0], center + points[1]], s);
    p.line_segment([center + points[1], center + points[2]], s);
}

fn animated_disclosure(ui: &mut Ui, id: Id, open: bool, contents: impl FnOnce(&mut Ui)) {
    let progress = theme::animate_presence(
        ui.ctx(),
        id.with("presence"),
        open,
        theme::MOTION_FAST_SECS,
        reduce_workbench_motion(ui.ctx()),
    );
    if !open && progress == 0.0 {
        return;
    }
    let height_id = id.with("body-height");
    let rect = ui.available_rect_before_wrap();
    let mut builder = egui::UiBuilder::new().id_salt(id).max_rect(rect);
    if !open {
        builder = builder.disabled();
    }
    let mut child = ui.new_child(builder);
    let clip_height = if progress < 1.0 {
        let height = ui
            .data(|data| data.get_temp::<f32>(height_id))
            .unwrap_or(0.0);
        let visible_height = (height * progress).floor().min(rect.height().max(0.0));
        let clip = Rect::from_min_size(rect.min, Vec2::new(rect.width(), visible_height));
        child.set_clip_rect(ui.clip_rect().intersect(clip));
        Some(visible_height)
    } else {
        None
    };
    contents(&mut child);
    let height = (child.min_rect().max.y - rect.top()).max(0.0);
    ui.data_mut(|data| data.insert_temp(height_id, height));
    let visible_height = clip_height.unwrap_or(height);
    if visible_height > 0.0 {
        ui.allocate_space(Vec2::new(rect.width(), visible_height));
    }
}

#[allow(clippy::too_many_arguments)]
fn disclosure_impl(
    ui: &mut Ui,
    id: Id,
    title: &str,
    note: &str,
    height: f32,
    divider: bool,
    default_open: bool,
    layer_card: bool,
) -> bool {
    let (rect, p) = strip(ui, height);
    let response = ui.interact(rect, id, Sense::click());
    let mut open = ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(default_open);
    if layer_card {
        let card = rect.shrink2(Vec2::new(8.0, 1.5));
        let fill = if response.hovered() || response.has_focus() {
            theme::ROLL_OVER
        } else if open {
            theme::SELECTION.lerp_to_gamma(theme::CANVAS, 0.55)
        } else {
            theme::PAPER
        };
        let stroke = if open {
            Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 45))
        } else {
            Stroke::NONE
        };
        p.rect(card, 7.0, fill, stroke, egui::StrokeKind::Inside);
        if open {
            p.rect_filled(
                Rect::from_min_max(
                    Pos2::new(card.left(), card.top() + 4.0),
                    Pos2::new(card.left() + 2.5, card.bottom() - 4.0),
                ),
                1.25,
                theme::ACCENT,
            );
        }
    } else if response.hovered() || response.has_focus() {
        p.rect_filled(rect, 0, theme::ROLL_OVER);
    }
    if response.has_focus() {
        theme::focus(&p, rect.shrink2(Vec2::new(3.0, 2.0)));
    }
    if response.clicked() {
        open = !open;
        ui.data_mut(|d| d.insert_temp(id, open));
    }
    response.widget_info(|| WidgetInfo::selected(WidgetType::CollapsingHeader, true, open, title));
    chevron(
        &p,
        Pos2::new(rect.left() + EDGE + 4.0, rect.center().y),
        open,
    );
    let right = rect.right() - EDGE;
    let note_width = if note.is_empty() { 0.0 } else { 85.0 };
    label(
        &p,
        lane(rect, rect.left() + EDGE + 15.0, right - note_width),
        title,
        theme::CAPTION_TEXT_SIZE,
        if layer_card && open {
            theme::ACCENT_STRONG
        } else {
            theme::INK
        },
    );
    theme::line(
        &p,
        lane(rect, right - note_width, right),
        note,
        FontId::proportional(theme::CAPTION_TEXT_SIZE),
        theme::MUTED,
        Align::Max,
    );
    if divider && !layer_card {
        line_bottom(&p, rect);
    }
    open
}

fn disclosure_pill(
    ui: &mut Ui,
    p: &egui::Painter,
    rect: Rect,
    id: Id,
    title: &str,
    note: &str,
    default_open: bool,
) -> bool {
    let mut open = ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(default_open);
    let response = ui
        .interact(rect, id, Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    let fill = if response.hovered() || response.has_focus() {
        theme::ROLL_OVER
    } else if open {
        theme::SELECTION
    } else {
        theme::PAPER
    };
    let border = if open {
        theme::with_alpha(theme::ACCENT, 85)
    } else {
        theme::SUBTLE_BORDER
    };
    p.rect(
        rect,
        7.0,
        fill,
        Stroke::new(1.0_f32, border),
        egui::StrokeKind::Inside,
    );
    if response.has_focus() {
        theme::focus(p, rect);
    }
    if response.clicked() {
        open = !open;
        ui.data_mut(|d| d.insert_temp(id, open));
        ui.ctx().request_repaint();
    }
    response.widget_info(|| WidgetInfo::selected(WidgetType::CollapsingHeader, true, open, title));
    chevron(p, Pos2::new(rect.left() + 10.0, rect.center().y), open);
    let title_font = FontId::proportional(theme::CAPTION_TEXT_SIZE - 1.0);
    let title_color = if open {
        theme::ACCENT_STRONG
    } else {
        theme::INK
    };
    let title_w = p
        .layout_no_wrap(title.to_owned(), title_font.clone(), title_color)
        .size()
        .x
        .ceil();
    let title_left = rect.left() + 19.0;
    let title_right = (title_left + title_w).min(rect.right() - 6.0);
    theme::line(
        p,
        lane(rect, title_left, title_right),
        title,
        title_font,
        title_color,
        Align::Min,
    );
    if !note.is_empty() && title_right + 8.0 < rect.right() - 6.0 {
        theme::line(
            p,
            lane(rect, title_right + 6.0, rect.right() - 8.0),
            note,
            FontId::proportional(theme::CAPTION_TEXT_SIZE - 2.0),
            theme::MUTED,
            Align::Min,
        );
    }
    open
}

pub(super) fn show_causal_link_strip(ui: &mut Ui, label: &str, peer_index: usize) -> Option<usize> {
    let lang = crate::i18n::current(ui.ctx());
    egui::Frame::new()
        .inner_margin(egui::Margin::symmetric(12, 3))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(crate::i18n::t(lang, "Related Packets", "关联报文"))
                        .small()
                        .color(theme::MUTED),
                );
                ui.add(egui::Link::new(egui::RichText::new(label).small()))
                    .clicked()
                    .then_some(peer_index)
            })
            .inner
        })
        .inner
}

fn packet_disclosure_bar(
    ui: &mut Ui,
    packet: &DetailSnapshot,
    embedded: bool,
    analysis_route: bool,
    stream_label: Option<&str>,
) -> (Id, bool) {
    let compact_analysis = analysis_route && ui.available_height() < 550.0;
    let meta_id = ui.make_persistent_id(if compact_analysis {
        "capture-metadata-analysis-compact"
    } else {
        "capture-metadata"
    });
    let compact_bar = embedded || ui.available_height() < 425.0 || compact_analysis;
    if compact_bar && ui.data(|data| data.get_temp::<bool>(meta_id)).is_none() {
        ui.data_mut(|data| data.insert_temp(meta_id, false));
    }
    let flow_id = ui.make_persistent_id("same-flow-disclosure");
    let lang = crate::i18n::current(ui.ctx());
    let capture_info_title = crate::i18n::t(lang, "Capture Info", "捕获信息");
    let linktype = packet.linktype.map_or_else(
        || crate::i18n::t(lang, "Unknown", "未知").into(),
        |lt| linktype_label_localized(lang, lt),
    );
    let p = ui.painter();
    let pill_font = FontId::proportional(theme::CAPTION_TEXT_SIZE - 1.0);
    let measure_pill = |title: &str, note: &str| -> f32 {
        let tw = p
            .layout_no_wrap(title.to_owned(), pill_font.clone(), theme::INK)
            .size()
            .x
            .ceil();
        let nw = if note.is_empty() {
            0.0
        } else {
            p.layout_no_wrap(
                note.to_owned(),
                FontId::proportional(theme::CAPTION_TEXT_SIZE - 2.0),
                theme::MUTED,
            )
            .size()
            .x
            .ceil()
                + 6.0
        };
        (19.0 + tw + nw + 10.0).ceil()
    };
    let gap = 5.0;
    let stream_w = stream_label.map_or(0.0, |title| measure_pill(title, ""));
    let available = (ui.available_width() - 2.0 * (EDGE - 2.0) - 1.0).max(0.0);
    let stream_inline_w = stream_label.map_or(0.0, |_| gap + stream_w);
    let meta_full_w = measure_pill(capture_info_title, &linktype);
    let meta_title_w = measure_pill(capture_info_title, "");
    let show_linktype = meta_full_w + stream_inline_w <= available;
    let meta_note = if show_linktype { &linktype } else { "" };
    let meta_w = if show_linktype {
        meta_full_w
    } else {
        meta_title_w
    };
    let wrap_stream = stream_label.is_some() && meta_w + stream_inline_w > available;
    let (rect, p) = strip(ui, if wrap_stream { 53.0 } else { 28.0 });
    let left = (rect.left() + EDGE - 2.0).floor();
    let right = (rect.right() - EDGE + 2.0).floor();
    let pill_y_top = (rect.top() + 3.0).floor();
    let pill_y_bottom = pill_y_top + 22.0;
    let meta_rect = Rect::from_min_max(
        Pos2::new(left, pill_y_top),
        Pos2::new((left + meta_w).min(right.max(left)), pill_y_bottom),
    );
    let meta_open = disclosure_pill(
        ui,
        &p,
        meta_rect,
        meta_id,
        capture_info_title,
        meta_note,
        !compact_bar,
    );
    if let Some(title) = stream_label {
        let (stream_left, top) = if wrap_stream {
            (
                (right - stream_w).min(left).max(rect.left()),
                pill_y_top + 25.0,
            )
        } else {
            (meta_rect.right() + gap, pill_y_top)
        };
        let stream_rect = Rect::from_min_max(
            Pos2::new(stream_left, top),
            Pos2::new(stream_left + stream_w, top + 22.0),
        );
        disclosure_pill(ui, &p, stream_rect, flow_id, title, "", false);
    }
    (meta_id, meta_open)
}

fn packet_metadata_body(ui: &mut Ui, packet: &DetailSnapshot, filter_scope: InspectorFilterScope) {
    // Keep the metadata viewport the same size for every frame. Optional
    // attribution/direction fields used to make this section grow and shrink,
    // moving the protocol and byte panes while stepping through a capture.
    let available_height = ui.available_height().max(0.0).floor();
    let target_height = (available_height * 0.16)
        .clamp(92.0, 136.0)
        .min(available_height);
    let visible_rows =
        ((target_height - CAPTURE_METADATA_TOP_PAD) / CAPTURE_METADATA_ROW_HEIGHT).floor();
    let row_aligned_height = CAPTURE_METADATA_TOP_PAD + visible_rows * CAPTURE_METADATA_ROW_HEIGHT;
    // egui expands vertical scroll clipping by this margin so antialiased
    // glyph edges are not cut. Inset the viewport by the same amount so that
    // this paint margin does not reveal part of the next metadata row.
    let max_height = (row_aligned_height - ui.visuals().clip_rect_margin)
        .max(0.0)
        .min(available_height)
        .floor();
    if max_height > 4.0 {
        let avail = ui.available_rect_before_wrap();
        let well = Rect::from_min_size(
            Pos2::new(avail.left() + 8.0, ui.cursor().top()),
            Vec2::new((avail.width() - 16.0).max(0.0), max_height),
        );
        ui.painter().rect(
            well,
            10.0,
            theme::PAPER,
            Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
            egui::StrokeKind::Inside,
        );
    }
    egui::ScrollArea::vertical()
        .id_salt("capture-metadata-scroll")
        .max_height(max_height)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let lang = crate::i18n::current(ui.ctx());
            let unknown = crate::i18n::t(lang, "Unknown", "未知");
            ui.add_space(CAPTURE_METADATA_TOP_PAD);
            let capture_clock = match &packet.timestamp_ns {
                Ok(time) => crate::capture_clock::format_local(*time, 9, true)
                    .unwrap_or_else(|| unknown.into()),
                Err(error) => {
                    if lang.is_en() {
                        format!("Read error: {error}")
                    } else {
                        format!("读取失败：{error}")
                    }
                }
            };
            metadata_row(
                ui,
                crate::i18n::t(lang, "Capture Time", "捕获时间"),
                &capture_clock,
            );
            metadata_row(
                ui,
                crate::i18n::t(lang, "Offset", "段内时间"),
                &if packet.relative_time.is_finite() {
                    if lang.is_en() {
                        format!("{:.6} s", packet.relative_time)
                    } else {
                        format!("{:.6} 秒", packet.relative_time)
                    }
                } else {
                    unknown.into()
                },
            );
            metadata_row(
                ui,
                crate::i18n::t(lang, "Section", "采集段"),
                &if packet.section == 0 {
                    crate::i18n::t(lang, "Default", "默认段").into()
                } else {
                    packet.section.to_string()
                },
            );
            let direction = match packet.direction {
                Some(protocol_analyzer_core::PacketDirection::Inbound) => {
                    crate::i18n::t(lang, "Inbound", "入站")
                }
                Some(protocol_analyzer_core::PacketDirection::Outbound) => {
                    crate::i18n::t(lang, "Outbound", "出站")
                }
                None => unknown,
            };
            metadata_row(
                ui,
                crate::i18n::t(lang, "Interface / Dir", "接口方向"),
                direction,
            );
            let attr = packet.attribution.as_ref();
            for (label, identity, effective) in [
                (
                    crate::i18n::t(lang, "Process", "进程"),
                    attr.and_then(|a| a.process.as_ref()),
                    false,
                ),
                (
                    crate::i18n::t(lang, "Effective Process", "有效进程"),
                    attr.and_then(|a| a.effective_process.as_ref()),
                    true,
                ),
            ] {
                let Some(identity) = identity else {
                    metadata_row(ui, label, unknown);
                    continue;
                };
                let value = format!(
                    "{} · PID {}",
                    identity.name.as_deref().unwrap_or(unknown),
                    identity.pid.map_or(unknown.into(), |pid| pid.to_string())
                );
                let row = metadata_row(ui, label, &value);
                if identity
                    .name
                    .as_ref()
                    .is_some_and(|name| !name.trim().is_empty())
                    || identity.pid.is_some()
                {
                    row.context_menu(|ui| {
                        use crate::source::packet_filter::FilterPredicate;
                        filter_value_menu(
                            ui,
                            FilterPredicate::Application(Some(source::AppKey {
                                name: identity.name.clone(),
                                pid: identity.pid,
                                effective,
                            })),
                            filter_scope,
                        );
                    });
                }
            }
            let truncated = packet
                .raw
                .as_ref()
                .is_ok_and(|bytes| bytes.len() < packet.original_len as usize);
            metadata_row(
                ui,
                crate::i18n::t(lang, "Capture Scope", "捕获范围"),
                if truncated {
                    crate::i18n::t(lang, "Truncated", "截断")
                } else {
                    crate::i18n::t(lang, "Complete", "完整")
                },
            );
            ui.add_space(5.0);
        });
    // ScrollArea expands its paint clip by `clip_rect_margin`. Keep the
    // following divider below that expanded row boundary: otherwise the
    // divider is painted over the final row's glyphs at the viewport edge.
    ui.add_space(ui.visuals().clip_rect_margin);
    let (rect, p) = strip(ui, 1.0);
    line_bottom(&p, rect);
}

fn metadata_row(ui: &mut Ui, key: &str, value: &str) -> Response {
    let (rect, p) = strip(ui, CAPTURE_METADATA_ROW_HEIGHT);
    let left = rect.left() + EDGE + 15.0;
    let key_rect = lane(rect, left, left + 88.0);
    let value_rect = lane(rect, left + 96.0, rect.right() - EDGE);
    label(&p, key_rect, key, theme::CAPTION_TEXT_SIZE, theme::MUTED);
    label(&p, value_rect, value, theme::CAPTION_TEXT_SIZE, theme::INK);
    let response = ui.interact(rect, ui.next_auto_id(), Sense::click());
    response
        .widget_info(|| WidgetInfo::labeled(WidgetType::Label, true, format!("{key}：{value}")));
    response.on_hover_ui(|ui| {
        ui.set_max_width((rect.width() - 20.0).clamp(70.0, 310.0));
        ui.add(egui::Label::new(value).wrap());
    })
}

const CAPTURE_METADATA_TOP_PAD: f32 = 4.0;
const CAPTURE_METADATA_ROW_HEIGHT: f32 = 21.0;

/// Columns stay fixed for the whole tree so opening a layer never moves a value.
#[derive(Clone, Copy)]
struct FieldColumns {
    narrow: bool,
    field: f32,
    value: f32,
    offset: f32,
    length: f32,
    right: f32,
}

impl FieldColumns {
    fn new(rect: Rect) -> Self {
        let field = rect.left() + EDGE + 15.0;
        let right = rect.right() - EDGE;
        let narrow = rect.width() < NARROW_FIELDS_WIDTH;
        let length = if narrow { right } else { right - 38.0 };
        let offset = if narrow { right + 5.0 } else { length - 52.0 };
        let value = field + (offset - field) * if narrow { 0.42 } else { 0.5 };
        Self {
            narrow,
            field,
            value,
            offset,
            length,
            right,
        }
    }

    fn heading(self, lang: crate::i18n::Language, p: &egui::Painter, rect: Rect, field_count: usize) {
        let title = crate::i18n::t(lang, "Fields", "协议字段");
        let title_font = FontId::proportional(11.5);
        let title_w = p
            .layout_no_wrap(title.to_owned(), title_font.clone(), theme::INK)
            .size()
            .x
            .ceil();
        let title_left = rect.left() + EDGE;
        let title_right = (title_left + title_w).min(self.value - 5.0);
        theme::line(
            p,
            lane(rect, title_left, title_right),
            title,
            title_font,
            theme::INK,
            Align::Min,
        );
        if title_right + 18.0 <= self.value - 5.0 {
            figure(
                p,
                lane(rect, title_right + 4.0, self.value - 5.0),
                &format!("({field_count})"),
                11.0,
                theme::MUTED,
                Align::Min,
            );
        }
        label(
            p,
            lane(rect, self.value, self.offset - 5.0),
            crate::i18n::t(lang, "Value", "值"),
            11.0,
            theme::MUTED,
        );
        if self.narrow {
            return;
        }
        for (left, right, name) in [
            (
                self.offset,
                self.length - 5.0,
                crate::i18n::t(lang, "Offset", "偏移"),
            ),
            (
                self.length,
                self.right,
                crate::i18n::t(lang, "Len", "长度"),
            ),
        ] {
            theme::line(
                p,
                lane(rect, left, right),
                name,
                FontId::proportional(11.0),
                theme::MUTED,
                Align::Max,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint(
        self,
        ui: &mut Ui,
        field: &source::Field,
        index: usize,
        layer: &str,
        depth: usize,
        selected: bool,
        related: bool,
        tree_has_focus: bool,
        bits_state: Option<bool>,
    ) -> (Response, bool) {
        let lang = crate::i18n::current(ui.ctx());
        let (rect, p) = strip(ui, FIELD_HEIGHT);
        let row = rect.shrink2(Vec2::new(8.0, 0.5));
        let mut toggled_bits = false;
        let click_rect = if let Some(bits_open) = bits_state {
            let split_x = (self.field - 2.0).max(row.left() + 14.0);
            let toggle_rect = Rect::from_min_max(row.min, Pos2::new(split_x, row.bottom()));
            let toggle_resp = ui.interact(
                toggle_rect,
                ui.make_persistent_id(("field-bits-toggle", index)),
                Sense::click(),
            );
            toggle_resp.widget_info(|| {
                let field_name = display_field_name(lang, field, layer);
                WidgetInfo::selected(
                    WidgetType::CollapsingHeader,
                    true,
                    bits_open,
                    if lang.is_en() {
                        format!("Bitfields: {field_name}")
                    } else {
                        format!("位域：{field_name}")
                    },
                )
            });
            if toggle_resp.hovered() {
                p.rect_filled(toggle_rect.shrink(1.0), 3.0, theme::ROLL_OVER);
            }
            if toggle_resp.clicked() {
                toggled_bits = true;
            }
            let _ = toggle_resp
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text(if bits_open {
                    crate::i18n::t(lang, "Collapse bitfield details", "折叠位域明细")
                } else {
                    crate::i18n::t(lang, "Expand bitfield details", "展开位域明细")
                });
            Rect::from_min_max(Pos2::new(split_x, row.top()), row.max)
        } else {
            row
        };
        let response = ui.interact(
            click_rect,
            ui.make_persistent_id(("field", index)),
            Sense::click(),
        );
        if bits_state.is_some() && response.double_clicked() {
            toggled_bits = true;
        }
        response.widget_info(|| {
            let field_name = display_field_name(lang, field, layer);
            let field_val = display_field_value_localized(lang, field);
            WidgetInfo::selected(
                WidgetType::SelectableLabel,
                true,
                selected,
                if lang.is_en() {
                    format!(
                        "{field_name}: {field_val}, offset {}, length {}",
                        field.offset, field.len
                    )
                } else {
                    format!(
                        "{field_name}: {field_val}，偏移 {}，长度 {}",
                        field.offset, field.len
                    )
                },
            )
        });
        let color = if selected || related {
            theme::ACCENT_STRONG
        } else {
            theme::INK
        };
        if selected || related || response.hovered() || response.has_focus() {
            let fill = if selected {
                theme::SELECTION
            } else if related {
                theme::BYTE_SELECTION
            } else {
                theme::ROLL_OVER
            };
            let stroke = if selected {
                Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 130))
            } else {
                Stroke::NONE
            };
            p.rect(row, 5.0, fill, stroke, egui::StrokeKind::Inside);
        }
        if let Some(bits_open) = bits_state {
            chevron(
                &p,
                Pos2::new(rect.left() + EDGE + 4.0, rect.center().y),
                bits_open,
            );
        } else if selected {
            let marker = Rect::from_min_size(
                Pos2::new(rect.left() + EDGE + 4.0, rect.top() + 5.0),
                Vec2::new(2.5, rect.height() - 10.0),
            );
            p.rect_filled(marker, 1.25, theme::ACCENT);
        }
        if response.has_focus() || (selected && tree_has_focus) {
            theme::focus(&p, row);
        }
        let field_label = display_field_name(lang, field, layer);
        label(
            &p,
            lane(
                rect,
                (self.field + depth as f32 * 12.0)
                    .min(self.value - 22.0)
                    .max(self.field),
                self.value - 7.0,
            ),
            field_label.as_ref(),
            theme::CAPTION_TEXT_SIZE,
            color,
        );
        let value_rect = lane(rect, self.value, self.offset - 6.0);
        let value = display_field_value_localized(lang, field);
        if response.hovered() {
            if let Some((port, service)) = port_annotation(field) {
                response.clone().on_hover_text(if lang.is_en() {
                    format!(
                        "Port {port} is commonly used for {service}. Port number alone does not confirm the protocol."
                    )
                } else {
                    format!("端口 {port} 常用于 {service}。仅凭端口无法确认实际协议。")
                });
            }
        }
        let font = FontId::monospace(theme::CAPTION_TEXT_SIZE - 0.5);
        if self.narrow {
            packet_list::middle_elided_line(&p, value_rect, &value, &font, color);
        } else {
            theme::line(&p, value_rect, &value, font, color, Align::Min);
            figure(
                &p,
                lane(rect, self.offset, self.length - 5.0),
                &field.offset.to_string(),
                12.0,
                color,
                Align::Max,
            );
            figure(
                &p,
                lane(rect, self.length, self.right),
                &field.len.to_string(),
                12.0,
                color,
                Align::Max,
            );
        }
        (response, toggled_bits)
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_bit(
        self,
        ui: &mut Ui,
        parent_field: usize,
        bit_index: usize,
        bit: &BitField,
        layer: &str,
        value: u64,
        span: (usize, usize),
        is_last: bool,
        selected: bool,
    ) -> Response {
        let lang = crate::i18n::current(ui.ctx());
        let (rect, p) = strip(ui, BIT_FIELD_HEIGHT);
        let row = rect.shrink2(Vec2::new(8.0, 0.5));
        let response = ui.interact(
            row,
            ui.make_persistent_id(("field-bit", parent_field, bit_index)),
            Sense::click(),
        );
        let formatted_val = format_bit_value(lang, bit, value);
        let bit_label = display_bit_name(lang, &bit.name, layer);
        response.widget_info(|| {
            WidgetInfo::selected(
                WidgetType::SelectableLabel,
                true,
                selected,
                if lang.is_en() {
                    format!(
                        "{}: {}, offset {}, length {}",
                        bit_label, formatted_val, span.0, span.1
                    )
                } else {
                    format!(
                        "{}: {}，偏移 {}，长度 {}",
                        bit_label, formatted_val, span.0, span.1
                    )
                },
            )
        });
        let bg = if selected {
            theme::SELECTION
        } else if response.hovered() || response.has_focus() {
            theme::ROLL_OVER
        } else {
            theme::CANVAS.lerp_to_gamma(theme::PAPER, 0.45)
        };
        let stroke = if selected {
            Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 130))
        } else {
            Stroke::NONE
        };
        p.rect(
            row,
            if selected || response.hovered() || response.has_focus() {
                5.0
            } else {
                0.0
            },
            bg,
            stroke,
            egui::StrokeKind::Inside,
        );
        if response.has_focus() {
            theme::focus(&p, row);
        }

        // Subtle tree connector guide line under parent field.
        let guide_x = self.field + 4.0;
        let guide_stroke = Stroke::new(1.0_f32, theme::SUBTLE_BORDER);
        let vert_end = if is_last {
            rect.center().y
        } else {
            rect.bottom()
        };
        p.line_segment(
            [Pos2::new(guide_x, rect.top()), Pos2::new(guide_x, vert_end)],
            guide_stroke,
        );
        p.line_segment(
            [
                Pos2::new(guide_x, rect.center().y),
                Pos2::new(guide_x + 7.0, rect.center().y),
            ],
            guide_stroke,
        );

        let is_set_flag = bit.bit_len == 1 && value == 1;
        let label_color = if selected || is_set_flag {
            theme::ACCENT_STRONG
        } else {
            theme::MUTED
        };
        let val_color = if selected || is_set_flag {
            theme::ACCENT_STRONG
        } else if bit.bit_len == 1 {
            theme::MUTED
        } else {
            theme::INK
        };

        label(
            &p,
            lane(rect, self.field + 14.0, self.value - 7.0),
            bit_label,
            theme::CAPTION_TEXT_SIZE - 1.0,
            label_color,
        );
        theme::line(
            &p,
            lane(rect, self.value, self.offset - 6.0),
            &formatted_val,
            FontId::monospace(theme::CAPTION_TEXT_SIZE - 1.0),
            val_color,
            Align::Min,
        );
        if !self.narrow {
            figure(
                &p,
                lane(rect, self.offset, self.length - 5.0),
                &span.0.to_string(),
                11.0,
                theme::MUTED,
                Align::Max,
            );
            figure(
                &p,
                lane(rect, self.length, self.right),
                &span.1.to_string(),
                11.0,
                theme::MUTED,
                Align::Max,
            );
        }
        response
    }
}

enum TreePick {
    Field(usize),
    Bit {
        parent_field: usize,
        bit_index: usize,
        span: (usize, usize),
    },
}

fn bit_byte_span(parent: &source::Field, bit: &BitField) -> Option<(usize, usize)> {
    let start_bit = usize::from(bit.bit_offset);
    let len_bits = usize::from(bit.bit_len);
    if len_bits == 0 || parent.len == 0 {
        return None;
    }
    let end_bit = start_bit + len_bits - 1;
    let first_byte = start_bit / 8;
    let last_byte = end_bit / 8;
    if last_byte >= parent.len {
        return None;
    }
    Some((parent.offset + first_byte, last_byte - first_byte + 1))
}

fn format_bit_value(lang: crate::i18n::Language, bit: &BitField, value: u64) -> String {
    if bit.bit_len == 1 {
        if value == 1 {
            crate::i18n::t(lang, "1 · Set", "1 · 置位").to_owned()
        } else {
            "0".to_owned()
        }
    } else if bit.bit_len <= 8 {
        let width = usize::from(bit.bit_len);
        format!("{value} (0x{value:X} · {value:0width$b})")
    } else {
        format!("{value} (0x{value:X})")
    }
}

fn display_bit_name<'a>(lang: crate::i18n::Language, name: &'a str, layer: &str) -> &'a str {
    translated_field_name(lang, name, layer)
}

fn linktype_label_localized(lang: crate::i18n::Language, linktype: u32) -> String {
    let label = match linktype {
        0 | 108 => "Loopback",
        1 => "Ethernet",
        101 => return crate::i18n::t(lang, "Raw IP", "原始 IP").to_owned(),
        113 => "Linux SLL",
        258 => "PKTAP",
        276 => "Linux SLL2",
        n => {
            return theme::protocol_display_label_localized(lang, &format!("LINKTYPE {n}"))
                .into_owned()
        }
    };
    theme::protocol_display_label_localized(lang, label).into_owned()
}

fn layer_name_localized(
    lang: crate::i18n::Language,
    kind: ProtocolKind,
    linktype: Option<u32>,
) -> String {
    use ProtocolKind::*;
    let label = match kind {
        Ethernet => "Ethernet",
        Vlan => "VLAN",
        Loopback => "Loopback",
        Arp => "ARP",
        Ipv4 => "IPv4",
        Ipv6 => "IPv6",
        Icmpv4 => "ICMP",
        Icmpv6 => "ICMPv6",
        Tcp => "TCP",
        Udp => "UDP",
        Pktap => "PKTAP",
        Malformed => "Malformed/partial",
        Other => "Other",
        LinkType => {
            return linktype.map_or_else(
                || crate::i18n::t(lang, "Other Link Type", "其他链路类型").into(),
                |lt| linktype_label_localized(lang, lt),
            )
        }
    };
    theme::protocol_display_label_localized(lang, label).into_owned()
}

fn display_field_name<'a>(
    lang: crate::i18n::Language,
    field: &'a source::Field,
    layer: &str,
) -> std::borrow::Cow<'a, str> {
    use std::borrow::Cow;
    let full = field.name.as_str();
    if full == "未解析字节" {
        return Cow::Borrowed(crate::i18n::t(lang, "Unparsed bytes", "未解析字节"));
    }
    if let Some(index) = full.strip_prefix("VLAN tag ") {
        return if lang.is_en() {
            Cow::Borrowed(full)
        } else {
            Cow::Owned(format!("VLAN 标签 {index}"))
        };
    }
    if let Some(opt) = full.strip_prefix("TCP option: ") {
        return if lang.is_en() {
            Cow::Owned(format!("Option: {opt}"))
        } else {
            Cow::Owned(format!("选项: {opt}"))
        };
    }
    if let Some(hdr) = full.strip_prefix("HTTP Header: ") {
        return if lang.is_en() {
            Cow::Borrowed(hdr)
        } else {
            Cow::Borrowed(if hdr.eq_ignore_ascii_case("Host") {
                "主机"
            } else {
                hdr
            })
        };
    }
    if let Some((_, suffix)) = full.split_once("DNS QNAME") {
        return if lang.is_en() {
            Cow::Owned(format!("Query Name{suffix}"))
        } else {
            Cow::Owned(format!("查询名称{suffix}"))
        };
    }
    Cow::Borrowed(translated_field_name(lang, full, layer))
}

fn translated_field_name<'a>(lang: crate::i18n::Language, full: &'a str, layer: &str) -> &'a str {
    if lang.is_en() {
        return match full {
            "未解析字节" => "Unparsed bytes",
            "UDP length" => "Length",
            "UDP checksum" => "Checksum",
            "UDP payload" => "Payload",
            "UDP source port" | "TCP source port" => "Source Port",
            "UDP destination port" | "TCP destination port" => "Destination Port",
            "TCP sequence number" => "Sequence Number (Seq)",
            "TCP acknowledgment number" => "Acknowledgment Number (Ack)",
            "TCP header length" => "Header Length",
            "TCP flags" => "Flags",
            "TCP window size" => "Window Size",
            "TCP checksum" => "Checksum",
            "TCP urgent pointer" => "Urgent Pointer",
            "TCP payload" => "Payload",
            "Ethernet destination" => "Destination MAC",
            "Ethernet source" => "Source MAC",
            "EtherType" => "EtherType",
            "VLAN inner EtherType" | "inner EtherType" => "Inner EtherType",
            "TLS Selected Version" | "Selected Version" => "Selected Version",
            "HTTP Status Code" | "Status Code" => "Status Code",
            "DHCP Message Type" | "Message Type" => "Message Type",
            "QUIC Spin Bit" | "Spin Bit" => "Spin Bit",
            "IPv6 Routing Header" => "IPv6 Routing Header",
            "TLS SNI" => "Server Name (SNI)",
            "HTTP Header: Host" => "Host",
            "DNS QNAME" => "Query Name",
            "Loopback address family" => "Address Family",
            "PKTAP header" => "PKTAP Header",
            "ARP header" => "ARP Header",
            "ARP hardware type" => "Hardware Type",
            "ARP protocol type" => "Protocol Type",
            "ARP hardware length" => "Hardware Size",
            "ARP protocol length" => "Protocol Size",
            "ARP operation" => "Operation",
            "ARP sender hardware address" => "Sender MAC",
            "ARP sender protocol address" => "Sender IP",
            "ARP target hardware address" => "Target MAC",
            "ARP target protocol address" => "Target IP",
            "IPv4 version and header length" => "Version & Header Length",
            "IPv4 DSCP and ECN" => "DSCP / ECN",
            "IPv4 total length" => "Total Length",
            "IPv4 identification" => "Identification",
            "IPv4 flags and fragment offset" => "Flags & Fragment Offset",
            "IPv4 TTL" => "Time to Live (TTL)",
            "IPv4 protocol" => "Protocol",
            "IPv4 header checksum" => "Header Checksum",
            "IPv4 source" => "Source IP",
            "IPv4 destination" => "Destination IP",
            "IPv4 options" => "Options",
            "IPv6 version, traffic class and flow label" => "Version, Traffic Class & Flow Label",
            "IPv6 payload length" => "Payload Length",
            "IPv6 next header" => "Next Header",
            "IPv6 hop limit" => "Hop Limit",
            "IPv6 source" => "Source IP",
            "IPv6 destination" => "Destination IP",
            "ICMP type and code" | "ICMPv6 type and code" => "Type & Code",
            "ICMP type" | "ICMPv6 type" => "Type",
            "ICMP code" | "ICMPv6 code" => "Code",
            "ICMP checksum" | "ICMPv6 checksum" => "Checksum",
            "ICMP identifier" => "Identifier",
            "ICMP sequence" => "Sequence",
            "ICMP quoted IPv4 source" => "Quoted Source IP",
            "ICMP quoted IPv4 destination" => "Quoted Destination IP",
            "ICMP quoted IPv4 protocol" => "Quoted Protocol",
            "ICMP quoted TCP source port" | "ICMP quoted UDP source port" => "Quoted Source Port",
            "ICMP quoted TCP destination port" | "ICMP quoted UDP destination port" => {
                "Quoted Destination Port"
            }
            _ => {
                let prefix = full.strip_prefix("ICMP quoted ").unwrap_or(full);
                let layer_prefix = match layer {
                    "HTTP/1.x" => "HTTP",
                    "以太网" => "Ethernet",
                    "回环接口" => "Loopback",
                    _ => layer,
                };
                prefix
                    .strip_prefix(layer_prefix)
                    .and_then(|rest| rest.strip_prefix(' '))
                    .unwrap_or(prefix)
            }
        };
    }
    match full {
        "UDP length" => "长度",
        "UDP checksum" => "校验和",
        "UDP payload" => "载荷",
        "UDP source port" | "TCP source port" => "源端口",
        "UDP destination port" | "TCP destination port" => "目的端口",
        "TCP sequence number" => "序列号 (Seq)",
        "TCP acknowledgment number" => "确认号 (Ack)",
        "TCP header length" => "首部长度",
        "TCP flags" => "标志位 (Flags)",
        "TCP window size" => "窗口大小",
        "TCP checksum" => "校验和",
        "TCP urgent pointer" => "紧急指针",
        "TCP payload" => "载荷",
        "Ethernet destination" => "目的 MAC",
        "Ethernet source" => "源 MAC",
        "EtherType" => "以太网类型",
        "VLAN inner EtherType" | "inner EtherType" => "内层以太网类型",
        "TLS Selected Version" | "Selected Version" => "协商版本",
        "HTTP Status Code" | "Status Code" => "状态码",
        "DHCP Message Type" | "Message Type" => "消息类型",
        "QUIC Spin Bit" | "Spin Bit" => "自旋位",
        "IPv6 Routing Header" => "IPv6 路由扩展首部",
        "TLS SNI" => "服务器名称（SNI）",
        "HTTP Header: Host" => "主机",
        "DNS QNAME" => "查询名称",
        "Loopback address family" => "地址族",
        "PKTAP header" => "PKTAP 头部",
        "ARP header" => "ARP 头部",
        "ARP hardware type" => "硬件类型",
        "ARP protocol type" => "协议类型",
        "ARP hardware length" => "硬件地址长度",
        "ARP protocol length" => "协议地址长度",
        "ARP operation" => "操作类型",
        "ARP sender hardware address" => "发送方 MAC",
        "ARP sender protocol address" => "发送方 IP",
        "ARP target hardware address" => "目标 MAC",
        "ARP target protocol address" => "目标 IP",
        "IPv4 version and header length" => "版本与首部长度",
        "IPv4 DSCP and ECN" => "服务类型 (DSCP / ECN)",
        "IPv4 total length" => "总长度",
        "IPv4 identification" => "标识",
        "IPv4 flags and fragment offset" => "标志与分片偏移",
        "IPv4 TTL" => "生存时间 (TTL)",
        "IPv4 protocol" => "上层协议",
        "IPv4 header checksum" => "首部校验和",
        "IPv4 source" => "源 IP",
        "IPv4 destination" => "目的 IP",
        "IPv4 options" => "选项",
        "IPv6 version, traffic class and flow label" => "版本、通信类别与流标签",
        "IPv6 payload length" => "载荷长度",
        "IPv6 next header" => "下一个首部",
        "IPv6 hop limit" => "跳数限制",
        "IPv6 source" => "源 IP",
        "IPv6 destination" => "目的 IP",
        "ICMP type and code" | "ICMPv6 type and code" => "类型与代码",
        "ICMP type" | "ICMPv6 type" => "类型",
        "ICMP code" | "ICMPv6 code" => "代码",
        "ICMP checksum" | "ICMPv6 checksum" => "校验和",
        "ICMP identifier" => "标识符",
        "ICMP sequence" => "序列号",
        "ICMP quoted IPv4 source" => "引用源 IP",
        "ICMP quoted IPv4 destination" => "引用目的 IP",
        "ICMP quoted IPv4 protocol" => "引用上层协议",
        "ICMP quoted TCP source port" | "ICMP quoted UDP source port" => "引用源端口",
        "ICMP quoted TCP destination port" | "ICMP quoted UDP destination port" => "引用目的端口",
        _ => {
            let prefix = full.strip_prefix("ICMP quoted ").unwrap_or(full);
            let layer_prefix = match layer {
                "HTTP/1.x" => "HTTP",
                "以太网" => "Ethernet",
                "回环接口" => "Loopback",
                _ => layer,
            };
            prefix
                .strip_prefix(layer_prefix)
                .and_then(|rest| rest.strip_prefix(' '))
                .unwrap_or(prefix)
        }
    }
}

// A conventional port assignment is a lookup hint, never payload evidence.
// Do not let a UDP datagram addressed to 443 read like a decoded QUIC packet.
fn port_annotation(field: &source::Field) -> Option<(&str, &str)> {
    if !matches!(field.name.as_str(),
        "TCP source port" | "TCP destination port" | "UDP source port" | "UDP destination port"
        | "ICMP quoted TCP source port" | "ICMP quoted TCP destination port"
        | "ICMP quoted UDP source port" | "ICMP quoted UDP destination port") {
        return None;
    }
    let (port, label) = field.value.strip_suffix(')')?.split_once(" (")?;
    port.parse::<u16>().ok()?;
    (!label.is_empty()).then_some((port, label))
}

#[cfg(test)]
fn display_field_value(field: &source::Field) -> std::borrow::Cow<'_, str> {
    display_field_value_localized(crate::i18n::Language::ZhCn, field)
}

fn display_field_value_localized(
    lang: crate::i18n::Language,
    field: &source::Field,
) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    if let Some((port, _)) = port_annotation(field) {
        return Cow::Borrowed(port);
    }
    let value = field.value.as_str();
    if lang.is_en()
        || !matches!(
            field.name.as_str(),
            "ARP hardware type"
                | "PKTAP header"
                | "PKTAP inner linktype"
                | "Linux SLL ARPHRD type"
                | "Linux SLL2 ARPHRD type"
        )
    {
        return Cow::Borrowed(value);
    }
    let Some((prefix, label)) = value.rsplit_once(" (") else {
        return Cow::Borrowed(value);
    };
    let label = match label {
        "Ethernet)" => "以太网",
        "Loopback)" => "回环接口",
        "NULL/Loopback)" => "NULL / 回环接口",
        "OpenBSD Loopback)" => "OpenBSD 回环接口",
        _ => return Cow::Borrowed(value),
    };
    Cow::Owned(format!("{prefix} ({label})"))
}

fn indexed_field<'a>(
    fields: &'a [source::Field],
    index: &'a FieldIndex,
    field: usize,
) -> &'a source::Field {
    if let Some(field) = fields.get(field) {
        return field;
    }
    let field = field - fields.len();
    if let Some(extra) = index.extra.get(field) {
        return extra;
    }
    let field = field - index.extra.len();
    if let Some(l7) = index.l7_fields.get(field) {
        return l7;
    }
    &index.gaps[field - index.l7_fields.len()]
}

fn default_field_group(groups: &[Vec<usize>], layers: &[ProtocolLayer]) -> Option<usize> {
    let has_fields = |index: usize| groups.get(index).is_some_and(|fields| !fields.is_empty());
    let nearest = |protocols: &[ProtocolKind]| {
        layers
            .iter()
            .enumerate()
            .rev()
            .find(|(index, layer)| {
                has_fields(*index)
                    && !quoted_layer(layers, *index)
                    && protocols.contains(&layer.protocol)
            })
            .map(|(index, _)| index)
    };
    nearest(&[ProtocolKind::Tcp, ProtocolKind::Udp])
        .or_else(|| nearest(&[ProtocolKind::Icmpv4, ProtocolKind::Icmpv6]))
        .or_else(|| groups.iter().position(|fields| !fields.is_empty()))
}

fn field_group_open_by_default(group: usize, preferred: Option<usize>) -> bool {
    Some(group) == preferred
}

#[allow(clippy::too_many_arguments)]
fn field_tree(
    ui: &mut Ui,
    result: &Result<Vec<source::Field>, String>,
    layers: &[ProtocolLayer],
    linktype: Option<u32>,
    raw: &[u8],
    index: &FieldIndex,
    state: &mut PacketInspector,
    reveal: Option<usize>,
    frame_changed: bool,
) -> Option<TreePick> {
    let decoded = result.as_deref().unwrap_or_default();
    let decoded_count = index.decoded_count(decoded.len());
    let field_count = decoded_count + index.gaps.len();
    let (rect, p) = strip(ui, FIELD_HEADER_HEIGHT);
    let cols = FieldColumns::new(rect);
    let lang = crate::i18n::current(ui.ctx());
    p.rect_filled(rect, 0, theme::CANVAS);
    cols.heading(lang, &p, rect, field_count);
    p.hline(
        rect.x_range(),
        rect.bottom() - 0.5,
        Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
    );
    if field_count == 0 {
        pane_message(
            ui,
            crate::i18n::t(
                lang,
                "No decoded fields available for this packet.",
                "此报文没有可用的解析字段。",
            ),
            false,
        );
        return None;
    }
    let tree_focus = ui.interact(
        rect,
        ui.make_persistent_id("field-tree-keyboard"),
        Sense::focusable_noninteractive(),
    );
    tree_focus.widget_info(|| {
        WidgetInfo::labeled(
            WidgetType::Label,
            true,
            crate::i18n::t(
                lang,
                "Protocol fields, use Up and Down arrow keys to select",
                "协议字段，使用上下方向键选择字段",
            ),
        )
    });
    if tree_focus.has_focus() {
        ui.memory_mut(|memory| {
            memory.set_focus_lock_filter(
                tree_focus.id,
                egui::EventFilter {
                    vertical_arrows: true,
                    ..Default::default()
                },
            );
        });
        theme::focus(&p, rect.shrink2(Vec2::new(4.0, 2.0)));
    }

    let mut groups = Vec::new();
    // Start with one useful layer in view. When L7 is detected, open the L7 layer
    // by default so application fields (SNI, HTTP Host, DNS Answers) are immediately visible.
    let first_open_group = if index.l7_layer.is_some() && !index.l7_fields.is_empty() {
        Some(layers.len())
    } else {
        default_field_group(&index.group_fields, layers)
    };
    for (group, fields) in index.group_fields.iter().enumerate() {
        if fields.is_empty() && group >= layers.len() {
            continue;
        }
        let (id, name, title, note) = if let Some(layer) = layers.get(group) {
            let name = layer_name_localized(lang, layer.protocol, linktype);
            let title = if quoted_layer(layers, group) {
                format!("{} · {name}", crate::i18n::t(lang, "Quoted", "引用"))
            } else {
                name.clone()
            };
            (
                ui.make_persistent_id(("layer", layer.protocol, group)),
                name,
                title,
                fields.len().to_string(),
            )
        } else if group == layers.len() {
            let Some(l7) = &index.l7_layer else {
                continue;
            };
            let title = l7_group_title(l7).to_owned();
            (
                ui.make_persistent_id(("l7-layer", l7.protocol)),
                title.clone(),
                title,
                if lang.is_en() {
                    format!("{} items", fields.len())
                } else {
                    format!("{} 项", fields.len())
                },
            )
        } else if group == layers.len() + 1 {
            (
                ui.make_persistent_id("unassigned-fields"),
                String::new(),
                crate::i18n::t(lang, "Ungrouped", "未分组").into(),
                fields.len().to_string(),
            )
        } else {
            (
                ui.make_persistent_id("unparsed-bytes"),
                String::new(),
                crate::i18n::t(lang, "Unparsed Range", "未解析范围").into(),
                fields.len().to_string(),
            )
        };
        if let Some(field) = reveal {
            if fields.binary_search(&field).is_ok()
                || fields
                    .iter()
                    .any(|field| state.related.binary_search(field).is_ok())
            {
                ui.data_mut(|data| data.insert_temp(id, true));
            }
        }
        let open = ui
            .data(|data| data.get_temp::<bool>(id))
            .unwrap_or_else(|| field_group_open_by_default(group, first_open_group));
        groups.push((id, name, title, note, fields, open));
    }

    let focused_row = state
        .field_focus
        .and_then(|(field, id)| ui.memory(|memory| memory.has_focus(id)).then_some(field));
    let keyboard = (tree_focus.has_focus() || focused_row.is_some())
        .then(|| {
            let key = ui.input_mut(|input| {
                [
                    egui::Key::ArrowUp,
                    egui::Key::ArrowDown,
                    egui::Key::Home,
                    egui::Key::End,
                ]
                .into_iter()
                .find(|&key| input.consume_key(egui::Modifiers::NONE, key))
            })?;
            let shown: Vec<_> = groups
                .iter()
                .filter(|(_, _, _, _, _, open)| *open)
                .flat_map(|(_, _, _, _, fields, _)| fields.iter().copied())
                .collect();
            let field = focused_row.or(state.field);
            let position = shown.iter().position(|&candidate| Some(candidate) == field);
            let last = shown.len().checked_sub(1)?;
            let successor = match key {
                egui::Key::ArrowUp => position.map_or(last, |p| p.saturating_sub(1)),
                egui::Key::ArrowDown => position.map_or(0, |p| (p + 1).min(last)),
                egui::Key::Home => 0,
                egui::Key::End => last,
                _ => unreachable!(),
            };
            Some(shown[successor])
        })
        .flatten();
    if let Some(field) = keyboard {
        state.select_field(Some(field));
        if !tree_focus.has_focus() {
            tree_focus.request_focus();
        }
    }
    if tree_focus.has_focus() && consume_copy(ui) {
        if let Some(field) = state.field.filter(|&field| field < decoded_count) {
            copy_with_feedback(
                ui.ctx(),
                display_field_value_localized(lang, indexed_field(decoded, index, field))
                    .into_owned(),
                crate::i18n::t(lang, "Copied field value", "已复制字段值"),
            );
        }
    }
    let reveal = keyboard.or(reveal);
    let mut content_height = 0.0;
    let mut target = None;
    for (_, _, _, _, fields, open) in &groups {
        content_height += GROUP_HEIGHT;
        if *open {
            for &field in *fields {
                if reveal == Some(field) {
                    target = Some(content_height);
                }
                content_height += FIELD_HEIGHT;
                if let Some(bits) = index.field_bits.get(&field) {
                    let toggle_id = ui.make_persistent_id(("field-bits-open", field));
                    let bits_open = ui
                        .data(|data| data.get_temp::<bool>(toggle_id))
                        .unwrap_or(false);
                    if bits_open {
                        content_height += BIT_FIELD_HEIGHT * bits.len() as f32;
                    }
                }
            }
        }
    }
    let available_height = ui.available_height().max(0.0).floor();
    let mut scroll = egui::ScrollArea::vertical()
        .id_salt("field-rows")
        .max_height(available_height)
        .auto_shrink([false, false]);
    if let Some(y) = target {
        let previous =
            egui::scroll_area::State::load(ui.ctx(), ui.make_persistent_id(Id::new("field-rows")))
                .map_or(0.0, |scroll| scroll.offset.y);
        if frame_changed || y < previous || y + FIELD_HEIGHT > previous + available_height {
            scroll = scroll.vertical_scroll_offset(
                (y - (available_height - FIELD_HEIGHT) * 0.5)
                    .clamp(0.0, (content_height - available_height).max(0.0))
                    .floor(),
            );
        }
    } else if frame_changed {
        scroll = scroll.vertical_scroll_offset(0.0);
    }
    scroll
        .show(ui, |ui| {
            let mut picked = keyboard.map(TreePick::Field);
            for (id, name, title, note, fields, open) in groups {
                if !disclosure_impl(ui, id, &title, &note, GROUP_HEIGHT, true, open, true) {
                    continue;
                }
                let has_any_expanded_bits = fields.iter().any(|field| {
                    index.field_bits.contains_key(field)
                        && ui
                            .data(|data| {
                                data.get_temp::<bool>(
                                    ui.make_persistent_id(("field-bits-open", *field)),
                                )
                            })
                            .unwrap_or(false)
                });
                let top = ui.cursor().top();
                let clip = ui.clip_rect();
                let (first, end) = if has_any_expanded_bits {
                    (0, fields.len())
                } else {
                    let first =
                        (((clip.top() - top) / FIELD_HEIGHT).floor() as usize).min(fields.len());
                    let end = (((clip.bottom() - top) / FIELD_HEIGHT).ceil() as usize)
                        .clamp(first, fields.len());
                    ui.add_space(first as f32 * FIELD_HEIGHT);
                    (first, end)
                };
                for &field in &fields[first..end] {
                    let row = indexed_field(decoded, index, field);
                    let bits = index.field_bits.get(&field);
                    let bits_toggle_id = ui.make_persistent_id(("field-bits-open", field));
                    let bits_open = bits.map(|_| {
                        ui.data(|data| data.get_temp::<bool>(bits_toggle_id))
                            .unwrap_or(false)
                    });
                    let (response, toggled_bits) = cols.paint(
                        ui,
                        row,
                        field,
                        &name,
                        index.field_indent(decoded.len(), field),
                        state.field == Some(field) && state.selected_bit.is_none(),
                        state.related.binary_search(&field).is_ok(),
                        tree_focus.has_focus(),
                        bits_open,
                    );
                    if toggled_bits {
                        let next = !bits_open.unwrap_or(false);
                        ui.data_mut(|data| data.insert_temp(bits_toggle_id, next));
                        ui.ctx().request_repaint();
                    }
                    if response.clicked() || response.secondary_clicked() {
                        picked = Some(TreePick::Field(field));
                    }
                    if (response.is_pointer_button_down_on()
                        || response.clicked_by(egui::PointerButton::Primary)
                        || response.secondary_clicked())
                        && !tree_focus.has_focus()
                    {
                        tree_focus.request_focus();
                    }
                    let decoded_value = field < decoded_count;
                    if response.has_focus() {
                        state.field_focus = Some((field, response.id));
                        ui.memory_mut(|memory| {
                            memory.set_focus_lock_filter(
                                response.id,
                                egui::EventFilter {
                                    vertical_arrows: true,
                                    ..Default::default()
                                },
                            );
                        });
                        if consume_copy(ui) && decoded_value {
                            copy_with_feedback(
                                ui.ctx(),
                                display_field_value_localized(lang, row).into_owned(),
                                crate::i18n::t(lang, "Copied field value", "已复制字段值"),
                            );
                        }
                    }
                    response.context_menu(|ui| {
                        field_copy_menu(ui, row, &name, raw, decoded_value, state.filter_scope)
                    });
                    response.on_hover_ui(|ui| {
                        ui.set_max_width(290.0);
                        ui.strong(display_field_name(lang, row, &name));
                        if decoded_value {
                            ui.monospace(display_field_value_localized(lang, row));
                        }
                        if let Some(bytes) = selected_bytes(raw, Some((row.offset, row.len))) {
                            if let Some(field_bits) = bits {
                                for bit in field_bits {
                                    if let Some(value) = bit_value(bytes, bit) {
                                        ui.label(format!(
                                            "{} = {value} (0x{value:X})",
                                            display_bit_name(lang, &bit.name, &name)
                                        ));
                                    }
                                }
                            }
                        }
                    });

                    if bits_open == Some(true) {
                        if let (Some(field_bits), Some(bytes)) =
                            (bits, selected_bytes(raw, Some((row.offset, row.len))))
                        {
                            let valid_bits: Vec<(usize, &BitField, u64, (usize, usize))> =
                                field_bits
                                    .iter()
                                    .enumerate()
                                    .filter_map(|(bit_idx, bit)| {
                                        let value = bit_value(bytes, bit)?;
                                        let span = bit_byte_span(row, bit)?;
                                        Some((bit_idx, bit, value, span))
                                    })
                                    .collect();
                            let last_idx = valid_bits.len().saturating_sub(1);
                            for (pos, (bit_idx, bit, value, span)) in
                                valid_bits.into_iter().enumerate()
                            {
                                let bit_selected = state.selected_bit == Some((field, bit_idx));
                                let bit_resp = cols.paint_bit(
                                    ui,
                                    field,
                                    bit_idx,
                                    bit,
                                    &name,
                                    value,
                                    span,
                                    pos == last_idx,
                                    bit_selected,
                                );
                                if bit_resp.clicked() || bit_resp.secondary_clicked() {
                                    picked = Some(TreePick::Bit {
                                        parent_field: field,
                                        bit_index: bit_idx,
                                        span,
                                    });
                                }
                                let bit_tip = if lang.is_en() {
                                    format!(
                                        "{} · bits {}..{} = {} (0x{:X}) · bytes 0x{:04X} ({} B)",
                                        display_bit_name(lang, &bit.name, &name),
                                        bit.bit_offset,
                                        bit.bit_offset + bit.bit_len,
                                        value,
                                        value,
                                        span.0,
                                        span.1
                                    )
                                } else {
                                    format!(
                                        "{} · 位 {}..{} = {} (0x{:X}) · 字节 0x{:04X} ({} B)",
                                        display_bit_name(lang, &bit.name, &name),
                                        bit.bit_offset,
                                        bit.bit_offset + bit.bit_len,
                                        value,
                                        value,
                                        span.0,
                                        span.1
                                    )
                                };
                                let _ = bit_resp
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text(bit_tip);
                            }
                        }
                    }
                }
                if !has_any_expanded_bits {
                    ui.add_space((fields.len() - end) as f32 * FIELD_HEIGHT);
                }
            }
            picked
        })
        .inner
}

fn pane_message(ui: &mut Ui, message: &str, error: bool) {
    let color = if error { theme::ERROR } else { theme::MUTED };
    egui::Frame::new()
        .inner_margin(egui::Margin::symmetric(14, 5))
        .show(ui, |ui| {
            ui.colored_label(color, message);
        });
}

/// Keep a common geometry for the header and rows, adapting only at widths at
/// which both hex and ASCII can fit side by side without losing columns.
#[derive(Clone, Copy)]
struct ByteColumns {
    width: usize,
    glyph: f32,
    offset_width: f32,
}

impl ByteColumns {
    fn new(p: &egui::Painter, viewport_width: f32, byte_len: usize) -> Self {
        let glyph = p
            .layout_no_wrap(
                "0".into(),
                FontId::monospace(theme::CAPTION_TEXT_SIZE - 0.5),
                theme::INK,
            )
            .size()
            .x;
        let offset_digits = format!("{:04X}", byte_len.saturating_sub(1)).len() as f32;
        let offset_width = offset_digits * glyph + 13.0;
        [16, 8, 4, 2, 1]
            .into_iter()
            .map(|width| Self {
                width,
                glyph,
                offset_width,
            })
            .find(|columns| columns.total_width() + 8.0 <= viewport_width)
            .unwrap_or(Self {
                width: 1,
                glyph,
                offset_width,
            })
    }

    fn hex_width(&self) -> f32 {
        self.width as f32 * self.glyph * 3.0 + 6.0
    }

    fn hex_left(&self, origin: f32) -> f32 {
        origin + EDGE + self.offset_width
    }

    fn ascii_left(&self, origin: f32) -> f32 {
        self.hex_left(origin) + self.hex_width() + 9.0
    }

    fn cell_left(&self, origin: f32, lane: ByteLane, column: usize) -> f32 {
        match lane {
            ByteLane::Hex => {
                self.hex_left(origin)
                    + column as f32 * self.glyph * 3.0
                    + if column >= 8 { 4.0 } else { 0.0 }
            }
            ByteLane::Ascii => self.ascii_left(origin) + column as f32 * self.glyph,
        }
    }

    fn total_width(&self) -> f32 {
        EDGE * 2.0 + self.offset_width + self.hex_width() + self.width as f32 * self.glyph + 10.0
    }

    fn heading(&self, ui: &mut Ui) {
        let lang = crate::i18n::current(ui.ctx());
        let (rect, p) = strip(ui, 21.0);
        let offset = rect.left() + EDGE;
        let hex = self.hex_left(rect.left());
        let ascii = self.ascii_left(rect.left());
        p.rect_filled(rect, 0, theme::CANVAS);
        for (left, right, text) in [
            (offset, hex, crate::i18n::t(lang, "Offset", "偏移")),
            (hex, ascii, "Hex"),
            (ascii, rect.right() - EDGE, "ASCII"),
        ] {
            label(
                &p,
                lane(rect, left, right),
                text,
                theme::CAPTION_TEXT_SIZE - 1.0,
                theme::MUTED,
            );
        }
        line_bottom(&p, rect);
    }

    fn row(&self, ui: &mut Ui, bytes: &[u8], offset: usize, selected: Option<(usize, usize)>) {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let (_, rect) = ui.allocate_space(Vec2::new(
            self.total_width().max(ui.available_width()),
            HEX_HEIGHT,
        ));
        let p = ui.painter_at(rect);
        let left = rect.left() + EDGE;
        let divider = self.hex_left(rect.left()) + self.hex_width();
        let mono = FontId::monospace(theme::CAPTION_TEXT_SIZE - 0.5);
        let baseline = rect.center().y;

        let mut offset_buf = [b'0'; 16];
        let mut n = offset;
        let mut digits = 0usize;
        while n > 0 || digits < 4 {
            offset_buf[digits] = HEX[n & 0x0f];
            n >>= 4;
            digits += 1;
        }
        let mut offset_text = String::with_capacity(digits);
        for &b in offset_buf[..digits].iter().rev() {
            offset_text.push(b as char);
        }
        p.text(
            Pos2::new(left, baseline),
            Align2::LEFT_CENTER,
            offset_text,
            mono.clone(),
            theme::MUTED,
        );
        p.vline(
            divider,
            rect.y_range(),
            Stroke::new(1.0_f32, theme::SUBTLE_BORDER),
        );

        let border = Stroke::new(1.0_f32, theme::with_alpha(theme::ACCENT, 130));
        let mut hex_job = egui::text::LayoutJob::default();
        hex_job.wrap.max_width = f32::INFINITY;
        let mut ascii_job = egui::text::LayoutJob::default();
        ascii_job.wrap.max_width = f32::INFINITY;

        let mut hex_run = String::with_capacity(bytes.len().saturating_mul(3));
        let mut hex_color: Option<Color32> = None;
        let mut hex_leading = 0.0_f32;

        let mut ascii_run = String::with_capacity(bytes.len());
        let mut ascii_color: Option<Color32> = None;

        for (i, &byte) in bytes.iter().enumerate() {
            let is_selected = byte_in_field(offset + i, selected);
            if is_selected {
                let x = self.cell_left(rect.left(), ByteLane::Hex, i);
                let ascii_x = self.cell_left(rect.left(), ByteLane::Ascii, i);
                for (cell_x, w) in [(x - 1.0, self.glyph * 2.0 + 2.0), (ascii_x, self.glyph)] {
                    p.rect(
                        Rect::from_min_size(
                            Pos2::new(cell_x, rect.top() + 1.0),
                            Vec2::new(w, rect.height() - 2.0),
                        ),
                        4.0,
                        theme::BYTE_SELECTION,
                        border,
                        egui::StrokeKind::Inside,
                    );
                }
            }

            let cell_hex_color = if is_selected {
                theme::ACCENT_STRONG
            } else {
                theme::INK
            };
            if i == 8 && !hex_run.is_empty() {
                if let Some(color) = hex_color.take() {
                    hex_job.append(
                        &hex_run,
                        hex_leading,
                        egui::TextFormat::simple(mono.clone(), color),
                    );
                    hex_run.clear();
                }
                hex_leading = 4.0;
            } else if let Some(prev_color) = hex_color {
                if prev_color != cell_hex_color && !hex_run.is_empty() {
                    hex_job.append(
                        &hex_run,
                        hex_leading,
                        egui::TextFormat::simple(mono.clone(), prev_color),
                    );
                    hex_run.clear();
                    hex_leading = 0.0;
                }
            }
            hex_color = Some(cell_hex_color);
            hex_run.push(HEX[(byte >> 4) as usize] as char);
            hex_run.push(HEX[(byte & 0x0f) as usize] as char);
            if i + 1 < bytes.len() {
                hex_run.push(' ');
            }

            let cell_ascii_color = if !is_selected && !(0x20..=0x7e).contains(&byte) {
                theme::MUTED
            } else {
                cell_hex_color
            };
            if let Some(prev_color) = ascii_color {
                if prev_color != cell_ascii_color && !ascii_run.is_empty() {
                    ascii_job.append(
                        &ascii_run,
                        0.0,
                        egui::TextFormat::simple(mono.clone(), prev_color),
                    );
                    ascii_run.clear();
                }
            }
            ascii_color = Some(cell_ascii_color);
            ascii_run.push(printable_ascii(byte));
        }

        if let Some(color) = hex_color {
            if !hex_run.is_empty() {
                hex_job.append(
                    &hex_run,
                    hex_leading,
                    egui::TextFormat::simple(mono.clone(), color),
                );
            }
        }
        if let Some(color) = ascii_color {
            if !ascii_run.is_empty() {
                ascii_job.append(&ascii_run, 0.0, egui::TextFormat::simple(mono, color));
            }
        }

        if !hex_job.is_empty() {
            let hex_galley = p.layout_job(hex_job);
            let hex_pos = Pos2::new(
                self.hex_left(rect.left()),
                baseline - hex_galley.size().y * 0.5,
            );
            p.galley(hex_pos, hex_galley, theme::INK);
        }
        if !ascii_job.is_empty() {
            let ascii_galley = p.layout_job(ascii_job);
            let ascii_pos = Pos2::new(
                self.ascii_left(rect.left()),
                baseline - ascii_galley.size().y * 0.5,
            );
            p.galley(ascii_pos, ascii_galley, theme::INK);
        }
    }
}

fn capture_span(selected: Option<(usize, usize)>, raw_len: usize) -> Option<(usize, usize)> {
    selected
        .filter(|&(start, len)| start < raw_len && len > 0)
        .map(|(start, len)| (start, len.min(raw_len - start)))
}

fn selected_bytes(raw: &[u8], span: Option<(usize, usize)>) -> Option<&[u8]> {
    let (start, len) = capture_span(span, raw.len())?;
    Some(&raw[start..start + len])
}

fn bit_value(bytes: &[u8], bit: &BitField) -> Option<u64> {
    let start = usize::from(bit.bit_offset);
    let len = usize::from(bit.bit_len);
    let end = start + len;
    if len == 0 || len > 64 || end.div_ceil(8) > bytes.len() {
        return None;
    }
    Some((start..end).fold(0, |value, index| {
        (value << 1) | u64::from((bytes[index / 8] >> (7 - index % 8)) & 1)
    }))
}

fn consume_copy(ui: &Ui) -> bool {
    ui.input_mut(|input| {
        let mut copied = false;
        input.events.retain(|event| {
            let is_copy = matches!(event, egui::Event::Copy);
            copied |= is_copy;
            !is_copy
        });
        let shortcut = egui::KeyboardShortcut::new(egui::Modifiers::COMMAND, egui::Key::C);
        input.consume_shortcut(&shortcut) || copied
    })
}

fn hex_text(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut text = String::with_capacity(bytes.len().saturating_mul(3).saturating_sub(1));
    for (i, &byte) in bytes.iter().enumerate() {
        if i > 0 {
            text.push(' ');
        }
        text.push(char::from(HEX[(byte >> 4) as usize]));
        text.push(char::from(HEX[(byte & 15) as usize]));
    }
    text
}

fn copy_bytes_menu(ui: &mut Ui, bytes: Option<&[u8]>, full_raw: Option<&[u8]>) {
    let lang = crate::i18n::current(ui.ctx());
    theme::controls::menu_layout(ui, 5);
    if ui
        .add_enabled(
            bytes.is_some(),
            theme::controls::menu_item(crate::i18n::t(lang, "Copy Hex", "复制 Hex")),
        )
        .clicked()
    {
        if let Some(bytes) = bytes {
            copy_with_feedback(
                ui.ctx(),
                hex_text(bytes),
                crate::i18n::t(lang, "Copied Hex", "已复制 Hex"),
            );
            ui.close_menu();
        }
    }
    if ui
        .add_enabled(
            bytes.is_some(),
            theme::controls::menu_item(crate::i18n::t(lang, "Copy ASCII", "复制 ASCII 视图")),
        )
        .clicked()
    {
        if let Some(bytes) = bytes {
            copy_with_feedback(
                ui.ctx(),
                bytes.iter().map(|&byte| printable_ascii(byte)).collect(),
                crate::i18n::t(lang, "Copied ASCII", "已复制 ASCII"),
            );
            ui.close_menu();
        }
    }
    if let Some(raw) = full_raw {
        ui.separator();
        if ui
            .add_enabled(
                !raw.is_empty(),
                theme::controls::menu_item(crate::i18n::t(
                    lang,
                    "Copy Full Frame Hex",
                    "复制整帧 Hex",
                )),
            )
            .clicked()
        {
            copy_with_feedback(
                ui.ctx(),
                hex_text(raw),
                crate::i18n::t(lang, "Copied full frame Hex", "已复制整帧 Hex"),
            );
            ui.close_menu();
        }
    }
}

fn parse_port_field_value(value: &str) -> Option<u16> {
    value.trim().split_whitespace().next()?.parse::<u16>().ok()
}

pub(super) fn field_to_filter_predicate(
    field: &source::Field,
) -> Option<crate::source::packet_filter::FilterPredicate> {
    use crate::source::{
        packet_filter::{DecodedField, FilterPredicate},
        Address, AddressDirection, AddressMatcher,
    };
    let value = field.value.trim();
    if value.is_empty() || value == "—" || value == "-" {
        return None;
    }
    let name = field.name.as_str();
    match name {
        "IPv4 source" | "IPv6 source" => {
            let ip: std::net::IpAddr = value.parse().ok()?;
            Some(FilterPredicate::Address {
                direction: AddressDirection::Source,
                matcher: AddressMatcher::Exact(Address::Ip(ip)),
            })
        }
        "IPv4 destination" | "IPv6 destination" => {
            let ip: std::net::IpAddr = value.parse().ok()?;
            Some(FilterPredicate::Address {
                direction: AddressDirection::Destination,
                matcher: AddressMatcher::Exact(Address::Ip(ip)),
            })
        }
        "Ethernet source" => {
            let addr: Address = value.parse().ok()?;
            matches!(addr, Address::Mac(_)).then_some(FilterPredicate::Address {
                direction: AddressDirection::Source,
                matcher: AddressMatcher::Exact(addr),
            })
        }
        "Ethernet destination" => {
            let addr: Address = value.parse().ok()?;
            matches!(addr, Address::Mac(_)).then_some(FilterPredicate::Address {
                direction: AddressDirection::Destination,
                matcher: AddressMatcher::Exact(addr),
            })
        }
        "TCP source port" | "UDP source port" => {
            let port = parse_port_field_value(value)?;
            Some(FilterPredicate::Port {
                direction: AddressDirection::Source,
                range: port..=port,
            })
        }
        "TCP destination port" | "UDP destination port" => {
            let port = parse_port_field_value(value)?;
            Some(FilterPredicate::Port {
                direction: AddressDirection::Destination,
                range: port..=port,
            })
        }
        "ICMP type" => {
            let number = value.split_whitespace().next()?.parse().ok()?;
            Some(FilterPredicate::Icmpv4(
                protocol_analyzer_core::Icmpv4Kind::from_type_number(number),
            ))
        }
        _ if let Some(kind) = DecodedField::from_name(name) => Some(kind.predicate(name, value)),
        _ => Some(FilterPredicate::TextContains(value.to_lowercase())),
    }
}

fn field_copy_menu(
    ui: &mut Ui,
    field: &source::Field,
    layer: &str,
    raw: &[u8],
    decoded_value: bool,
    filter_scope: InspectorFilterScope,
) {
    let lang = crate::i18n::current(ui.ctx());
    if ui
        .add_enabled(
            decoded_value,
            theme::controls::menu_item(crate::i18n::t(lang, "Copy Value", "复制字段值")),
        )
        .clicked()
    {
        copy_with_feedback(
            ui.ctx(),
            display_field_value_localized(lang, field).into_owned(),
            crate::i18n::t(lang, "Copied field value", "已复制字段值"),
        );
        ui.close_menu();
    }
    if ui
        .add_enabled(
            decoded_value,
            theme::controls::menu_item(crate::i18n::t(
                lang,
                "Copy Name & Value",
                "复制字段名和值",
            )),
        )
        .clicked()
    {
        copy_with_feedback(
            ui.ctx(),
            format!(
                "{} = {}",
                display_field_name(lang, field, layer),
                display_field_value_localized(lang, field)
            ),
            crate::i18n::t(lang, "Copied field name and value", "已复制字段名和值"),
        );
        ui.close_menu();
    }
    if decoded_value {
        if let Some(predicate) = field_to_filter_predicate(field) {
            ui.separator();
            filter_value_menu(ui, predicate, filter_scope);
        }
    }
    ui.separator();
    copy_bytes_menu(
        ui,
        selected_bytes(raw, Some((field.offset, field.len))),
        None,
    );
}

impl InspectorFilterScope {
    #[cfg(test)]
    fn filter_blocker(self, predicate: &source::packet_filter::FilterPredicate) -> Option<String> {
        self.filter_blocker_localized(crate::i18n::Language::ZhCn, predicate)
    }

    fn filter_blocker_localized(
        self,
        lang: crate::i18n::Language,
        predicate: &source::packet_filter::FilterPredicate,
    ) -> Option<String> {
        use source::packet_filter::{DecodedField, FilterCondition, FilterPredicate, FilterRelation};
        match self {
            Self::Indexed => {
                let condition = FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: predicate.clone(),
                };
                // Use the same validation as the packet list and saved tracks.
                PacketFilterSet::new(FilterMode::All, vec![condition])
                    .and_then(|filters| crate::local_viewport::filter(&filters, None))
                    .err()
            }
            Self::RemotePaged => Some(
                crate::i18n::t(
                    lang,
                    "This remote version does not support field filtering",
                    "这个远端版本不支持按字段筛选",
                )
                .into(),
            ),
            Self::RemoteHeaders
                if matches!(
                    predicate,
                    FilterPredicate::TextContains(text)
                        if DecodedField::read(text)
                            .is_some_and(|(kind, _, _)| kind != DecodedField::Wire)
                ) =>
            {
                Some(
                    crate::i18n::t(
                        lang,
                        "Headers only; cannot filter by application-layer fields",
                        "仅载入了包头，无法按应用层字段筛选",
                    )
                    .into(),
                )
            }
            _ => None,
        }
    }
}

fn filter_value_menu(
    ui: &mut Ui,
    predicate: crate::source::packet_filter::FilterPredicate,
    filter_scope: InspectorFilterScope,
) {
    use crate::source::packet_filter::{DecodedField, FilterPredicate};
    let lang = crate::i18n::current(ui.ctx());
    let decoded_field = match &predicate {
        FilterPredicate::TextContains(text) => DecodedField::read(text),
        _ => None,
    };
    let summary_search =
        matches!(&predicate, FilterPredicate::TextContains(_)) && decoded_field.is_none();
    let disabled_reason = filter_scope.filter_blocker_localized(lang, &predicate);
    let include = if summary_search {
        crate::i18n::t(lang, "Search in summary", "在摘要中搜索")
    } else {
        crate::i18n::t(lang, "Filter by this value", "按此值筛选")
    };
    let exclude = if summary_search {
        crate::i18n::t(
            lang,
            "Exclude packets matching summary",
            "排除含此摘要文本的报文",
        )
    } else {
        crate::i18n::t(lang, "Exclude this value", "排除此值")
    };
    let filter_button = |ui: &mut Ui, label| {
        let response = ui.add_enabled(disabled_reason.is_none(), theme::controls::menu_item(label));
        let response = if let Some(reason) = disabled_reason.as_deref() {
            response.on_disabled_hover_text(reason)
        } else if summary_search {
            response.on_hover_text(crate::i18n::t(
                lang,
                "Search packet summary, protocol, and endpoints",
                "搜索原始报文摘要、协议和端点",
            ))
        } else {
            response
        };
        response.clicked()
    };
    if filter_button(ui, include) {
        push_inspector_action(
            ui.ctx(),
            InspectorUiAction::FilterCondition(crate::source::packet_filter::FilterCondition {
                relation: crate::source::packet_filter::FilterRelation::Is,
                predicate: predicate.clone(),
            }),
        );
        ui.close_menu();
    }
    if filter_button(ui, exclude) {
        push_inspector_action(
            ui.ctx(),
            InspectorUiAction::FilterCondition(crate::source::packet_filter::FilterCondition {
                relation: crate::source::packet_filter::FilterRelation::IsNot,
                predicate,
            }),
        );
        ui.close_menu();
    }
}

#[derive(Clone, Copy)]
enum ByteLane {
    Hex,
    Ascii,
}

#[derive(Clone, Copy)]
struct ByteHitLayout {
    columns: ByteColumns,
    origin: Pos2,
    viewport: Rect,
}

impl ByteHitLayout {
    fn hit(
        self,
        pointer: Pos2,
        raw_len: usize,
        dragging: Option<ByteLane>,
    ) -> Option<(usize, ByteLane)> {
        let width = self.columns.width;
        if let Some(lane) = dragging {
            // Crossing the divider continues in the destination column. In
            // margins and the horizontal gap, use the nearest cell of this lane.
            let lane = self.lane(pointer.x).unwrap_or(lane);
            let column = (0..width).min_by(|&a, &b| {
                let center = |column| {
                    self.columns.cell_left(self.origin.x, lane, column)
                        + self.cell_width(lane) * 0.5
                };
                (center(a) - pointer.x)
                    .abs()
                    .total_cmp(&(center(b) - pointer.x).abs())
            })?;
            let bottom = (self.viewport.bottom() - 0.01).max(self.viewport.top());
            let row = self.row(pointer.y.clamp(self.viewport.top(), bottom));
            return Some(((row.saturating_mul(width) + column).min(raw_len - 1), lane));
        }
        if !self.viewport.contains(pointer) {
            return None;
        }
        let lane = self.lane(pointer.x)?;
        let column = (0..width).find(|&column| {
            let left = self.columns.cell_left(self.origin.x, lane, column);
            (left..left + self.cell_width(lane)).contains(&pointer.x)
        })?;
        let byte = self.row(pointer.y).saturating_mul(width) + column;
        (byte < raw_len).then_some((byte, lane))
    }

    fn row(self, y: f32) -> usize {
        ((y - self.origin.y) / HEX_HEIGHT).floor() as usize
    }

    fn cell_width(self, lane: ByteLane) -> f32 {
        self.columns.glyph
            * match lane {
                ByteLane::Hex => 2.0,
                ByteLane::Ascii => 1.0,
            }
    }

    fn lane(self, x: f32) -> Option<ByteLane> {
        [ByteLane::Hex, ByteLane::Ascii].into_iter().find(|&lane| {
            let left = self.columns.cell_left(self.origin.x, lane, 0);
            let right = self
                .columns
                .cell_left(self.origin.x, lane, self.columns.width - 1)
                + self.cell_width(lane);
            (left..right).contains(&x)
        })
    }
}

fn byte_input(
    ui: &mut Ui,
    id: Id,
    raw_len: usize,
    state: &mut PacketInspector,
) -> Option<ByteInput> {
    let layout = state.byte_layout?;
    if raw_len == 0 || !layout.viewport.intersects(ui.clip_rect()) {
        state.byte_drag = None;
        return None;
    }
    let response = ui.ctx().read_response(id)?;
    if response.secondary_clicked() {
        if let Some((head, _)) = response
            .interact_pointer_pos()
            .and_then(|pointer| layout.hit(pointer, raw_len, None))
        {
            response.request_focus();
            if !byte_in_field(head, capture_span(state.span, raw_len)) {
                return Some(ByteInput {
                    selection: ByteSelection { anchor: head, head },
                    whole_field: true,
                    follow: None,
                });
            }
        }
    }
    let primary = egui::PointerButton::Primary;
    let (press, pointer, released, down) = ui.input(|input| {
        let press = input.events.iter().find_map(|event| match event {
            egui::Event::PointerButton {
                pos,
                button,
                pressed: true,
                modifiers,
            } if *button == primary => Some((*pos, modifiers.shift)),
            _ => None,
        });
        (
            press,
            input.pointer.interact_pos(),
            input.pointer.primary_released(),
            input.pointer.primary_down(),
        )
    });
    let mut changed = None;
    if let Some((point, extend)) = press.filter(|_| {
        response.is_pointer_button_down_on()
            || response.clicked_by(primary)
            || response.drag_started_by(primary)
            || response.drag_stopped()
    }) {
        if let Some((head, lane)) = layout.hit(point, raw_len, None) {
            let anchor = if extend {
                state
                    .byte_selection
                    .map_or(head, |selection| selection.anchor)
            } else {
                head
            };
            state.byte_drag = Some(ByteDrag {
                lane,
                manual: extend,
            });
            changed = Some(ByteInput {
                selection: ByteSelection { anchor, head },
                whole_field: !extend,
                follow: None,
            });
            response.request_focus();
        }
    }
    if let (Some(drag), Some(pointer), Some(selection)) = (
        state.byte_drag,
        pointer,
        changed
            .as_ref()
            .map(|input| input.selection)
            .or(state.byte_selection),
    ) {
        if let Some((head, lane)) = layout.hit(pointer, raw_len, Some(drag.lane)) {
            let follow = if down && pointer.y < layout.viewport.top() {
                Some(head.saturating_sub(layout.columns.width))
            } else if down && pointer.y >= layout.viewport.bottom() {
                Some((head + layout.columns.width).min(raw_len - 1))
            } else {
                None
            };
            // Movement and release can share a frame without an intervening
            // egui drag event. A stationary press keeps its field.
            let moved = head != selection.anchor || follow.is_some();
            let manual = drag.manual
                || (moved
                    && (response.dragged_by(primary)
                        || response.drag_stopped_by(primary)
                        || (released && !response.clicked_by(primary))));
            if manual && (!drag.manual || head != selection.head || follow.is_some()) {
                state.byte_drag = Some(ByteDrag { lane, manual: true });
                changed = Some(ByteInput {
                    selection: ByteSelection { head, ..selection },
                    whole_field: false,
                    follow,
                });
            }
        }
    }
    if released || !down {
        state.byte_drag = None;
    }
    if changed.is_some() || !response.has_focus() || down {
        return changed;
    }

    let selection = state.byte_selection.unwrap_or_else(|| {
        let head = capture_span(state.span, raw_len)
            .map_or(state.first_byte.min(raw_len - 1), |(start, _)| start);
        ByteSelection { anchor: head, head }
    });
    let width = layout.columns.width;
    ui.input_mut(|input| {
        let extend = input.modifiers.shift;
        let modifiers = if extend {
            egui::Modifiers::SHIFT
        } else {
            egui::Modifiers::NONE
        };
        let head = if input.consume_key(modifiers, egui::Key::ArrowLeft) {
            selection.head.saturating_sub(1)
        } else if input.consume_key(modifiers, egui::Key::ArrowRight) {
            selection.head + 1
        } else if input.consume_key(modifiers, egui::Key::ArrowUp) {
            selection.head.saturating_sub(width)
        } else if input.consume_key(modifiers, egui::Key::ArrowDown) {
            selection.head + width
        } else if input.consume_key(modifiers, egui::Key::Home) {
            0
        } else if input.consume_key(modifiers, egui::Key::End) {
            raw_len - 1
        } else {
            return None;
        }
        .min(raw_len - 1);
        let anchor = if extend { selection.anchor } else { head };
        Some(ByteInput {
            selection: ByteSelection { anchor, head },
            whole_field: false,
            follow: Some(head),
        })
    })
}

enum ByteScroll {
    StartAt(usize),
    Reveal(usize),
}

#[allow(clippy::too_many_arguments)]
fn raw_bytes(
    ui: &mut Ui,
    raw: &Result<Vec<u8>, String>,
    selected: Option<(usize, usize)>,
    frame_changed: bool,
    target: Option<ByteScroll>,
    input_id: Id,
    state: &mut PacketInspector,
    collapse_toggle: Option<&mut bool>,
) {
    let (rect, p) = strip(ui, theme::CONTROL_HEIGHT);
    let left = rect.left() + EDGE;
    let right = rect.right() - EDGE;
    let lang = crate::i18n::current(ui.ctx());
    let copy_label = crate::i18n::t(lang, "Copy", "复制");
    let copy_w = theme::Disclosure::new(copy_label, theme::metrics::Size::Compact)
        .width(ui)
        .ceil()
        .max(60.0);
    let copy_rect = Rect::from_min_size(
        Pos2::new(right - copy_w, rect.center().y - theme::COMPACT_HEIGHT / 2.),
        Vec2::new(copy_w, theme::COMPACT_HEIGHT),
    );
    if let Some(open) = collapse_toggle {
        let toggle_rect =
            Rect::from_min_max(rect.min, Pos2::new(copy_rect.left() - 6.0, rect.bottom()));
        let toggle_resp = ui
            .interact(
                toggle_rect,
                ui.make_persistent_id("raw-bytes-collapse-header"),
                Sense::click(),
            )
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(crate::i18n::tr(
                ui.ctx(),
                "Collapse raw bytes pane",
                "收起原始字节面板",
            ));
        p.rect_filled(
            rect,
            0,
            if toggle_resp.hovered() || toggle_resp.has_focus() {
                theme::ROLL_OVER
            } else {
                theme::PAPER
            },
        );
        if toggle_resp.has_focus() {
            theme::focus(&p, toggle_rect.shrink(2.0));
        }
        let header_title = raw_bytes_title(lang, '▼', raw.as_ref().ok().map(Vec::len));
        toggle_resp.widget_info(|| {
            WidgetInfo::selected(WidgetType::CollapsingHeader, true, true, &header_title)
        });
        label(
            &p,
            lane(rect, left, copy_rect.left() - 8.0),
            &header_title,
            theme::CAPTION_TEXT_SIZE - 0.5,
            if raw.is_err() {
                theme::ERROR
            } else if toggle_resp.hovered() || toggle_resp.has_focus() {
                theme::ACCENT_STRONG
            } else {
                theme::INK
            },
        );
        if toggle_resp.clicked() {
            *open = !*open;
        }
    } else {
        label(
            &p,
            lane(rect, left, (right - 135.0).min(copy_rect.left() - 8.0)),
            crate::i18n::t(lang, "Bytes", "原始字节"),
            13.5,
            theme::INK,
        );
    }
    let raw = match raw {
        Ok(bytes) if !bytes.is_empty() => bytes,
        Ok(_) => {
            pane_message(
                ui,
                crate::i18n::t(lang, "No bytes captured for this packet.", "此报文没有捕获到字节。"),
                false,
            );
            return;
        }
        Err(_) => return,
    };
    let selected = capture_span(selected, raw.len());
    let selection = selected_bytes(raw, selected);
    let mut copy = clipped_child(ui, "copy-raw-byte-selection", copy_rect);
    theme::controls::compact_row(&mut copy);
    copy.add_enabled_ui(selection.is_some() || !raw.is_empty(), |ui| {
        theme::Disclosure::new(copy_label, theme::metrics::Size::Compact)
            .menu(ui, |ui| copy_bytes_menu(ui, selection, Some(raw)))
            .on_hover_text(crate::i18n::t(
                lang,
                "Copy selected byte range or full frame hex",
                "复制已选的字节范围或整帧 Hex",
            ));
    });
    if let Some(span) = selected {
        let value = format_byte_span_badge(span);
        let badge_right = copy_rect.left() - 8.0;
        let badge_left = (left + 150.0).min(badge_right);
        if badge_right > badge_left + 10.0 {
            figure(
                &p,
                lane(rect, badge_left, badge_right),
                &value,
                12.0,
                theme::ACCENT,
                Align::Max,
            );
        }
    }
    let columns = ByteColumns::new(&p, rect.width(), raw.len());
    columns.heading(ui);
    let scroll = egui::ScrollArea::both()
        .id_salt("frame-byte-scroll")
        .max_height(ui.available_height().max(0.0).floor())
        .drag_to_scroll(false)
        .auto_shrink([false, false]);
    let area = ui.available_rect_before_wrap().intersect(ui.clip_rect());
    let height = area.height().max(0.0).floor();
    let count = raw.len().div_ceil(columns.width);
    let position = |byte| (byte / columns.width) as f32 * HEX_HEIGHT;
    let offset = match target {
        Some(ByteScroll::StartAt(byte)) => Some(position(byte)),
        Some(ByteScroll::Reveal(byte)) => {
            let top = position(byte);
            let old_offset = egui::scroll_area::State::load(
                ui.ctx(),
                ui.make_persistent_id(Id::new("frame-byte-scroll")),
            )
            .map_or(0.0, |scroll| scroll.offset.y);
            Some(old_offset.clamp((top + HEX_HEIGHT - height).min(top).max(0.0), top))
        }
        None if frame_changed => Some(0.0),
        None if state.row_width != columns.width => Some(position(state.first_byte)),
        None => None,
    };
    let scroll = offset.map_or(scroll.clone(), |offset| {
        scroll.vertical_scroll_offset(
            offset
                .min((count as f32 * HEX_HEIGHT - height).max(0.0))
                .floor(),
        )
    });
    let scroll = scroll.show_rows(ui, HEX_HEIGHT, count, |ui, rows| {
        let origin = ui.cursor().min - Vec2::new(0.0, rows.start as f32 * HEX_HEIGHT);
        let viewport = Rect::from_min_size(
            origin,
            Vec2::new(columns.total_width(), count as f32 * HEX_HEIGHT),
        )
        .intersect(ui.clip_rect())
        .intersect(area);
        let layout = ByteHitLayout {
            columns,
            origin,
            viewport,
        };
        if !viewport.is_positive() {
            return layout;
        }
        let response = ui.interact(viewport, input_id, Sense::click_and_drag());
        response.widget_info(|| {
            let name = if lang.is_en() {
                match selected {
                    Some((start, len)) => format!("Raw bytes, offset {start}, {len} bytes selected"),
                    None => format!("Raw bytes, {} bytes total", raw.len()),
                }
            } else {
                match selected {
                    Some((start, len)) => format!("原始字节，偏移 {start}，选中 {len} 字节"),
                    None => format!("原始字节，共 {} 字节", raw.len()),
                }
            };
            WidgetInfo::labeled(WidgetType::SelectableLabel, true, name)
        });
        if response
            .hover_pos()
            .is_some_and(|pointer| layout.hit(pointer, raw.len(), None).is_some())
        {
            ui.ctx().set_cursor_icon(egui::CursorIcon::Text);
        }
        if response.context_menu_opened()
            || response
                .interact_pointer_pos()
                .is_some_and(|pointer| layout.hit(pointer, raw.len(), None).is_some())
            || !raw.is_empty()
        {
            response.context_menu(|ui| copy_bytes_menu(ui, selection, Some(raw)));
        }
        for row in rows {
            let offset = row * columns.width;
            columns.row(
                ui,
                &raw[offset..raw.len().min(offset + columns.width)],
                offset,
                selected,
            );
        }
        if response.has_focus() {
            if consume_copy(ui) {
                if let Some(selection) = selection {
                    copy_with_feedback(
                        ui.ctx(),
                        hex_text(selection),
                        crate::i18n::t(lang, "Copied Hex", "已复制 Hex"),
                    );
                }
            }
            ui.memory_mut(|memory| {
                memory.set_focus_lock_filter(
                    input_id,
                    egui::EventFilter {
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        ..Default::default()
                    },
                );
            });
            theme::focus(&ui.painter_at(viewport), viewport.shrink(1.0));
        }
        layout
    });
    state.row_width = columns.width;
    state.first_byte = (scroll.state.offset.y / HEX_HEIGHT).floor() as usize * columns.width;
    state.byte_layout = Some(scroll.inner);
    if state.byte_drag.is_some() && target.is_some() {
        theme::request_paced_repaint(ui.ctx(), 16);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_tree_defaults_to_payload_relevant_layer_and_keeps_chain_collapsed() {
        let groups = vec![vec![0], vec![1], vec![2]];
        let layer = |protocol, parent| ProtocolLayer {
            protocol,
            parent,
            offset: 0,
            captured_len: 1,
            declared_len: Some(1),
            header_len: Some(1),
            field_indices: vec![0],
            bit_fields: Vec::new(),
        };
        let layers = vec![
            layer(ProtocolKind::Ethernet, None),
            layer(ProtocolKind::Ipv4, Some(0)),
            layer(ProtocolKind::Udp, Some(1)),
        ];
        let initial = default_field_group(&groups, &layers);

        assert_eq!(initial, Some(2), "prefer the transport layer");
        assert!(field_group_open_by_default(2, initial));
        assert!(!field_group_open_by_default(1, initial));
        assert!(!field_group_open_by_default(0, initial));

        let tcp_layers = vec![
            layer(ProtocolKind::Ethernet, None),
            layer(ProtocolKind::Ipv4, Some(0)),
            layer(ProtocolKind::Tcp, Some(1)),
        ];
        assert_eq!(default_field_group(&groups, &tcp_layers), Some(2));
    }

    #[test]
    fn protocol_tree_falls_back_to_unquoted_outer_content() {
        let layer = |protocol, parent| ProtocolLayer {
            protocol,
            parent,
            offset: 0,
            captured_len: 1,
            declared_len: Some(1),
            header_len: Some(1),
            field_indices: vec![0],
            bit_fields: Vec::new(),
        };
        let groups = vec![vec![0], vec![1], vec![2], vec![3]];
        let layers = vec![
            layer(ProtocolKind::Ethernet, None),
            layer(ProtocolKind::Ipv4, Some(0)),
            layer(ProtocolKind::Icmpv4, Some(1)),
            layer(ProtocolKind::Tcp, Some(2)),
        ];

        assert_eq!(default_field_group(&groups, &layers), Some(2));
        assert_eq!(
            default_field_group(&[vec![0]], &[layer(ProtocolKind::Ethernet, None)]),
            Some(0)
        );
        assert_eq!(default_field_group(&[], &[]), None);
    }

    struct TestInspector {
        ctx: egui::Context,
        fields: Result<Vec<source::Field>, String>,
        layers: Vec<ProtocolLayer>,
        raw: Result<Vec<u8>, String>,
        state: PacketInspector,
        span: Option<(usize, usize)>,
        width: f32,
    }

    impl TestInspector {
        fn new(
            fields: Result<Vec<source::Field>, String>,
            layers: Vec<ProtocolLayer>,
            raw: Vec<u8>,
            width: f32,
        ) -> Self {
            let ctx = egui::Context::default();
            theme::install_numeric_font(&ctx);
            Self {
                ctx,
                fields,
                layers,
                raw: Ok(raw),
                state: PacketInspector::default(),
                span: None,
                width,
            }
        }

        fn render(&mut self, events: Vec<egui::Event>) -> egui::FullOutput {
            let window = Rect::from_min_size(Pos2::ZERO, Vec2::new(self.width, 355.0));
            let modifiers = events
                .iter()
                .find_map(|event| match event {
                    egui::Event::Key { modifiers, .. } => Some(*modifiers),
                    _ => None,
                })
                .unwrap_or_default();
            self.ctx.run(
                egui::RawInput {
                    screen_rect: Some(window),
                    events,
                    modifiers,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            let mut tree = clipped_child(
                                ui,
                                "test-tree",
                                Rect::from_min_max(Pos2::ZERO, Pos2::new(window.right(), 150.0)),
                            );
                            let mut bytes = clipped_child(
                                ui,
                                "test-bytes",
                                Rect::from_min_max(Pos2::new(0.0, 157.0), window.max),
                            );
                            inspect_packet(
                                &mut tree,
                                Some((&mut bytes, None)),
                                &self.fields,
                                &self.layers,
                                &self.raw,
                                Some(1),
                                false,
                                &mut self.state,
                                &mut self.span,
                            );
                        });
                },
            )
        }

        fn point(&self, offset: usize, lane: ByteLane) -> Pos2 {
            byte_point(self.state.byte_layout.unwrap(), offset, lane)
        }

        fn press(&mut self, point: Pos2) -> egui::FullOutput {
            self.render(vec![egui::Event::PointerMoved(point), button(point, true)])
        }

        fn release(&mut self, point: Pos2) -> egui::FullOutput {
            self.render(vec![button(point, false)])
        }

        fn key(&mut self, key: egui::Key, modifiers: egui::Modifiers) -> egui::FullOutput {
            self.render(vec![egui::Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers,
            }])
        }
    }

    fn byte_point(layout: ByteHitLayout, offset: usize, lane: ByteLane) -> Pos2 {
        let row = offset / layout.columns.width;
        let column = offset % layout.columns.width;
        Pos2::new(
            layout.columns.cell_left(layout.origin.x, lane, column) + 2.0,
            layout.origin.y + (row as f32 + 0.5) * HEX_HEIGHT,
        )
    }

    fn button(pos: Pos2, pressed: bool) -> egui::Event {
        egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        }
    }

    fn field(name: &str, offset: usize, len: usize) -> source::Field {
        source::Field {
            name: name.into(),
            value: "00".into(),
            offset,
            len,
        }
    }

    fn layer(
        protocol: ProtocolKind,
        parent: Option<usize>,
        field_indices: Vec<usize>,
    ) -> ProtocolLayer {
        ProtocolLayer {
            protocol,
            parent,
            field_indices,
            offset: 0,
            captured_len: 0,
            declared_len: None,
            header_len: None,
            bit_fields: Vec::new(),
        }
    }

    #[test]
    fn byte_hit_prefers_nested_fields_and_splits_only_uncovered_captured_ranges() {
        let fields = [
            field("outer header", 1, 11),
            field("inner header", 3, 8),
            field("inner leaf", 6, 2),
            field("same bytes", 6, 2),
            field("empty", 14, 0),
            field("partially captured", 16, usize::MAX),
            field("uncaptured", 20, 1),
        ];
        let layers = [
            layer(ProtocolKind::Pktap, None, vec![0, 2]),
            layer(ProtocolKind::Udp, Some(0), vec![1, 2, 3, 900]),
        ];
        let index = FieldIndex::new(&fields, &layers, &[0; 18]);
        assert_eq!(index.group_fields[0], vec![0]);
        assert_eq!(index.group_fields[1], vec![1, 2, 3]);
        assert_eq!(
            index
                .gaps
                .iter()
                .map(|field| (field.offset, field.len))
                .collect::<Vec<_>>(),
            vec![(0, 1), (12, 4)]
        );
        assert_eq!(index.field_at(0), Some(7));
        assert_eq!(index.field_at(1), Some(0));
        assert_eq!(index.field_at(3), Some(1));
        assert_eq!(index.field_at(6), Some(2));
        assert_eq!(index.field_at(8), Some(1));
        assert_eq!(index.field_at(16), Some(5));
        assert_eq!(index.field_at(17), Some(5));
        assert_eq!(index.field_at(18), None);
        assert_eq!(index.in_span((6, 8)), vec![0, 1, 2, 8]);
    }

    #[test]
    fn dns_rr_child_rows_reveal_exact_bytes_and_filter_dns_and_mdns() {
        use crate::source::{
            packet_filter::{FilterCondition, FilterMode, FilterRelation, PacketFilterSet},
            session_worker::{FrameQuery, PageScope, ProtocolQuery},
        };
        use protocol_analyzer_core::{Observation, SourceMetadata};

        let dns = b"\0\0\x84\0\0\0\0\x01\0\0\0\0\x03svc\x05local\0\0\x21\0\x01\0\0\0\x78\0\x11\0\0\0\0\x1f\x90\x03foo\x05local\0";
        let mut raw = source::sample().raw(0).unwrap();
        raw.truncate(42);
        raw[16..18].copy_from_slice(&((28 + dns.len()) as u16).to_be_bytes());
        raw[34..36].copy_from_slice(&5353u16.to_be_bytes());
        raw[36..38].copy_from_slice(&5353u16.to_be_bytes());
        raw[38..40].copy_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        raw.extend_from_slice(dns);
        let layers = protocol_analyzer_core::inspect_frame_layers(1, &raw, &[]);
        let mut view = TestInspector::new(Ok(Vec::new()), layers, raw.clone(), 720.0);
        view.render(Vec::new());
        let expected = [
            ("TYPE", "SRV (33)", 65, 2, 1),
            ("CLASS", "IN", 67, 2, 1),
            ("TTL", "120s", 69, 4, 1),
            ("RDATA", "0 0 8080 foo.local", 75, 17, 1),
            ("目标主机 (Target)", "foo.local", 81, 11, 2),
        ];
        let index = view.state.index.clone().unwrap();
        let rows = index.group_fields[view.layers.len()].as_slice();
        for (name, value, start, len, depth) in expected {
            let id = rows
                .iter()
                .copied()
                .find(|&id| indexed_field(&[], &index, id).name == name)
                .unwrap();
            let field = indexed_field(&[], &index, id);
            assert_eq!(
                (field.value.as_str(), field.offset, field.len),
                (value, start, len)
            );
            assert_eq!(index.field_indent(0, id), depth);
            if name != "RDATA" {
                for byte in start..start + len {
                    assert_eq!(index.field_at(byte), Some(id));
                }
            }
            assert!(field_to_filter_predicate(field).is_some());
        }
        let target = view.point(81, ByteLane::Hex);
        let hit = view.press(target);
        view.release(target);
        rendered_text_center(&hit, "foo.local");
        assert_eq!(view.state.field, index.field_at(81));
        assert_eq!(view.span, Some((81, 11)));

        let mut unicast = raw.clone();
        unicast[34..36].copy_from_slice(&53u16.to_be_bytes());
        unicast[36..38].copy_from_slice(&49152u16.to_be_bytes());
        let mut other = raw.clone();
        other[82..85].copy_from_slice(b"bar");
        other[72] = 60;
        let mut session = Session::new_live(SourceMetadata {
            backend: "DNS RR".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(
                [raw, unicast, other]
                    .into_iter()
                    .enumerate()
                    .map(|(id, data)| Observation {
                        timestamp_ticks: Some(id as u64 + 1),
                        ticks_per_second: Some(1),
                        timestamp_offset_seconds: Some(0),
                        interface_id: 0,
                        section: 0,
                        linktype: 1,
                        original_len: data.len() as u32,
                        data,
                    })
                    .collect(),
            )
            .unwrap();
        for (name, value, _, _, _) in expected {
            let condition = FilterCondition {
                relation: FilterRelation::Is,
                predicate: field_to_filter_predicate(&source::Field {
                    name: name.to_owned(),
                    value: value.to_owned(),
                    offset: 0,
                    len: 0,
                })
                .unwrap(),
            };
            let query = FrameQuery {
                section: 0,
                scope: PageScope::Overall,
                protocol: ProtocolQuery::All,
                filter: PacketFilterSet::new(FilterMode::All, vec![condition]).unwrap(),
                text: String::new(),
            };
            let expected_ids: &[usize] = if matches!(name, "TYPE" | "CLASS") {
                &[0, 1, 2]
            } else {
                &[0, 1]
            };
            assert_eq!(
                session.filtered_time_indices(&query, 0.0, 10.0),
                expected_ids,
                "{name}"
            );
        }
    }

    #[test]
    fn bit_values_follow_core_msb_offsets_and_omit_incomplete_ranges() {
        let mut bit = BitField {
            name: "example".into(),
            field_index: 0,
            bit_offset: 6,
            bit_len: 4,
        };
        assert_eq!(bit_value(&[0b00000011, 0b10000000], &bit), Some(0b1110));
        assert_eq!(bit_value(&[0b00000011], &bit), None);
        bit.bit_len = 0;
        assert_eq!(bit_value(&[0xff], &bit), None);
    }

    #[test]
    fn hex_click_opens_group_and_ascii_drag_highlights_multiple_fields_in_the_input_frame() {
        let mut view = TestInspector::new(
            Ok(vec![
                field("IPv4 first", 0, 5),
                field("UDP first", 5, 5),
                field("UDP second", 10, 8),
            ]),
            vec![
                layer(ProtocolKind::Ipv4, None, vec![0]),
                layer(ProtocolKind::Udp, Some(0), vec![1, 2]),
            ],
            vec![b'X'; 25],
            360.0,
        );
        let initial = view.render(Vec::new());
        let header = rendered_text_center(&initial, "UDP");
        view.press(header);
        view.release(header);
        let start = view.point(6, ByteLane::Hex);
        let clicked = view.press(start);
        assert_eq!(view.span, Some((5, 5)));
        assert_eq!(view.state.field, Some(1));
        assert_eq!(highlighted_byte_cells(&clicked), 10);
        assert!(
            has_visible_selection(&clicked),
            "the clicked byte expands and reveals its field immediately"
        );
        view.release(start);

        let start = view.point(3, ByteLane::Ascii);
        let end = view.point(13, ByteLane::Hex);
        view.press(start);
        let dragged = view.render(vec![egui::Event::PointerMoved(end)]);
        assert_eq!(view.span, Some((3, 11)));
        assert_eq!(view.state.field, Some(2));
        assert_eq!(view.state.related, vec![0, 1, 2]);
        assert!(has_visible_selection(&dragged));
        view.render(vec![egui::Event::PointerMoved(start)]);
        assert_eq!(
            view.span,
            Some((3, 1)),
            "a drag returning to its anchor keeps the manual span"
        );
        view.render(vec![egui::Event::PointerMoved(end)]);
        view.release(end);
        view.width = 660.0;
        view.render(Vec::new());
        assert_eq!(
            view.span,
            Some((3, 11)),
            "resizing and finishing the drag preserve the exact selection"
        );

        let start = view.point(4, ByteLane::Ascii);
        let end = view.point(12, ByteLane::Ascii);
        view.press(start);
        view.render(vec![egui::Event::PointerMoved(end), button(end, false)]);
        assert_eq!(
            view.span,
            Some((4, 9)),
            "movement and release can arrive together"
        );
    }

    fn has_visible_selection(output: &egui::FullOutput) -> bool {
        output.shapes.iter().any(|clipped| {
            matches!(&clipped.shape, egui::Shape::Rect(rect)
                if rect.fill == theme::SELECTION && clipped.clip_rect.intersects(rect.rect))
        })
    }

    fn highlighted_byte_cells(output: &egui::FullOutput) -> usize {
        output
            .shapes
            .iter()
            .filter(|clipped| {
                matches!(&clipped.shape, egui::Shape::Rect(rect)
                if rect.fill == theme::BYTE_SELECTION && rect.rect.height() < HEX_HEIGHT)
            })
            .count()
    }

    fn has_copied_text(output: &egui::FullOutput, expected: &str) -> bool {
        output.platform_output.commands.iter().any(
            |command| matches!(command, egui::OutputCommand::CopyText(text) if text == expected),
        )
    }

    fn rendered_text_center(output: &egui::FullOutput, expected: &str) -> Pos2 {
        output
            .shapes
            .iter()
            .find_map(|shape| {
                let egui::Shape::Text(text) = &shape.shape else {
                    return None;
                };
                let rect = Rect::from_min_size(text.pos, text.galley.size());
                (text.galley.text() == expected && shape.clip_rect.contains(rect.center()))
                    .then(|| rect.center())
            })
            .unwrap_or_else(|| panic!("missing visible text: {expected}"))
    }

    #[test]
    fn field_keyboard_scrolls_and_copy_routes_to_the_focused_pane() {
        let mut fields: Vec<_> = (0..24)
            .map(|offset| field(&format!("Field {offset}"), offset, 1))
            .collect();
        fields[23].value = "decoded tail".into();
        let mut view = TestInspector::new(Ok(fields), Vec::new(), (0x20..0x38).collect(), 300.0);
        let output = view.render(Vec::new());
        let pointer = rendered_text_center(&output, "Field 0");
        view.press(pointer);
        view.release(pointer);
        view.key(egui::Key::ArrowDown, egui::Modifiers::NONE);
        assert_eq!(view.span, Some((1, 1)));
        let tail = view.key(egui::Key::End, egui::Modifiers::NONE);
        assert!(has_visible_selection(&tail));
        assert_eq!(view.span, Some((23, 1)));
        let field_copy = view.render(vec![egui::Event::Copy]);
        assert!(has_copied_text(&field_copy, "decoded tail"));
        view.key(egui::Key::Home, egui::Modifiers::NONE);
        assert_eq!(view.span, Some((0, 1)));

        let pointer = view.point(4, ByteLane::Ascii);
        view.press(pointer);
        view.release(pointer);
        let raw_copy = view.key(egui::Key::C, egui::Modifiers::COMMAND);
        assert!(has_copied_text(&raw_copy, "24"));
        view.key(egui::Key::ArrowRight, egui::Modifiers::SHIFT);
        let range_copy = view.render(vec![egui::Event::Copy]);
        assert!(has_copied_text(&range_copy, "24 25"));
    }

    #[test]
    fn context_copy_uses_only_captured_bytes_and_keeps_the_range_on_a_secondary_click() {
        let mut view = TestInspector::new(
            Ok(vec![field("truncated", 1, 20)]),
            Vec::new(),
            vec![0, b'A', 0x80, b'Z'],
            250.0,
        );
        view.render(Vec::new());
        let first = view.point(1, ByteLane::Hex);
        let second = view.point(2, ByteLane::Ascii);
        view.press(first);
        view.render(vec![egui::Event::PointerMoved(second)]);
        view.release(second);
        assert_eq!(view.span, Some((1, 2)));

        let secondary = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        view.render(vec![
            egui::Event::PointerMoved(second),
            secondary(second, true),
        ]);
        view.render(vec![secondary(second, false)]);
        let menu = view.render(Vec::new());
        let ascii = rendered_text_center(&menu, "复制 ASCII 视图");
        view.press(ascii);
        assert!(has_copied_text(&view.release(ascii), "A."));
        assert_eq!(view.span, Some((1, 2)));

        let pane = view.render(Vec::new());
        let copy = rendered_text_center(&pane, "复制");
        view.press(copy);
        view.release(copy);
        let menu = view.render(Vec::new());
        let hex = rendered_text_center(&menu, "复制 Hex");
        view.press(hex);
        assert!(has_copied_text(&view.release(hex), "41 80"));

        let pane = view.render(Vec::new());
        let tree_row = rendered_text_center(&pane, "truncated");
        view.render(vec![
            egui::Event::PointerMoved(tree_row),
            secondary(tree_row, true),
        ]);
        view.render(vec![secondary(tree_row, false)]);
        let menu = view.render(Vec::new());
        let hex = rendered_text_center(&menu, "复制 Hex");
        view.press(hex);
        assert!(has_copied_text(&view.release(hex), "41 80 5A"));
    }

    #[test]
    fn capture_metadata_initial_viewport_ends_on_complete_rows_at_detail_size() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let session = source::from_capture(
            protocol_analyzer_core::Capture::from_bytes(
                include_bytes!("../../../cli/fixtures/analysis-demo.pcap").to_vec(),
            )
            .expect("the six-frame DNS fixture is valid"),
        );
        assert_eq!(session.packets.len(), 6, "use the native six-frame fixture");
        app.load(session, String::new());
        app.activate_frame(2);
        app.refresh_detail_snapshot();
        app.drawer_open = true;

        let render = |app: &mut Analyzer, events| {
            let mut metadata_scroll_id = None;
            let mut input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 592.0))),
                events,
                ..Default::default()
            };
            input
                .viewports
                .entry(egui::ViewportId::ROOT)
                .or_default()
                .native_pixels_per_point = Some(2.0);
            let output = ctx.run(input, |ctx| {
                egui::CentralPanel::default()
                    .frame(panel_frame())
                    .show(ctx, |ui| {
                        let meta_id = ui.make_persistent_id("capture-metadata");
                        metadata_scroll_id = Some(
                            ui.id()
                                .with(Id::new(meta_id))
                                .with(Id::new("capture-metadata-scroll")),
                        );
                        app.inspector(ui);
                    });
            });
            (
                output,
                metadata_scroll_id.expect("capture metadata scroll area was rendered"),
            )
        };
        let (output, scroll_id) = render(&mut app, Vec::new());

        let metadata_keys = [
            "捕获时间",
            "段内时间",
            "采集段",
            "接口方向",
            "进程",
            "有效进程",
            "捕获范围",
        ];
        let mut visible_keys = Vec::new();
        for clipped in &output.shapes {
            let egui::Shape::Text(text) = &clipped.shape else {
                continue;
            };
            let key = text.galley.text();
            if !metadata_keys.contains(&key) {
                continue;
            }
            let bounds = text.galley.rect.translate(text.pos.to_vec2());
            if clipped.clip_rect.intersects(bounds) {
                assert!(
                    clipped.clip_rect.contains_rect(bounds),
                    "initial metadata row {key:?} is clipped at the viewport boundary: {bounds:?} vs {:?}",
                    clipped.clip_rect
                );
                visible_keys.push(key);
            }
        }
        visible_keys.sort_unstable();
        visible_keys.dedup();
        assert!(
            visible_keys.len() >= 4,
            "the bounded metadata viewport should retain several full rows: {visible_keys:?}"
        );
        let text_bounds = |needle: &str| {
            output.shapes.iter().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == needle => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()))
                }
                _ => None,
            })
        };
        let meta_pill = text_bounds("捕获信息").expect("capture metadata pill is present");
        let stream_pill = text_bounds("追踪流").expect("follow-stream pill is present");
        assert!(
            (meta_pill.center().y - stream_pill.center().y).abs() < 2.0
                && stream_pill.left() > meta_pill.right(),
            "capture metadata and follow stream must share a compact horizontal bar"
        );
        for removed in ["仅看此流", "‹", "›"] {
            assert!(text_bounds(removed).is_none(), "{removed} should be absent");
        }
        let direction_bottom = text_bounds("接口方向")
            .expect("selected frame #3 exposes its interface metadata")
            .bottom();
        let fields_header_top = text_bounds("协议字段")
            .expect("protocol fields header is present")
            .top();
        let divider_y = output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::LineSegment { points, .. }
                    if (points[0].y - points[1].y).abs() < f32::EPSILON
                        && (points[1].x - points[0].x).abs() > 300.0
                        && points[0].y >= direction_bottom
                        && points[0].y <= fields_header_top =>
                {
                    Some(points[0].y)
                }
                _ => None,
            })
            .min_by(f32::total_cmp)
            .expect("metadata bottom divider lies between metadata and protocol fields header");
        assert!(
            direction_bottom + 1.0 <= divider_y,
            "the divider must leave a clean gap below the final visible row: row bottom {direction_bottom}, divider {divider_y}"
        );
        assert!(
            output.shapes.iter().any(|shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "捕获范围")),
            "later metadata remains in the scrollable content"
        );
        let mut scroll = egui::scroll_area::State::load(&ctx, scroll_id)
            .expect("capture metadata scroll state is persisted");
        scroll.offset.y = 80.0;
        scroll.store(&ctx, scroll_id);
        let (scrolled, _) = render(&mut app, Vec::new());
        assert!(
            scrolled.shapes.iter().any(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == "捕获范围" => {
                    let bounds = text.galley.rect.translate(text.pos.to_vec2());
                    shape.clip_rect.contains_rect(bounds)
                }
                _ => false,
            }),
            "the last metadata row remains reachable by scrolling"
        );
    }

    #[test]
    fn narrow_selected_app_keeps_controls_and_long_ipv6_detail_inside_panes() {
        use protocol_analyzer_core::{
            pktap::{ProcessAttribution, ProcessIdentity},
            Observation, ObservedFrame, SourceMetadata,
        };
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let mut session = Session::new_live(SourceMetadata {
            backend: "synthetic IPv6".into(),
            interface: None,
            clock: Some("realtime".into()),
        })
        .unwrap();
        let a = "2001:db8:1234:5678:abcd:ef01:2345:6789";
        let b = "2001:db8:5555:6666:aaaa:bbbb:cccc:dddd";
        let mut raw = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
        for address in [a, b] {
            raw.extend(address.parse::<std::net::Ipv6Addr>().unwrap().octets());
        }
        raw.extend([0xFF, 0xFE, 0xD4, 0x31, 0, 8, 0, 0]);
        let application = ProcessIdentity {
            name: Some("com.example.very-long-network-process.for.selection-layout".into()),
            pid: Some(12345),
        };
        session
            .append_live_evidenced(
                (0..24)
                    .map(|ordinal| ObservedFrame {
                        observation: Observation {
                            timestamp_ticks: Some(1_700_000_000_321 + ordinal * 10),
                            ticks_per_second: Some(1000),
                            timestamp_offset_seconds: Some(0),
                            interface_id: 0,
                            section: 0,
                            linktype: 101,
                            original_len: raw.len() as u32,
                            data: raw.clone(),
                        },
                        attribution: Some(ProcessAttribution {
                            process: Some(application.clone()),
                            effective_process: None,
                        }),
                        direction: None,
                    })
                    .collect(),
            )
            .unwrap();
        app.load(session, String::new());
        app.set_scope(TrackScope::App(packet_app_key(&app.session, 0)));
        app.selection = Some((0.0, 0.999));
        app.rebuild_filter();
        app.activate_frame(0);
        app.refresh_detail_snapshot();
        assert_eq!(app.filtered_len(), 24);
        let render = |app: &mut Analyzer, width, details, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 460.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            if details {
                                app.inspector(ui);
                            } else {
                                app.packet_list(ui);
                            }
                        });
                },
            )
        };
        let list_width = 274.0;
        let list = render(&mut app, list_width, false, Vec::new());
        let exact_text_box = |output: &egui::FullOutput, value: &str| {
            output.shapes.iter().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == value && !text.galley.elided => {
                    let rect = text.galley.rect.translate(text.pos.to_vec2());
                    shape
                        .clip_rect
                        .expand(1.0)
                        .contains_rect(rect)
                        .then_some(rect)
                }
                _ => None,
            })
        };
        for label in ["导出选区…", "清除", "捕获时间", "帧号", "#24"] {
            let rect = exact_text_box(&list, label).unwrap_or_else(|| panic!("{label} must fit"));
            assert!(rect.right() <= list_width);
        }
        let recorded = Some(1_700_000_000_321_000_000);
        let (start, end) =
            crate::capture_clock::range_labels(recorded, (0.0, 0.999), 3, false).unwrap();
        let selected_range = exact_text_box(&list, &format!("{start}–{end}"))
            .expect("both selected bounds are visible");
        assert!(selected_range.right() <= list_width);
        let newest_recorded = app.session.packet_timestamp_ns(23);
        let clock = crate::capture_clock::format_local(newest_recorded, 3, false).unwrap();
        let time =
            exact_text_box(&list, &clock).expect("the captured local clock fits the data row");
        let frame = exact_text_box(&list, "#24").unwrap();
        assert!(time.right() < frame.left());
        assert!((time.center().y - frame.center().y).abs() < 1.0);

        // Render the actual two-zone full-width workspace at the application's
        // compact 780pt window size. The range spans two dates and is wider than two times.
        let root_range = (0.0, 86_400.999);
        let (root_start, root_end) =
            crate::capture_clock::range_labels(recorded, root_range, 3, false).unwrap();
        app.selection = Some(root_range);
        app.rebuild_filter();
        app.drawer_open = false;
        app.drawer_alive = false;
        app.initial_placement_pending = false;
        ctx.style_mut(|style| style.animation_time = 0.0);
        app.main_view = super::super::MainView::Packets;
        super::super::workbench_integration::set_packets(&ctx, app.session_generation, true);
        ctx.data_mut(|data| {
            data.insert_temp(
                egui::Id::new(("workbench-initial-page", app.session_generation)),
                true,
            )
        });
        let mut frame = eframe::Frame::_new_kittest();
        let screen = Rect::from_min_size(Pos2::ZERO, egui::vec2(780.0, 560.0));
        let root = ctx.run(
            egui::RawInput {
                screen_rect: Some(screen),
                ..Default::default()
            },
            |ctx| eframe::App::update(&mut app, ctx, &mut frame),
        );
        let topo_tab = exact_text_box(&root, "拓扑")
            .expect("primary topology navigation tab must fit in 780pt workspace");
        let locate_selection = exact_text_box(&root, "定位选区")
            .expect("selection focus action is shown in the top full-width timeline toolbar");
        assert!(
            locate_selection.bottom() < topo_tab.top(),
            "selection focus action should stay in the top timeline above the L2 nav bar: {locate_selection:?} vs {topo_tab:?}"
        );
        let lower_area = Rect::from_min_max(egui::pos2(0.0, topo_tab.top() - 8.0), screen.max);
        for label in [
            "拓扑",
            "连接与诊断",
            "导出选区…",
            "清除",
            "捕获时间",
            "帧号",
            "#24",
        ] {
            let bounds = exact_text_box(&root, label)
                .unwrap_or_else(|| panic!("missing {label} in the actual 780pt workspace"));
            assert!(lower_area.contains_rect(bounds), "{label} {bounds:?}");
        }
        if let Some(bounds) = exact_text_box(&root, &format!("{root_start}–{root_end}")) {
            assert!(lower_area.contains_rect(bounds));
        } else {
            for label in [&root_start, &root_end] {
                let bounds = exact_text_box(&root, label)
                    .unwrap_or_else(|| panic!("missing full selected bound: {label}"));
                assert!(lower_area.contains_rect(bounds), "{label} {bounds:?}");
            }
        }
        assert_eq!(app.selection, Some(root_range));
        assert_eq!(app.filtered_len(), 24);
        app.selection = Some((0.0, 0.999));
        app.rebuild_filter();

        let wheel = egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: Vec2::new(0.0, -140.0),
            modifiers: egui::Modifiers::NONE,
        };
        render(
            &mut app,
            list_width,
            false,
            vec![egui::Event::PointerMoved(Pos2::new(130.0, 400.0)), wheel],
        );
        let scrolled = render(&mut app, list_width, false, Vec::new());
        assert!(exact_text_box(&scrolled, "#24").is_none());
        assert!(exact_text_box(&scrolled, "#15").is_some());

        let detail_width = 250.0;
        app.drawer_open = true;
        let detail = render(&mut app, detail_width, true, Vec::new());
        let source_endpoint = format!("[{a}]:65534");
        let destination_endpoint = format!("[{b}]:54321");
        let source_bounds = exact_text_box(&detail, &source_endpoint)
            .expect("the complete source endpoint remains readable");
        let destination_bounds = exact_text_box(&detail, &destination_endpoint)
            .expect("the complete destination endpoint remains readable");
        assert!(source_bounds.right() <= detail_width);
        assert!(destination_bounds.right() <= detail_width);
        assert!(
            destination_bounds.top() > source_bounds.top(),
            "source and destination remain separate, ordered rows"
        );
        assert!(source_bounds.height() > 14.0 || destination_bounds.height() > 14.0);
        let pointer = destination_bounds.center();
        let secondary = |pressed| egui::Event::PointerButton {
            pos: pointer,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(
            &mut app,
            detail_width,
            true,
            vec![egui::Event::PointerMoved(pointer), secondary(true)],
        );
        render(&mut app, detail_width, true, vec![secondary(false)]);
        let menu = render(&mut app, detail_width, true, Vec::new());
        let copy = exact_text_box(&menu, "复制目的地址").expect("the endpoint copy menu fits");
        let pointer = copy.center();
        render(
            &mut app,
            detail_width,
            true,
            vec![egui::Event::PointerMoved(pointer), button(pointer, true)],
        );
        let copied = render(&mut app, detail_width, true, vec![button(pointer, false)]);
        assert!(copied.platform_output.commands.iter().any(|command| {
            matches!(command, egui::OutputCommand::CopyText(text) if text == &format!("[{b}]:54321"))
        }), "the clipboard gets the full address and port");
    }

    #[test]
    fn keyboard_and_sparse_tail_hit_use_captured_bytes_when_decoding_has_failed() {
        let mut view = TestInspector::new(
            Err("fixture decode failure".into()),
            Vec::new(),
            vec![b'X'; 1003],
            300.0,
        );
        view.render(Vec::new());
        let head = view.point(0, ByteLane::Hex);
        view.press(head);
        view.release(head);
        assert_eq!(view.span, Some((0, 1003)));
        let arrow = view.key(egui::Key::ArrowRight, egui::Modifiers::NONE);
        assert!(has_visible_selection(&arrow));
        assert_eq!(view.span, Some((1, 1)));
        let ending = view.key(egui::Key::End, egui::Modifiers::NONE);
        assert!(has_visible_selection(&ending));
        assert_eq!(view.span, Some((1002, 1)));
        assert!(view.state.first_byte > 900);
        let gap = &view.state.index.as_ref().unwrap().gaps[0];
        assert_eq!(
            (&gap.name[..], gap.offset, gap.len),
            ("未解析字节", 0, 1003)
        );
        let blank = view.point(1003, ByteLane::Ascii);
        view.press(blank);
        view.release(blank);
        assert_eq!(
            view.span,
            Some((1002, 1)),
            "blank cells in the final row do not hit a byte"
        );
        let tail = view.point(1001, ByteLane::Ascii);
        view.press(tail);
        view.release(tail);
        assert_eq!(view.span, Some((0, 1003)));
        assert_eq!(view.state.field, Some(0));
        view.key(egui::Key::ArrowLeft, egui::Modifiers::SHIFT);
        assert_eq!(
            view.span,
            Some((1000, 2)),
            "keyboard extension starts at the clicked byte"
        );
    }

    #[test]
    fn truncated_capture_detail_selects_only_bytes_present_in_the_file() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/protocol_decode_cases.pcapng");
        app.load(source::open(&fixture).unwrap(), "合成截断样例".into());
        app.drawer_open = true;
        let run = |app: &mut Analyzer, events| {
            let mut state = None;
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 480.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            let state_id = ui.make_persistent_id("packet-inspector-state");
                            let raw_open_id = egui::Id::new(RAW_BYTES_DRAWER_ID_KEY);
                            ui.data_mut(|data| data.insert_temp(raw_open_id, true));
                            app.inspector(ui);
                            state = ui.data(|data| data.get_temp::<PacketInspector>(state_id));
                        });
                },
            );
            (output, state.unwrap())
        };
        for (index, captured, original, unknown_start, lane) in [
            (5, 10, 60, 6, ByteLane::Hex),
            (6, 28, 42, 26, ByteLane::Ascii),
        ] {
            app.selected = Some(index);
            app.selected_field = None;
            app.refresh_detail_snapshot();
            let detail = app.detail_snapshot.as_ref().unwrap();
            assert_eq!(detail.index, index);
            assert_eq!(detail.raw.as_ref().unwrap().len(), captured);
            assert_eq!(detail.original_len, original);

            let (output, state) = run(&mut app, Vec::new());
            let summary = format!("{captured} / {original}");
            assert!(
                output.shapes.iter().any(|shape| {
                    matches!(&shape.shape, egui::Shape::Text(text)
                    if text.galley.text() == summary && !text.galley.elided)
                }),
                "the detail header displays both byte counts"
            );
            let layout = state.byte_layout.unwrap();
            let hex_left = layout.columns.hex_left(layout.origin.x);
            let ascii_left = layout.columns.ascii_left(layout.origin.x);
            let mut byte_glyphs = 0usize;
            let mut mono_shapes = 0usize;
            for shape in &output.shapes {
                if let egui::Shape::Text(text) = &shape.shape {
                    if text.pos.y >= layout.viewport.top()
                        && text.galley.job.sections[0].format.font_id.family
                            == egui::FontFamily::Monospace
                    {
                        mono_shapes += 1;
                        if text.pos.x >= ascii_left - 1.0 {
                            byte_glyphs += text.galley.text().chars().count();
                        } else if text.pos.x >= hex_left - 1.0 {
                            byte_glyphs += text.galley.text().split_whitespace().count();
                        }
                    }
                }
            }
            assert_eq!(
                byte_glyphs,
                captured * 2,
                "Hex and ASCII draw only the captured bytes"
            );
            assert!(
                mono_shapes <= captured.div_ceil(layout.columns.width) * 3,
                "ByteColumns::row must batch each row into offset + hex + ASCII layouts"
            );

            let last = byte_point(layout, captured - 1, lane);
            let (clicked, state) = run(
                &mut app,
                vec![egui::Event::PointerMoved(last), button(last, true)],
            );
            assert!(
                has_visible_selection(&clicked),
                "the clicked byte expands and reveals its field immediately"
            );
            let unknown_span = (unknown_start, captured - unknown_start);
            assert_eq!(app.selected_field, Some(unknown_span));
            assert_eq!(highlighted_byte_cells(&clicked), unknown_span.1 * 2);
            let detail = app.detail_snapshot.as_ref().unwrap();
            let row = indexed_field(
                detail.fields.as_deref().unwrap(),
                state.index.as_ref().unwrap(),
                state.field.unwrap(),
            );
            assert_eq!(
                (row.name.as_str(), row.offset, row.len),
                ("未解析字节", unknown_start, captured - unknown_start)
            );
            run(&mut app, vec![button(last, false)]);
            let missing = byte_point(layout, captured, lane);
            run(
                &mut app,
                vec![egui::Event::PointerMoved(missing), button(missing, true)],
            );
            run(&mut app, vec![button(missing, false)]);
            assert_eq!(
                app.selected_field,
                Some(unknown_span),
                "an uncaptured offset cannot take the selection"
            );
        }
    }

    #[test]
    fn drag_at_viewport_edge_keeps_its_anchor_while_virtual_rows_scroll() {
        let mut view = TestInspector::new(
            Ok(vec![field("first", 0, 2)]),
            Vec::new(),
            vec![b'X'; 1003],
            300.0,
        );
        view.render(Vec::new());
        let first = view.point(1, ByteLane::Hex);
        view.press(first);
        let outside = Pos2::new(
            first.x,
            view.state.byte_layout.unwrap().viewport.bottom() + 8.0,
        );
        view.render(vec![egui::Event::PointerMoved(outside)]);
        let first_after_scroll = view.state.first_byte;
        let selected_length = view.span.unwrap().1;
        view.render(Vec::new());
        assert!(view.state.first_byte > first_after_scroll);
        assert!(view.span.unwrap().1 > selected_length);
        view.release(outside);
        let span = view.span;
        assert_eq!(span.unwrap().0, 1);
        view.render(Vec::new());
        assert_eq!(view.span, span);
        assert!(view.state.byte_drag.is_none());
    }

    #[test]
    fn udp_payload_and_uncertain_tail_have_distinct_selectable_rows() {
        let mut raw = 2u32.to_ne_bytes().to_vec();
        raw.extend([0x45, 0, 0, 50, 0, 0, 0x40, 0, 64, 17, 0, 0]);
        raw.extend([127, 0, 0, 1, 127, 0, 0, 1]);
        raw.extend([0x12, 0x34, 0, 53, 0, 30, 0xAB, 0xCD]);
        raw.extend([b'X'; 22]);
        raw.extend([0; 2]); // Bytes after the declared IPv4/UDP end.
        let fields = vec![
            field("UDP source port", 24, 2),
            field("UDP destination port", 26, 2),
        ];
        let layers = protocol_analyzer_core::inspect_frame_layers(0, &raw, &fields);
        let mut view = TestInspector::new(Ok(fields), layers, raw, 360.0);
        view.render(Vec::new());
        for (offset, name, expected_span) in [
            (28, "UDP length", (28, 2)),
            (31, "UDP checksum", (30, 2)),
            (53, "UDP payload", (32, 22)),
            (54, "未解析字节", (54, 2)),
        ] {
            let point = view.point(offset, ByteLane::Ascii);
            let selected = view.press(point);
            assert!(has_visible_selection(&selected));
            view.release(point);
            let decoded = view.fields.as_deref().unwrap();
            let index = view.state.index.as_ref().unwrap();
            let field = indexed_field(decoded, index, view.state.field.unwrap());
            assert_eq!(field.name, name);
            assert_eq!((field.offset, field.len), expected_span);
            assert_eq!(view.span, Some(expected_span));
            assert_eq!(highlighted_byte_cells(&selected), expected_span.1 * 2);
        }
    }

    #[test]
    fn selecting_a_field_reveals_its_hex_and_ascii_bytes() {
        let mut view = TestInspector::new(
            Ok(vec![field("UDP first", 128, 3), field("UDP alias", 128, 3)]),
            vec![layer(ProtocolKind::Udp, None, vec![0, 1])],
            vec![b'X'; 512],
            360.0,
        );
        let initial = view.render(Vec::new());
        let point = rendered_text_center(&initial, "alias");
        view.press(point);
        let jumped = view.release(point);
        view.width = 660.0;
        let resized = view.render(Vec::new());
        assert_eq!(view.span, Some((128, 3)));
        assert_eq!(
            view.state.field,
            Some(1),
            "the two rows share a span, but only the clicked row owns selection"
        );
        assert_eq!(view.state.row_width, 16);
        assert_eq!(
            view.state.first_byte, 128,
            "resizing preserves the visible byte anchor"
        );
        assert_eq!(
            highlighted_byte_cells(&jumped),
            6,
            "the narrow layout paints both copies of the selected span"
        );
        assert_eq!(
            highlighted_byte_cells(&resized),
            6,
            "the wide layout paints both copies of the selected span"
        );
        let hit = view.point(129, ByteLane::Ascii);
        view.press(hit);
        view.release(hit);
        assert_eq!(view.span, Some((128, 3)));
        assert_eq!(
            view.state.field,
            Some(0),
            "byte hits choose a stable row when aliases share the same byte span"
        );
    }

    #[test]
    fn inspector_shows_loading_message_when_frame_selected_without_snapshot() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        app.drawer_open = true;
        app.selected = Some(2);
        app.detail_snapshot = None;
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 400.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default()
                    .frame(panel_frame())
                    .show(ctx, |ui| app.inspector(ui));
            },
        );
        let has_loading = output.shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "正在读取帧 #3 详情…")
        });
        assert!(
            has_loading,
            "loading indicator must name the selected frame"
        );
    }

    #[test]
    fn inspector_header_renders_absolute_frame_number_in_a_remote_tail() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::demo_for_test(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.remote_base_offset = 195_000;
        app.activate_frame(0);
        app.refresh_detail_snapshot();

        for embedded in [false, true] {
            app.inspector_embedded = embedded;
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(560.0, 460.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| app.unified_packet_header(ui));
                },
            );
            assert!(output.shapes.iter().any(|shape| {
                matches!(&shape.shape, egui::Shape::Text(text)
                    if text.galley.text().split_whitespace().next() == Some("#195001"))
            }));
        }
    }

    #[test]
    fn inspector_header_toggles_embedded_mode_and_closes_when_embedded() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        app.activate_frame(0);
        app.refresh_detail_snapshot();
        let screen = Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 420.0));
        let render = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| app.inspector(ui));
                },
            )
        };
        let click_label = |app: &mut Analyzer, output: &egui::FullOutput, label: &str| {
            let pos = rendered_text_center(output, label);
            let _ = render(app, vec![egui::Event::PointerMoved(pos), button(pos, true)]);
            let _ = render(app, vec![button(pos, false)]);
            render(app, Vec::new())
        };
        let initial = render(&mut app, Vec::new());
        assert!(!app.use_embedded_inspector());
        let embedded = click_label(&mut app, &initial, "嵌入主窗");
        assert!(app.use_embedded_inspector() && app.inspector_embedded);
        let detached = click_label(&mut app, &embedded, "独立窗口");
        assert!(!app.use_embedded_inspector() && !app.inspector_embedded);
        let re_embedded = click_label(&mut app, &detached, "嵌入主窗");
        assert!(app.use_embedded_inspector());
        let _ = click_label(&mut app, &re_embedded, "关闭");
        assert!(!app.drawer_open);
    }

    fn synth_eth_ipv4_tcp(src_port: u16, dst_port: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let ip_total = (20 + 20 + payload.len()) as u16;
        let mut frame = Vec::with_capacity(14 + ip_total as usize);
        frame.extend([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]); // dst mac
        frame.extend([0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]); // src mac
        frame.extend(0x0800u16.to_be_bytes());
        // IPv4 header
        frame.push(0x45);
        frame.push(0x00);
        frame.extend(ip_total.to_be_bytes());
        frame.extend(0x1234u16.to_be_bytes());
        frame.extend(0x4000u16.to_be_bytes()); // DF=1
        frame.push(64);
        frame.push(6); // TCP
        frame.extend([0, 0]);
        frame.extend([10, 0, 0, 1]);
        frame.extend([93, 184, 216, 34]);
        // TCP header
        frame.extend(src_port.to_be_bytes());
        frame.extend(dst_port.to_be_bytes());
        frame.extend(1000u32.to_be_bytes());
        frame.extend(2000u32.to_be_bytes());
        frame.push(0x50); // header len 20
        frame.push(flags);
        frame.extend(65535u16.to_be_bytes());
        frame.extend([0, 0]);
        frame.extend([0, 0]);
        frame.extend(payload);
        frame
    }

    fn synth_tls13_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        // SNI extension body: server_name_list_len(2) + type(1=0) + name_len(2) + name
        let sni_list_len = (1 + 2 + sni_bytes.len()) as u16;
        let mut sni_ext_data = Vec::new();
        sni_ext_data.extend(sni_list_len.to_be_bytes());
        sni_ext_data.push(0x00);
        sni_ext_data.extend((sni_bytes.len() as u16).to_be_bytes());
        sni_ext_data.extend(sni_bytes);

        // Supported Versions extension: TLS 1.3 (0x0304)
        let sv_ext_data = vec![0x02, 0x03, 0x04];

        let mut exts = Vec::new();
        exts.extend(0x0000u16.to_be_bytes());
        exts.extend((sni_ext_data.len() as u16).to_be_bytes());
        exts.extend(sni_ext_data);
        exts.extend(0x002bu16.to_be_bytes());
        exts.extend((sv_ext_data.len() as u16).to_be_bytes());
        exts.extend(sv_ext_data);

        let mut ch = Vec::new();
        ch.extend(0x0303u16.to_be_bytes()); // legacy version TLS 1.2
        ch.extend([0x11u8; 32]); // client random
        ch.push(0); // session id len
        ch.extend(2u16.to_be_bytes()); // cipher suites len
        ch.extend(0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
        ch.push(1); // compression methods len
        ch.push(0); // null
        ch.extend((exts.len() as u16).to_be_bytes());
        ch.extend(exts);

        let hs_len = ch.len();
        let mut hs = vec![
            0x01, // ClientHello
            ((hs_len >> 16) & 0xff) as u8,
            ((hs_len >> 8) & 0xff) as u8,
            (hs_len & 0xff) as u8,
        ];
        hs.extend(ch);

        let mut rec = vec![0x16, 0x03, 0x01]; // Handshake, TLS 1.0 record
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    #[test]
    fn l7_tls_sni_http_and_dns_layers_render_and_highlight_exact_bytes() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let tls_payload = synth_tls13_client_hello("api.github.com");
        let tls_frame = synth_eth_ipv4_tcp(54321, 443, 0x18, &tls_payload);
        let http_payload = b"GET /v1/status HTTP/1.1\r\nHost: example.org\r\n\r\n";
        let http_frame = synth_eth_ipv4_tcp(54322, 80, 0x18, http_payload);

        let mut session = Session::new_live(SourceMetadata {
            backend: "l7 inspector test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        let obs = |t, data: Vec<u8>| Observation {
            timestamp_ticks: Some(t),
            ticks_per_second: Some(1000),
            timestamp_offset_seconds: Some(0),
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: data.len() as u32,
            data,
        };
        session
            .append_live(vec![obs(1, tls_frame.clone()), obs(2, http_frame.clone())])
            .unwrap();

        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(session, "L7 test".into());
        app.drawer_open = true;

        let render = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(720.0, 900.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            let raw_open_id = egui::Id::new(RAW_BYTES_DRAWER_ID_KEY);
                            ui.data_mut(|data| data.insert_temp(raw_open_id, true));
                            app.inspector(ui);
                        });
                },
            )
        };

        // 1. TLS ClientHello with SNI
        app.activate_frame(0);
        app.refresh_detail_snapshot();
        let snap = app.detail_snapshot.as_ref().unwrap();
        let l7 = snap.l7.as_ref().expect("TLS L7 detected");
        assert!(l7.summary.contains("TLS ClientHello"));
        assert!(l7.summary.contains("客户端提供 TLS 1.3"));
        assert_eq!(l7.host_or_sni.as_deref(), Some("api.github.com"));

        let out = render(&mut app, Vec::new());
        // L7 group and SNI field value rendered
        let sni_pos = rendered_text_center(&out, "api.github.com");
        render(
            &mut app,
            vec![egui::Event::PointerMoved(sni_pos), button(sni_pos, true)],
        );
        let clicked = render(&mut app, vec![button(sni_pos, false)]);
        let (start, len) = app.selected_field.expect("clicking SNI highlights bytes");
        assert_eq!(&tls_frame[start..start + len], b"api.github.com");
        assert_eq!(highlighted_byte_cells(&clicked), len * 2);
        let settled = render(&mut app, Vec::new());
        assert!(has_visible_selection(&settled));

        // 2. HTTP GET request with Host header
        app.activate_frame(1);
        app.refresh_detail_snapshot();
        let snap = app.detail_snapshot.as_ref().unwrap();
        let http_l7 = snap.l7.as_ref().expect("HTTP L7 detected");
        assert!(http_l7.summary.contains("HTTP GET /v1/status"));
        assert_eq!(http_l7.host_or_sni.as_deref(), Some("example.org"));

        let out = render(&mut app, Vec::new());
        let host_pos = rendered_text_center(&out, "example.org");
        render(
            &mut app,
            vec![egui::Event::PointerMoved(host_pos), button(host_pos, true)],
        );
        render(&mut app, vec![button(host_pos, false)]);
        let (start, len) = app
            .selected_field
            .expect("clicking HTTP Host highlights bytes");
        assert_eq!(&http_frame[start..start + len], b"Host: example.org");
    }

    #[test]
    fn expandable_bitfields_render_inline_and_highlight_containing_bytes() {
        use protocol_analyzer_core::{Observation, SourceMetadata};
        let frame = synth_eth_ipv4_tcp(443, 54321, 0x12, &[]); // SYN + ACK
        let mut session = Session::new_live(SourceMetadata {
            backend: "bitfield test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live(vec![Observation {
                timestamp_ticks: Some(1),
                ticks_per_second: Some(1000),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: frame.len() as u32,
                data: frame,
            }])
            .unwrap();

        let ctx = egui::Context::default();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(session, "BitField test".into());
        app.drawer_open = true;
        app.activate_frame(0);
        app.refresh_detail_snapshot();

        let snap = app.detail_snapshot.as_ref().unwrap();
        let tcp_flags_idx = snap
            .fields
            .as_ref()
            .unwrap()
            .iter()
            .position(|f| f.name == "TCP flags")
            .expect("TCP flags field present");

        let render = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(720.0, 900.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            let raw_open_id = egui::Id::new(RAW_BYTES_DRAWER_ID_KEY);
                            ui.data_mut(|data| data.insert_temp(raw_open_id, true));
                            app.inspector(ui);
                        });
                },
            )
        };

        // Expand the TCP flags bitfield toggle via its left chevron hit rect (default English UI)
        let initial = render(&mut app, Vec::new());
        let flags_rect = initial
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == "Flags" => {
                    Some(t.galley.rect.translate(t.pos.to_vec2()))
                }
                _ => None,
            })
            .expect("TCP flags row rendered in English");
        let chevron_pos = Pos2::new(flags_rect.left() - 10.0, flags_rect.center().y);
        render(
            &mut app,
            vec![
                egui::Event::PointerMoved(chevron_pos),
                button(chevron_pos, true),
            ],
        );
        render(&mut app, vec![button(chevron_pos, false)]);
        let expanded = render(&mut app, Vec::new());

        // Verify inline bitfield child rows for TCP flags are rendered in English
        let syn_pos = rendered_text_center(&expanded, "SYN");
        assert!(
            expanded
                .shapes
                .iter()
                .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == "1 · Set")),
            "SYN and ACK bits should display as set in English"
        );
        assert!(
            expanded
                .shapes
                .iter()
                .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == "RST")),
            "unset TCP flag bit rows should also be visible"
        );

        // Switching to ZhCn updates both the field row and expanded bitfield labels live
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        let expanded_zh = render(&mut app, Vec::new());
        assert!(
            expanded_zh
                .shapes
                .iter()
                .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == "标志位 (Flags)")),
            "TCP flags row should render in Chinese when switched to ZhCn"
        );
        assert!(
            expanded_zh
                .shapes
                .iter()
                .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == "1 · 置位")),
            "SYN and ACK bits should display as set in Chinese when switched to ZhCn"
        );
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::En);

        // Clicking an inline bitfield row highlights its exact containing byte (TCP flags at offset 47, len 1)
        let _ = tcp_flags_idx;
        render(
            &mut app,
            vec![egui::Event::PointerMoved(syn_pos), button(syn_pos, true)],
        );
        let after_bit_click = render(&mut app, vec![button(syn_pos, false)]);
        assert_eq!(app.selected_field, Some((47, 1)));
        assert_eq!(highlighted_byte_cells(&after_bit_click), 2);
        let settled = render(&mut app, Vec::new());
        assert!(has_visible_selection(&settled));
    }

    #[test]
    fn raw_bytes_pullup_drawer_eases_open_and_closed_after_clicks() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::demo_for_test(&eframe::CreationContext::_new_kittest(ctx.clone()));
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        app.activate_frame(0);
        app.refresh_detail_snapshot();
        let len = app
            .detail_snapshot
            .as_ref()
            .unwrap()
            .raw
            .as_ref()
            .unwrap()
            .len();
        let closed_label = format!("▲ 原始字节 · {} B", theme::grouped_u64(len as u64));
        let open_label = format!("▼ 原始字节 · {} B", theme::grouped_u64(len as u64));
        let expand_has_focus = std::cell::Cell::new(false);
        let render = |app: &mut Analyzer, time, events| {
            ctx.run(
                egui::RawInput {
                    time: Some(time),
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(480.0, 600.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            app.inspector(ui);
                            let expand_id = ui.make_persistent_id("raw-bytes-collapsed-bar");
                            expand_has_focus.set(ui.memory(|m| m.has_focus(expand_id)));
                        });
                },
            )
        };

        let initial = render(&mut app, 0.0, vec![]);
        let bar = rendered_text_center(&initial, &closed_label);
        render(
            &mut app,
            0.01,
            vec![egui::Event::PointerMoved(bar), button(bar, true)],
        );
        render(&mut app, 0.02, vec![button(bar, false)]);
        render(&mut app, 0.03, vec![]);
        let opening = render(&mut app, 0.12, vec![]);
        let full = render(&mut app, 0.22, vec![]);
        let opening_header = rendered_text_center(&opening, &open_label);
        let full_header = rendered_text_center(&full, &open_label);
        assert!(full_header.y < opening_header.y && opening_header.y < bar.y);
        assert!((bar.y - opening_header.y) > 0.80 * (bar.y - full_header.y));

        render(
            &mut app,
            0.23,
            vec![
                egui::Event::PointerMoved(full_header),
                button(full_header, true),
            ],
        );
        render(&mut app, 0.24, vec![button(full_header, false)]);
        render(&mut app, 0.25, vec![]);
        let closing = render(&mut app, 0.34, vec![]);
        let closing_header = rendered_text_center(&closing, &open_label);
        assert!(opening_header.y < closing_header.y && closing_header.y < bar.y);
        let closed = render(&mut app, 0.44, vec![]);
        assert_eq!(rendered_text_center(&closed, &closed_label), bar);
        assert!(expand_has_focus.get());
        assert!(!closed.shapes.iter().any(|shape| {
            matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "Hex")
        }));
    }

    #[test]
    fn inline_disclosure_clips_at_its_reserved_animated_height() {
        let ctx = egui::Context::default();
        let sample = |time, open| {
            let mut reserved = 0.0;
            let mut bottom = 0.0;
            let output = ctx.run(
                egui::RawInput {
                    time: Some(time),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        let top = ui.cursor().top();
                        animated_disclosure(ui, Id::new("test-disclosure"), open, |ui| {
                            let (rect, painter) = strip(ui, 100.0);
                            painter.rect_filled(rect, 0, Color32::RED);
                        });
                        bottom = ui.cursor().top();
                        reserved = bottom - top;
                    });
                },
            );
            let clip = output.shapes.iter().find_map(|shape| {
                matches!(&shape.shape, egui::Shape::Rect(rect) if rect.rect.height() == 100.0)
                    .then_some(shape.clip_rect.bottom())
            });
            (reserved, bottom, clip)
        };
        assert_eq!(sample(0.0, true).0, 0.0);
        let (open, bottom, clip) = sample(0.07, true);
        assert_eq!(open, 87.0);
        assert_eq!(clip, Some(bottom));
        assert_eq!(sample(0.15, true).0, 100.0);
        assert_eq!(sample(0.20, false).0, 100.0);
        let (closed, bottom, clip) = sample(0.27, false);
        assert_eq!(closed, 12.0);
        assert_eq!(clip, Some(bottom));
        let (closed, _, clip) = sample(0.35, false);
        assert_eq!(closed, 0.0);
        assert_eq!(clip, None);
    }

    #[test]
    fn inspector_splitter_accepts_tab_arrows_and_home() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::demo_for_test(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.activate_frame(0);
        app.refresh_detail_snapshot();
        let size = Vec2::new(400.0, 500.0);
        let origin = Pos2::ZERO;
        let press = |key, modifiers| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        };
        let mut split_id = Id::NULL;
        let mut render = |app: &mut Analyzer, events, modifiers| {
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(origin, size)),
                    events,
                    modifiers,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            split_id = ui.make_persistent_id("detail-pane-split");
                            ui.data_mut(|data| {
                                data.insert_temp(Id::new(RAW_BYTES_DRAWER_ID_KEY), true)
                            });
                            app.packet_inspector_panes(ui);
                        })
                        .inner
                },
            );
            split_id
        };
        let none = egui::Modifiers::NONE;
        let shift = egui::Modifiers::SHIFT;
        let id = render(&mut app, vec![], none);
        render(&mut app, vec![press(egui::Key::Tab, none)], none);
        assert!(ctx.memory(|m| m.has_focus(id)));
        render(&mut app, vec![], none);
        let saved_ratio = || {
            ctx.data(|data| data.get_temp::<f32>(id))
                .unwrap_or(DEFAULT_INSPECTOR_SPLIT)
        };
        let total = size.y - SPLITTER_HEIGHT;
        render(&mut app, vec![press(egui::Key::ArrowUp, none)], none);
        let after_up = saved_ratio();
        assert!((after_up * total - ((DEFAULT_INSPECTOR_SPLIT * total).floor() - 8.0)).abs() < 1.0);
        render(&mut app, vec![press(egui::Key::ArrowDown, shift)], shift);
        assert!(((saved_ratio() - after_up) * total - 24.0).abs() < 1.1);
        render(&mut app, vec![press(egui::Key::Home, none)], none);
        assert_eq!(saved_ratio(), DEFAULT_INSPECTOR_SPLIT);
    }

    #[test]
    fn raw_bytes_pullup_drawer_starts_collapsed_expands_at_bottom_and_never_jumps_side_by_side() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::demo_for_test(&eframe::CreationContext::_new_kittest(ctx.clone()));
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        app.activate_frame(0);
        app.refresh_detail_snapshot();
        app.drawer_open = true;
        let raw_len = app
            .detail_snapshot
            .as_ref()
            .unwrap()
            .raw
            .as_ref()
            .unwrap()
            .len();

        let render = |app: &mut Analyzer, width: f32, events: Vec<egui::Event>| {
            let mut state = None;
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 600.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            let state_id = ui.make_persistent_id("packet-inspector-state");
                            app.inspector(ui);
                            state = ui.data(|data| data.get_temp::<PacketInspector>(state_id));
                        });
                },
            );
            (output, state.unwrap())
        };

        // 1. Collapsed by default: bottom bar visible, no hex dump rendered yet.
        let (initial, state) = render(&mut app, 480.0, Vec::new());
        assert!(
            state.byte_layout.is_none(),
            "raw bytes drawer must start collapsed by default"
        );
        let collapsed_label = format!("▲ 原始字节 · {} B", theme::grouped_u64(raw_len as u64));
        let bar_pos = rendered_text_center(&initial, &collapsed_label);
        let expand_hint = rendered_text_center(&initial, "点击展开");
        assert!(
            bar_pos.y > 570.0 && (bar_pos.y - expand_hint.y).abs() < 2.0,
            "collapsed raw-bytes pull-up bar must sit at the very bottom: bar={bar_pos:?}, hint={expand_hint:?}"
        );
        assert!(
            !initial.shapes.iter().any(
                |shape| matches!(&shape.shape, egui::Shape::Text(t) if t.galley.text() == "Hex")
            ),
            "Hex column header must not render while raw bytes are collapsed"
        );

        // 2. Clicking the bottom pull-up bar expands the Hex/ASCII view cleanly at the bottom.
        let _ = render(
            &mut app,
            480.0,
            vec![egui::Event::PointerMoved(bar_pos), button(bar_pos, true)],
        );
        let _ = render(&mut app, 480.0, vec![button(bar_pos, false)]);
        let (expanded, state) = render(&mut app, 480.0, Vec::new());
        let layout_480 = state
            .byte_layout
            .expect("clicking bottom bar must expand raw bytes");
        let tree_heading_480 = rendered_text_center(&expanded, "协议字段");
        let expanded_label = format!("▼ 原始字节 · {} B", theme::grouped_u64(raw_len as u64));
        let hex_header_480 = rendered_text_center(&expanded, &expanded_label);
        assert!(
            hex_header_480.y > tree_heading_480.y + 60.0
                && layout_480.viewport.top() > hex_header_480.y,
            "expanded raw bytes must sit below the protocol tree: tree={tree_heading_480:?}, hex={hex_header_480:?}"
        );

        // 3. Widening the Inspector to 800pt keeps Raw Bytes strictly at the bottom (never side-by-side!).
        let (wide, state_wide) = render(&mut app, 800.0, Vec::new());
        let layout_800 = state_wide
            .byte_layout
            .expect("raw bytes stay expanded when resized wider");
        let tree_heading_800 = rendered_text_center(&wide, "协议字段");
        let hex_header_800 = rendered_text_center(&wide, &expanded_label);
        assert!(
            hex_header_800.y > tree_heading_800.y + 60.0,
            "raw bytes must stay at the bottom even at 800pt width: tree={tree_heading_800:?}, hex={hex_header_800:?}"
        );
        assert!(
            (hex_header_800.x - tree_heading_800.x).abs() < 80.0
                && layout_800.viewport.left() < 120.0,
            "raw bytes must never jump to the right side: tree={tree_heading_800:?}, hex={hex_header_800:?}, viewport={:?}",
            layout_800.viewport
        );
        assert_eq!(
            state_wide.row_width, 16,
            "wide bottom Hex dump should display 16 bytes per row"
        );

        // 4. Clicking the expanded header bar collapses it back cleanly.
        let _ = render(
            &mut app,
            800.0,
            vec![
                egui::Event::PointerMoved(hex_header_800),
                button(hex_header_800, true),
            ],
        );
        let _ = render(&mut app, 800.0, vec![button(hex_header_800, false)]);
        let (recollapsed, state_recollapsed) = render(&mut app, 800.0, Vec::new());
        assert!(
            state_recollapsed.byte_layout.is_none(),
            "clicking expanded raw-bytes header must collapse it back"
        );
        let _ = rendered_text_center(&recollapsed, "点击展开");

        app.selected_field = Some((2, 3));
        let (with_field, state) = render(&mut app, 480.0, Vec::new());
        assert!(state.byte_layout.is_none());
        let cue = rendered_text_center(&with_field, "· 点击查看所选字节");
        render(
            &mut app,
            480.0,
            vec![egui::Event::PointerMoved(cue), button(cue, true)],
        );
        render(&mut app, 480.0, vec![button(cue, false)]);
        let (highlighted, state) = render(&mut app, 480.0, Vec::new());
        assert!(state.byte_layout.is_some());
        assert_eq!(highlighted_byte_cells(&highlighted), 6);

        app.selected_field = Some((0x36, 16));
        ctx.data_mut(|d| d.insert_temp(egui::Id::new(RAW_BYTES_DRAWER_ID_KEY), false));
        let (narrow, _) = render(&mut app, 400.0, Vec::new());
        rendered_text_center(&narrow, "偏移 0x0036 · 长度 16 B");
        let heading_y = rendered_text_center(&narrow, "协议字段").y;
        assert!(!narrow.shapes.iter().any(|shape| matches!(
            &shape.shape,
            egui::Shape::Text(text) if matches!(text.galley.text(), "偏移" | "长度")
                && (text.pos.y + text.galley.size().y * 0.5 - heading_y).abs() < 2.0
        )));
        app.detail_snapshot.as_mut().unwrap().raw = Err("test read error".into());
        let (unavailable, state) = render(&mut app, 400.0, Vec::new());
        assert!(state.byte_layout.is_none());
        rendered_text_center(&unavailable, "原始字节读取失败");
        rendered_text_center(&unavailable, "无法读取原始字节");
        rendered_text_center(&unavailable, "偏移 0x0036 · 长度 16 B");
        assert!(!unavailable.shapes.iter().any(|shape| matches!(
            &shape.shape,
            egui::Shape::Text(text) if text.galley.text() == "▲ 原始字节 · 0 B"
        )));
    }

    #[test]
    fn port_numbers_are_evidence_and_service_names_are_only_hints() {
        let mut field = source::Field {
            name: "UDP destination port".into(),
            value: "443 (QUIC)".into(),
            offset: 36,
            len: 2,
        };
        assert_eq!(display_field_value(&field), "443");
        assert_eq!(port_annotation(&field), Some(("443", "QUIC")));
        field.name = "application data".into();
        assert_eq!(display_field_value(&field), "443 (QUIC)");
        field.name = "TCP source port".into();
        field.value = "65536 (invalid)".into();
        assert!(port_annotation(&field).is_none());
    }

    #[test]
    fn indexed_details_share_filter_support_with_the_query_and_tracks() {
        use source::packet_filter::{DecodedField, FilterPredicate};
        let indexed = InspectorFilterScope::Indexed;
        for p in [
            FilterPredicate::Icmpv4(protocol_analyzer_core::Icmpv4Kind::from_type_number(8)),
            FilterPredicate::TextContains("example".into()),
            FilterPredicate::Application(Some(source::AppKey {
                name: Some("Client".into()), pid: Some(42), effective: false,
            })),
            FilterPredicate::Application(Some(source::AppKey {
                name: Some("Worker".into()), pid: Some(37), effective: true,
            })),
        ] {
            assert_eq!(indexed.filter_blocker(&p), None, "{p:?}");
            assert!(InspectorFilterScope::RemotePaged.filter_blocker(&p).is_some());
        }
        let qname = DecodedField::DnsQuery.predicate("DNS QNAME", "example.org");
        assert!(indexed.filter_blocker(&qname).is_some());
        assert!(InspectorFilterScope::RemoteHeaders.filter_blocker(&qname).is_some());
        assert!(InspectorFilterScope::Session.filter_blocker(&qname).is_none());
    }

    #[test]
    fn field_context_menu_maps_known_fields_and_queues_filter_and_exclude_actions() {
        use crate::source::{
            packet_filter::{FilterCondition, FilterPredicate, FilterRelation},
            Address, AddressDirection, AddressMatcher,
        };
        let make = |name: &str, value: &str| source::Field {
            name: name.into(),
            value: value.into(),
            offset: 0,
            len: 2,
        };
        assert_eq!(
            field_to_filter_predicate(&make("IPv4 source", "192.0.2.10")),
            Some(FilterPredicate::Address {
                direction: AddressDirection::Source,
                matcher: AddressMatcher::Exact(Address::Ip("192.0.2.10".parse().unwrap())),
            })
        );
        assert_eq!(
            field_to_filter_predicate(&make("IPv6 destination", "2001:db8::1")),
            Some(FilterPredicate::Address {
                direction: AddressDirection::Destination,
                matcher: AddressMatcher::Exact(Address::Ip("2001:db8::1".parse().unwrap())),
            })
        );
        assert_eq!(
            field_to_filter_predicate(&make("Ethernet source", "66:77:88:99:aa:bb")),
            Some(FilterPredicate::Address {
                direction: AddressDirection::Source,
                matcher: AddressMatcher::Exact(Address::Mac([0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb])),
            })
        );
        assert_eq!(
            field_to_filter_predicate(&make("TCP destination port", "443 (HTTPS)")),
            Some(FilterPredicate::Port {
                direction: AddressDirection::Destination,
                range: 443..=443,
            })
        );
        assert_eq!(
            field_to_filter_predicate(&make("UDP source port", "5353")),
            Some(FilterPredicate::Port {
                direction: AddressDirection::Source,
                range: 5353..=5353,
            })
        );
        use crate::source::packet_filter::DecodedField;
        for (name, value, kind) in [
            ("IPv4 protocol", "6 (TCP)", DecodedField::Wire),
            ("TLS SNI", "Api.GitHub.Com", DecodedField::TlsSni),
            ("DNS QNAME", "www.Example.com", DecodedField::DnsQuery),
            ("HTTP Header: Host", "Example.Org", DecodedField::HttpHost),
        ] {
            let Some(FilterPredicate::TextContains(encoded)) =
                field_to_filter_predicate(&make(name, value))
            else {
                panic!("expected decoded-field filter for {name}");
            };
            assert_eq!(
                DecodedField::read(&encoded),
                Some((kind, name.into(), value.into()))
            );
        }
        assert_eq!(
            field_to_filter_predicate(&make("Custom Field", "Hello")),
            Some(FilterPredicate::TextContains("hello".into()))
        );
        assert_eq!(field_to_filter_predicate(&make("Empty", "—")), None);

        // Verify right-clicking a field row and clicking "按此值筛选" / "排除此值" queues actions.
        let mut view = TestInspector::new(
            Ok(vec![make("TCP destination port", "443 (HTTPS)")]),
            vec![layer(ProtocolKind::Tcp, None, vec![0])],
            vec![0x01, 0xBB],
            360.0,
        );
        let pane = view.render(Vec::new());
        let row_pos = rendered_text_center(&pane, "目的端口");
        let secondary = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        for (menu_item, expected_rel) in [
            ("按此值筛选", FilterRelation::Is),
            ("排除此值", FilterRelation::IsNot),
        ] {
            view.render(vec![
                egui::Event::PointerMoved(row_pos),
                secondary(row_pos, true),
            ]);
            view.render(vec![secondary(row_pos, false)]);
            let menu = view.render(Vec::new());
            let item_pos = rendered_text_center(&menu, menu_item);
            view.press(item_pos);
            view.release(item_pos);
            assert_eq!(
                take_inspector_actions(&view.ctx),
                vec![InspectorUiAction::FilterCondition(FilterCondition {
                    relation: expected_rel,
                    predicate: FilterPredicate::Port {
                        direction: AddressDirection::Destination,
                        range: 443..=443,
                    },
                })]
            );
        }
    }

    #[test]
    fn embedded_header_declutters_static_prefix_copies_five_tuple_and_empty_state_switches() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::demo_for_test(&eframe::CreationContext::_new_kittest(ctx.clone()));
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        app.drawer_open = true;
        app.inspector_embedded = true;
        app.selected = None;
        app.detail_snapshot = None;

        let render = |app: &mut Analyzer, width: f32, events: Vec<egui::Event>| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 460.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| app.inspector(ui));
                },
            )
        };

        // 1. Actionable empty state queues SwitchToPackets.
        let empty = render(&mut app, 420.0, Vec::new());
        let switch_pos = rendered_text_center(&empty, "切换到报文列表");
        render(
            &mut app,
            420.0,
            vec![
                egui::Event::PointerMoved(switch_pos),
                button(switch_pos, true),
            ],
        );
        render(&mut app, 420.0, vec![button(switch_pos, false)]);
        assert_eq!(
            take_inspector_actions(&ctx),
            vec![InspectorUiAction::SwitchToPackets]
        );

        // 2. Embedded header omits verbose "详情 · 主窗内嵌" when a packet is selected
        // and copies "PROTO src → dst" via right-click "复制五元组".
        app.activate_frame(0);
        app.refresh_detail_snapshot();
        let snap = app.detail_snapshot.as_ref().unwrap();
        let expected_five_tuple = format!(
            "{} {} → {}",
            theme::protocol_display_label(&snap.protocol),
            snap.source,
            snap.destination
        );
        let expected_ep = format!("{}  →  {}", snap.source, snap.destination);
        let with_pkt = render(&mut app, 560.0, Vec::new());
        assert!(
            !with_pkt.shapes.iter().any(
                |s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == "详情 · 主窗内嵌")
            ),
            "embedded packet header must omit static 详情 · 主窗内嵌 clutter"
        );
        let ep_pos = rendered_text_center(&with_pkt, &expected_ep);
        let secondary = |pressed| egui::Event::PointerButton {
            pos: ep_pos,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(
            &mut app,
            560.0,
            vec![egui::Event::PointerMoved(ep_pos), secondary(true)],
        );
        render(&mut app, 560.0, vec![secondary(false)]);
        let menu = render(&mut app, 560.0, Vec::new());
        let copy_5 = rendered_text_center(&menu, "复制五元组");
        render(
            &mut app,
            560.0,
            vec![egui::Event::PointerMoved(copy_5), button(copy_5, true)],
        );
        let copied = render(&mut app, 560.0, vec![button(copy_5, false)]);
        assert!(
            has_copied_text(&copied, &expected_five_tuple),
            "expected clipboard to contain {expected_five_tuple:?}"
        );
        assert_eq!(
            ctx.data(|d| d.get_temp::<String>(egui::Id::new(COPY_TOAST_KEY)))
                .as_deref(),
            Some("已复制五元组")
        );

        // 3. Global RAW_BYTES_DRAWER_ID_KEY opens/closes raw bytes drawer directly from ctx.data.
        let raw_id = egui::Id::new(RAW_BYTES_DRAWER_ID_KEY);
        ctx.data_mut(|d| d.insert_temp(raw_id, false));
        let collapsed = render(&mut app, 560.0, Vec::new());
        assert!(collapsed.shapes.iter().any(|s| matches!(
            &s.shape,
            egui::Shape::Text(t) if t.galley.text() == "点击展开"
        )));
        ctx.data_mut(|d| d.insert_temp(raw_id, true));
        let expanded = render(&mut app, 560.0, Vec::new());
        assert!(!expanded.shapes.iter().any(|s| matches!(
            &s.shape,
            egui::Shape::Text(t) if t.galley.text() == "点击展开"
        )));
    }

    #[test]
    fn remote_hydration_note_renders_once_and_only_while_loading_or_failed() {
        let ctx = egui::Context::default();
        let mut app = Analyzer::demo_for_test(&eframe::CreationContext::_new_kittest(ctx.clone()));
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        app.workspace_remote = true;
        app.inspector_embedded = true;
        app.activate_frame(0);
        app.refresh_detail_snapshot();

        let render = |app: &mut Analyzer, events: Vec<egui::Event>| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(560.0, 620.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| app.inspector(ui));
                },
            )
        };
        let collect = |out: &egui::FullOutput| -> Vec<String> {
            out.shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                    _ => None,
                })
                .collect()
        };

        // 1. Loading state
        app.remote_hydration.inflight = Some(0);
        let loading = collect(&render(&mut app, Vec::new()));
        assert_eq!(
            loading.iter().filter(|t| *t == "正在加载完整载荷…").count(),
            1
        );

        // 2. Hydrated state
        app.remote_hydration.inflight = None;
        let full = app.session.raw(0).unwrap();
        app.remote_hydration.insert(0, full);
        app.detail_snapshot = None;
        app.refresh_detail_snapshot();
        let hydrated = collect(&render(&mut app, Vec::new()));
        assert!(hydrated
            .iter()
            .all(|t| t != "已按需加载完整帧" && t != "正在加载完整载荷…" && t != "重试"));

        // 3. Error state with retry button that clears the error on click
        app.remote_hydration.full_packets.clear();
        for (raw, message) in [
            ("Operation timed out", "加载完整帧超时，请重试"),
            ("not_found: packet not found", "远端找不到该帧，请重试"),
            ("Connection closed", "远端连接已关闭，请重试"),
            ("Connection refused", "远端拒绝连接，请重试"),
            ("invalid response", "加载完整帧失败，请重试"),
        ] {
            app.remote_hydration.error = Some((0, raw.into()));
            let labels = collect(&render(&mut app, Vec::new()));
            assert!(labels.iter().any(|label| label == message));
            assert!(labels.iter().all(|label| !label.contains(raw)));
        }
        let raw = "远端：busy: another data query is active; retry";
        app.remote_hydration.error = Some((0, raw.into()));
        let _ = render(&mut app, Vec::new());
        let failed = render(&mut app, Vec::new());
        let failed_labels = collect(&failed);
        assert_eq!(
            failed_labels
                .iter()
                .filter(|t| *t == "远端正忙，请稍后点击重试")
                .count(),
            1
        );
        assert!(failed_labels.iter().all(|label| !label.contains(raw)));
        let retry_pos = rendered_text_center(&failed, "重试");
        let click = |pressed| egui::Event::PointerButton {
            pos: retry_pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        let _ = render(
            &mut app,
            vec![egui::Event::PointerMoved(retry_pos), click(true)],
        );
        let _ = render(&mut app, vec![click(false)]);
        assert!(app.remote_hydration.error.is_none());
    }

    #[test]
    fn raw_bytes_copy_disclosure_never_truncates_in_english_across_scales() {
        let ctx = egui::Context::default();
        let mut style = (*ctx.style()).clone();
        theme::configure(&mut style);
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        crate::platform::configure_fonts(&cc, &mut style);
        ctx.set_style(style);

        crate::i18n::set(&ctx, crate::i18n::Language::En);
        let bytes = Ok(vec![0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00]);
        let mut state = PacketInspector::default();
        let mut open = true;

        for zoom in [1.0_f32, 1.1, 1.2, 1.3] {
            ctx.set_zoom_factor(zoom);
            let out = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(420.0, 260.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            raw_bytes(
                                ui,
                                &bytes,
                                Some((0, 4)),
                                false,
                                None,
                                Id::new("raw-copy-test"),
                                &mut state,
                                Some(&mut open),
                            );
                        });
                },
            );
            let labels: Vec<String> = out
                .shapes
                .iter()
                .filter_map(|s| match &s.shape {
                    egui::Shape::Text(t) => Some(t.galley.text().to_owned()),
                    _ => None,
                })
                .collect();
            assert!(
                labels.iter().any(|t| t == "Copy"),
                "expected full 'Copy' label at zoom {zoom}, got {labels:?}"
            );
            assert!(
                !labels.iter().any(|t| t.starts_with("Co") && t.contains('…')),
                "Copy disclosure truncated at zoom {zoom}: {labels:?}"
            );
        }
        theme::sync_thread_language(&egui::Context::default());
    }
}
