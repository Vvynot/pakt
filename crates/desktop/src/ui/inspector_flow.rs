#[path = "inspector_neighbors.rs"]
mod neighbor_list;
use super::*;
use protocol_analyzer_core::{
    inspect_transport, inspect_transport_layers, ObservedTransport, TransportData,
    TransportFlowKey, TransportProtocol,
};
use std::{
    hash::{DefaultHasher, Hash, Hasher},
    sync::Arc,
    time::{Duration, Instant},
};

pub(super) enum FlowAction {
    Open(usize),
    Refresh(u64),
}

const NEIGHBORS_PER_SIDE: usize = 128;
const MAX_RAW_BYTES: usize = 4 * 1024 * 1024;
const MAX_FRAME_BYTES: usize = 128 * 1024;
const FRAMES_PER_PASS: usize = 16;

#[derive(Clone, PartialEq)]
struct Scope {
    query: FrameQuery,
    range: (f64, f64),
    selection: bool,
    revision: source::DataRevision,
    replay: Option<IndexedReplay>,
}

impl From<&PacketListRequest> for Scope {
    fn from(request: &PacketListRequest) -> Self {
        Self {
            query: request.query.clone(),
            range: request.range,
            selection: request.selection,
            revision: request.revision,
            replay: request.replay,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FlowUnavailable {
    Waiting,
    OutsideList,
    UnsupportedFrame,
    RawReadFailed,
}

impl FlowUnavailable {
    fn message(self, lang: crate::i18n::Language) -> &'static str {
        match self {
            Self::Waiting => crate::i18n::t(
                lang,
                "Waiting for the packet list to update.",
                "等待当前报文列表更新。",
            ),
            Self::OutsideList => crate::i18n::t(
                lang,
                "This packet is outside the current list. Adjust the time range or filter to inspect flow peers.",
                "此报文已不在当前列表。调整时间范围或筛选后可查看同流报文。",
            ),
            Self::RawReadFailed => crate::i18n::t(
                lang,
                "Unable to read this frame's payload.",
                "无法读取当前帧载荷。",
            ),
            Self::UnsupportedFrame => crate::i18n::t(
                lang,
                "Unable to verify complete TCP or UDP endpoints for this packet. Fragments and unsupported extension headers are skipped.",
                "无法核实此报文的完整 TCP 或 UDP 端点。分片和暂不支持的扩展头也会跳过。",
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FlowDirection {
    Forward,
    Reverse,
    SameEndpoint,
}

#[allow(dead_code)]
impl FlowDirection {
    fn label(self, lang: crate::i18n::Language) -> &'static str {
        match self {
            Self::Forward => "A → B",
            Self::Reverse => "B → A",
            Self::SameEndpoint => crate::i18n::t(lang, "Same endpoint", "同一端点"),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Evidence {
    id: usize,
    #[allow(dead_code)]
    direction: FlowDirection,
    #[allow(dead_code)]
    tcp_flags: Option<u8>,
}

impl Evidence {
    fn observed(id: usize, frame: ObservedTransport<'_>, key: TransportFlowKey) -> Self {
        Self {
            id,
            direction: if frame.source == frame.destination {
                FlowDirection::SameEndpoint
            } else if frame.source == key.a {
                FlowDirection::Forward
            } else {
                FlowDirection::Reverse
            },
            tcp_flags: match frame.data {
                TransportData::Tcp { flags } => Some(flags),
                TransportData::Udp { .. } => None,
            },
        }
    }
}

#[derive(Clone)]
struct Scan {
    key: TransportFlowKey,
    candidates: Vec<usize>,
    total: usize,
    examined: usize,
    skipped: usize,
    bytes: usize,
    byte_limit: bool,
    evidence: Vec<Evidence>,
    deferred: Vec<usize>,
}

impl Scan {
    fn done(&self) -> bool {
        self.byte_limit || self.examined >= self.candidates.len()
    }

    fn advance(&mut self, session: &Session, body_omitted: &[bool]) {
        let deadline = Instant::now() + Duration::from_millis(3);
        for _ in 0..FRAMES_PER_PASS {
            if self.done() || Instant::now() >= deadline {
                return;
            }
            let id = self.candidates[self.examined];
            self.examined += 1;
            let Some(packet) = session.packets.get(id) else {
                continue;
            };
            if packet.section != self.key.section
                || session.packet_interface(id) != Some(self.key.interface)
                || packet.protocol != self.key.protocol.label()
            {
                continue;
            }
            let endpoints = session.packet_socket_endpoints(id);
            if endpoints.is_some_and(|(src, dst)| {
                (src, dst) != (self.key.a, self.key.b) && (dst, src) != (self.key.a, self.key.b)
            }) {
                continue;
            }
            if body_omitted.get(id) == Some(&true) {
                if endpoints.is_some() {
                    self.deferred.push(id);
                }
                continue;
            }
            let (Some(len), Some(link)) = (session.captured_len(id), session.packet_linktype(id))
            else {
                self.skipped += 1;
                continue;
            };
            if len > MAX_FRAME_BYTES {
                self.skipped += 1;
                continue;
            }
            if len > MAX_RAW_BYTES.saturating_sub(self.bytes) {
                self.examined -= 1;
                self.byte_limit = true;
                return;
            }
            self.bytes += len;
            let Some(evidence) = session.raw(id).ok().and_then(|raw| {
                let frame = inspect_transport(link, &raw)?;
                let key = frame.flow_key(packet.section, self.key.interface);
                (key == self.key).then(|| Evidence::observed(id, frame, key))
            }) else {
                self.skipped += 1;
                continue;
            };
            self.evidence.push(evidence);
        }
    }
}

pub(super) fn stream_pane_max_height(available_height: f32) -> f32 {
    (available_height * 0.44).clamp(130.0, 280.0).floor()
}

pub(super) fn paged_stream_pane_max_height(available_height: f32) -> f32 {
    (available_height * 0.34).clamp(100.0, 220.0).floor()
}

#[derive(Clone, Default)]
struct FlowPane {
    anchor: Option<(u64, usize, Option<usize>)>,
    scope: Option<Scope>,
    result: Option<Result<Scan, FlowUnavailable>>,
    stream_cache: Option<(usize, Arc<inspector_stream::ReconstructedStream>)>,
}

#[derive(Clone, Default, PartialEq, Eq)]
struct SingleFrameStreamKey {
    generation: u64,
    index: usize,
    section: u32,
    raw_len: usize,
    raw_hash: u64,
}

#[derive(Clone, Default)]
struct SingleFrameStreamCache {
    key: SingleFrameStreamKey,
    stream: Option<Arc<inspector_stream::ReconstructedStream>>,
}

fn single_frame_stream_key(packet: &DetailSnapshot, raw: &[u8]) -> SingleFrameStreamKey {
    let mut hasher = DefaultHasher::new();
    raw.len().hash(&mut hasher);
    if raw.len() <= 256 {
        raw.hash(&mut hasher);
    } else {
        raw[..64].hash(&mut hasher);
        let mid = raw.len() / 2;
        raw[mid.saturating_sub(32)..mid.saturating_add(32).min(raw.len())].hash(&mut hasher);
        raw[raw.len() - 64..].hash(&mut hasher);
    }
    SingleFrameStreamKey {
        generation: packet.generation,
        index: packet.index,
        section: packet.section,
        raw_len: raw.len(),
        raw_hash: hasher.finish(),
    }
}

impl Analyzer {
    fn flow_window(
        &self,
        anchor: usize,
        when: f64,
    ) -> Result<(Vec<usize>, usize), FlowUnavailable> {
        if self.packet_query_pending() {
            return Err(FlowUnavailable::Waiting);
        }
        if let Some(filter) = &self.indexed_filter {
            // A revision mismatch can require re-preparing the underlying
            // filter index. Wait for the workbench's next published result.
            if filter.revision != self.session.data_revision() {
                return Err(FlowUnavailable::Waiting);
            }
            return self.with_indexed_filter(filter, |range| {
                let prefix = range.through(when, Some((when, anchor)));
                if prefix.ids().next_back() != Some(anchor) {
                    return Err(FlowUnavailable::OutsideList);
                }
                let position = prefix.count() - 1;
                let window = neighbor_window(position, range.count());
                Ok((
                    range.page_ids(window.start, window.len()).collect(),
                    range.count(),
                ))
            });
        }
        let position = self
            .filtered
            .iter()
            .position(|&id| id == anchor)
            .ok_or(FlowUnavailable::OutsideList)?;
        let total = self.filtered.len();
        let mut ids = self.filtered[neighbor_window(position, total)].to_vec();
        // With no time selection the displayed list is newest first.
        ids.sort_unstable_by(|&a, &b| {
            self.session.packets[a]
                .time
                .total_cmp(&self.session.packets[b].time)
                .then(a.cmp(&b))
        });
        Ok((ids, total))
    }

    fn start_flow_scan(&self, packet: &DetailSnapshot) -> Result<Scan, FlowUnavailable> {
        if packet.raw.is_err() {
            return Err(FlowUnavailable::RawReadFailed);
        }
        let (candidates, total) = self.flow_window(packet.index, packet.relative_time)?;
        let interface = self
            .session
            .packet_interface(packet.index)
            .ok_or(FlowUnavailable::UnsupportedFrame)?;
        let transport = packet
            .raw
            .as_ref()
            .ok()
            .and_then(|raw| inspect_transport_layers(raw, &packet.layers));
        let omitted = self.remote_hydration.body_omitted.get(packet.index) == Some(&true);
        let key = if let Some(transport) = transport {
            transport.flow_key(packet.section, interface)
        } else if omitted {
            // The prefix can contain both endpoints even when the declared
            // IP length prevents complete-packet transport inspection.
            let (src, dst) = self
                .session
                .packet_socket_endpoints(packet.index)
                .ok_or(FlowUnavailable::UnsupportedFrame)?;
            let protocol = match packet.protocol.as_str() {
                "TCP" => TransportProtocol::Tcp,
                "UDP" => TransportProtocol::Udp,
                _ => return Err(FlowUnavailable::UnsupportedFrame),
            };
            TransportFlowKey {
                vlan: Some(
                    protocol_analyzer_core::VlanStack::before_ip(
                        packet
                            .raw
                            .as_ref()
                            .map_err(|_| FlowUnavailable::RawReadFailed)?,
                        &packet.layers,
                    )
                    .ok_or(FlowUnavailable::UnsupportedFrame)?,
                ),
                section: packet.section,
                interface,
                protocol,
                a: src.min(dst),
                b: src.max(dst),
            }
        } else {
            return Err(FlowUnavailable::UnsupportedFrame);
        };
        Ok(Scan {
            key,
            candidates: nearest_first(&candidates, packet.index),
            total,
            examined: 1,
            skipped: 0,
            bytes: 0,
            byte_limit: false,
            evidence: transport
                .filter(|_| !omitted)
                .map(|frame| Evidence::observed(packet.index, frame, key))
                .into_iter()
                .collect(),
            deferred: Vec::new(),
        })
    }

    pub(super) fn inspector_flow(
        &self,
        ui: &mut Ui,
        packet: &DetailSnapshot,
    ) -> Option<FlowAction> {
        if self.viewport_provider.is_some() {
            return self.inspector_paged_flow(ui, packet);
        }
        let disclosure_id = ui.make_persistent_id("same-flow-disclosure");
        let pane_id = ui.make_persistent_id("same-flow-pane");
        let open = ui
            .data(|data| data.get_temp::<bool>(disclosure_id))
            .unwrap_or(false);
        let mut pane = ui
            .data_mut(|data| data.remove_temp::<FlowPane>(pane_id))
            .unwrap_or_default();
        let anchor = Some((
            packet.generation,
            packet.index,
            packet.raw.as_ref().ok().map(Vec::len),
        ));
        let scope = self.packet_list_request.as_ref().map(Scope::from);
        let outside = pane.anchor == anchor && pane.scope != scope;
        let mut clicked = None;
        animated_disclosure(ui, disclosure_id, open, |ui| {
            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(14, 4))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    let lang = crate::i18n::current(ui.ctx());
                    if outside && !matches!(pane.result, Some(Err(FlowUnavailable::Waiting))) {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(crate::i18n::t(
                                        lang,
                                        "Packet list scope changed",
                                        "报文列表范围已更新",
                                    ))
                                    .small()
                                    .color(theme::MUTED),
                                )
                                .truncate(),
                            );
                            if ui
                                .add(theme::compact_button(crate::i18n::t(
                                    lang, "Reload", "重新查看",
                                )))
                                .clicked()
                            {
                                pane.anchor = None;
                                ui.ctx().request_repaint();
                            }
                        });
                        return;
                    }
                    if open
                        && (pane.anchor != anchor
                            || matches!(pane.result, Some(Err(FlowUnavailable::Waiting))))
                    {
                        pane.anchor = anchor;
                        pane.scope = scope;
                        pane.result = Some(self.start_flow_scan(packet));
                        pane.stream_cache = None;
                    }
                    let stream_cache = &mut pane.stream_cache;
                    let Some(result) = pane.result.as_mut() else {
                        return;
                    };
                    match result {
                        Ok(scan) => {
                            if open && !scan.done() {
                                scan.advance(&self.session, &self.remote_hydration.body_omitted);
                                if !scan.done() {
                                    request_paced_repaint(ui.ctx(), 16);
                                }
                            }
                            if !scan.done() {
                                ui.label(
                                    egui::RichText::new(crate::i18n::t(
                                        lang,
                                        "Searching packets in this flow…",
                                        "正在检索同流报文…",
                                    ))
                                    .small()
                                    .color(theme::MUTED),
                                );
                            } else if scan.evidence.iter().all(|entry| entry.id == packet.index)
                                && scan.deferred.iter().all(|&id| id == packet.index)
                            {
                                ui.label(
                                    egui::RichText::new(if scan.skipped == 0 {
                                        crate::i18n::t(
                                            lang,
                                            "No other packets from this flow found in range",
                                            "已检查范围内未找到其他同流报文",
                                        )
                                    } else {
                                        crate::i18n::t(
                                            lang,
                                            "Some candidate packets could not be read to verify this flow",
                                            "部分候选报文读取失败，无法核实其他同流报文",
                                        )
                                    })
                                    .small()
                                    .color(theme::MUTED),
                                );
                            }
                            let hydration = &self.remote_hydration;
                            let anchor_omitted =
                                hydration.body_omitted.get(packet.index) == Some(&true);
                            render_flow_coverage(
                                ui,
                                scan,
                                self.selection.is_some(),
                                anchor_omitted,
                            );
                            if anchor_omitted {
                                clicked = self.render_flow_packet_links(
                                    ui,
                                    crate::i18n::t(lang, "Flow Packets", "同流报文"),
                                    scan.evidence
                                        .iter()
                                        .map(|entry| entry.id)
                                        .chain(scan.deferred.iter().copied()),
                                );
                                if hydration.full_packets.contains_key(&packet.index) {
                                    self.render_frame_stream_preview(ui, packet);
                                } else {
                                    ui.label(
                                        egui::RichText::new(crate::i18n::t(
                                            lang,
                                            "Header-only capture for this frame.",
                                            "当前帧仅有报文头。",
                                        ))
                                        .small()
                                        .color(theme::MUTED),
                                    );
                                }
                            } else {
                                clicked = self.render_flow_packet_links(
                                    ui,
                                    crate::i18n::t(lang, "On-demand Payload", "按需读取载荷"),
                                    scan.deferred.iter().copied(),
                                );
                                clicked = render_flow_stream(
                                    ui,
                                    scan,
                                    packet,
                                    &self.session,
                                    self.remote_base_offset,
                                    stream_cache,
                                )
                                .or(clicked);
                            }
                        }
                        Err(reason) => {
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(reason.message(lang))
                                        .small()
                                        .color(theme::MUTED),
                                )
                                .wrap(),
                            );
                        }
                    }
                });
            let (rect, p) = strip(ui, 1.0);
            line_bottom(&p, rect);
        });
        if open {
            ui.data_mut(|data| data.insert_temp(pane_id, pane));
        }
        clicked.map(FlowAction::Open)
    }

    fn inspector_paged_flow(&self, ui: &mut Ui, packet: &DetailSnapshot) -> Option<FlowAction> {
        let provider = self.viewport_provider.as_ref()?;
        let packet_id = packet.index as u64 + 1;
        let disclosure_id = ui.make_persistent_id("same-flow-disclosure");
        let open = ui
            .data(|data| data.get_temp::<bool>(disclosure_id))
            .unwrap_or(false);
        let mut clicked = None;
        let mut refresh = false;
        animated_disclosure(ui, disclosure_id, open, |ui| {
            egui::Frame::new()
                .inner_margin(egui::Margin::symmetric(14, 4))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    let lang = crate::i18n::current(ui.ctx());
                    if provider.is_local() {
                        let (rows, pending) = provider.local_flow_snapshot(packet_id);
                        if let Some(rows) = rows {
                            ui.horizontal(|ui| {
                                let nearby_label = if lang.is_en() {
                                    format!("{} nearby frames", rows.len())
                                } else {
                                    format!("邻近 {} 帧", rows.len())
                                };
                                ui.label(egui::RichText::new(nearby_label).small().color(theme::MUTED))
                                    .on_hover_text(crate::i18n::t(
                                        lang,
                                        "Lists bidirectional packets with the same addresses, ports, and protocol in capture order. Port reuse may include multiple connections.",
                                        "按抓包时间列出相同地址、端口和协议的双向报文。端口复用时可能包含多次连接。",
                                    ));
                                if provider.flow_can_refresh(packet_id) {
                                    let btn_label = if pending {
                                        crate::i18n::t(lang, "Refreshing…", "更新中…")
                                    } else {
                                        crate::i18n::t(lang, "Refresh", "更新")
                                    };
                                    refresh = ui
                                        .add_enabled(!pending, theme::compact_button(btn_label))
                                        .on_hover_text(crate::i18n::t(
                                            lang,
                                            "Check for newly captured packets in this flow",
                                            "查找录制中新到的同流报文",
                                        ))
                                        .clicked();
                                }
                            });
                            clicked = neighbor_list::show(ui, rows, packet_id, packet.generation);
                        } else if let Some(error) = &provider.error {
                            theme::show_ui_issue(
                                ui,
                                ("paged-flow-error", packet_id),
                                &theme::UiIssue {
                                    title: crate::i18n::t(
                                        lang,
                                        "Unable to read flow packets",
                                        "无法读取同流报文",
                                    )
                                    .into(),
                                    guidance: None,
                                    technical_detail: Some(error.clone()),
                                },
                                None,
                            );
                        } else if pending {
                            ui.label(
                                egui::RichText::new(crate::i18n::t(
                                    lang,
                                    "Searching packets in this flow…",
                                    "正在检索同流报文…",
                                ))
                                .small()
                                .color(theme::MUTED),
                            );
                        }
                    }
                    self.render_frame_stream_preview(ui, packet);
                });
            let (rect, p) = strip(ui, 1.0);
            line_bottom(&p, rect);
        });
        if refresh {
            Some(FlowAction::Refresh(packet_id))
        } else {
            clicked.map(FlowAction::Open)
        }
    }

    fn render_frame_stream_preview(&self, ui: &mut Ui, packet: &DetailSnapshot) {
        let lang = crate::i18n::current(ui.ctx());
        let raw = match &packet.raw {
            Ok(raw) => raw,
            Err(error) => {
                theme::show_ui_issue(
                    ui,
                    ("frame-payload-error", packet.index),
                    &theme::UiIssue {
                        title: crate::i18n::t(
                            lang,
                            "Unable to read frame payload",
                            "无法读取单帧载荷",
                        )
                        .into(),
                        guidance: None,
                        technical_detail: Some(error.clone()),
                    },
                    None,
                );
                return;
            }
        };
        let frame_label = if lang.is_en() {
            format!("Frame payload · #{}", self.remote_packet_id(packet.index))
        } else {
            format!("单帧载荷 · #{}", self.remote_packet_id(packet.index))
        };
        ui.label(
            egui::RichText::new(frame_label)
                .small()
                .color(theme::MUTED),
        );
        let cache_id = ui.make_persistent_id("single-frame-stream-cache");
        let key = single_frame_stream_key(packet, raw);
        let stream = match ui
            .ctx()
            .data(|data| data.get_temp::<SingleFrameStreamCache>(cache_id))
        {
            Some(cached) if cached.key == key => cached.stream,
            _ => {
                let built = inspector_stream::reconstruct_single_frame_stream(packet).map(Arc::new);
                ui.ctx().data_mut(|data| {
                    data.insert_temp(
                        cache_id,
                        SingleFrameStreamCache {
                            key,
                            stream: built.clone(),
                        },
                    )
                });
                built
            }
        };
        if let Some(stream) = stream {
            let max_height = paged_stream_pane_max_height(ui.available_height());
            render_stream_with_offset(
                ui,
                ("frame-stream-preview", packet.generation, packet.index),
                &stream,
                max_height,
                self.remote_base_offset,
            );
        } else {
            ui.label(
                egui::RichText::new(FlowUnavailable::UnsupportedFrame.message(lang))
                    .small()
                    .color(theme::MUTED),
            );
        }
    }

    fn render_flow_packet_links(
        &self,
        ui: &mut Ui,
        label: &str,
        ids: impl IntoIterator<Item = usize>,
    ) -> Option<usize> {
        let mut ids = ids.into_iter().peekable();
        ids.peek()?;
        let mut clicked = None;
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(label).small().color(theme::MUTED));
            egui::ScrollArea::horizontal()
                .id_salt(label)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        for id in ids {
                            if ui.link(format!("#{}", self.remote_packet_id(id))).clicked() {
                                clicked = Some(id);
                            }
                        }
                    });
                });
        });
        clicked
    }
}

pub(super) fn clear_state(ctx: &egui::Context, ui_id: Id) {
    Analyzer::close_stream_find(ctx, ctx.viewport_id());
    ctx.data_mut(|data| {
        data.remove_temp::<FlowPane>(ui_id.with("same-flow-pane"));
        data.remove_temp::<SingleFrameStreamCache>(ui_id.with("single-frame-stream-cache"));
    });
}

fn neighbor_window(position: usize, total: usize) -> Range<usize> {
    position.saturating_sub(NEIGHBORS_PER_SIDE)..(position + NEIGHBORS_PER_SIDE + 1).min(total)
}

fn nearest_first(window: &[usize], anchor: usize) -> Vec<usize> {
    let center = window
        .iter()
        .position(|&id| id == anchor)
        .expect("anchor belongs to its window");
    let mut ids = Vec::with_capacity(window.len());
    ids.push(anchor);
    for offset in 1..=NEIGHBORS_PER_SIDE {
        if let Some(before) = center.checked_sub(offset) {
            ids.push(window[before]);
        }
        if let Some(&after) = window.get(center + offset) {
            ids.push(after);
        }
    }
    ids
}

fn render_flow_coverage(ui: &mut Ui, scan: &Scan, selection: bool, anchor_omitted: bool) {
    let lang = crate::i18n::current(ui.ctx());
    let message = if lang.is_en() {
        format!("Checked {} / {} frames", scan.examined, scan.total)
    } else {
        format!("已检查 {} / {} 帧", scan.examined, scan.total)
    };
    let headers_only = scan.deferred.len() + usize::from(anchor_omitted);
    let partial = scan.examined < scan.total || scan.skipped != 0 || headers_only != 0;
    let scope = if selection {
        crate::i18n::t(lang, "Selection", "选区列表")
    } else {
        crate::i18n::t(lang, "Viewport", "视窗列表")
    };
    let scope_note = if lang.is_en() {
        format!("{scope} · iface {}", scan.key.interface)
    } else {
        format!("{scope} · 接口 {}", scan.key.interface)
    };
    let note = if scan.key.protocol == TransportProtocol::Tcp {
        crate::i18n::t(
            lang,
            "Port reuse may include multiple TCP connections",
            "端口复用可能包含多次 TCP 连接",
        )
    } else {
        crate::i18n::t(
            lang,
            "Grouped by bidirectional IP and port",
            "按双向 IP 和端口归组",
        )
    };
    let mut detail = if lang.is_en() {
        format!(
            "A  {}\nB  {}\n{note}\n{} candidate packets in {scope}",
            scan.key.a, scan.key.b, scan.total
        )
    } else {
        format!(
            "A  {}\nB  {}\n{note}\n{scope}内共 {} 条候选报文",
            scan.key.a, scan.key.b, scan.total
        )
    };
    if scan.candidates.len() < scan.total {
        detail.push_str(crate::i18n::t(
            lang,
            " (up to 128 packets before and after selected frame)",
            "，最多查看选中帧前后各 128 条",
        ));
    }
    if scan.byte_limit {
        detail.push_str(crate::i18n::t(
            lang,
            "\nReached 4 MiB raw-byte read limit",
            "\n已达到 4 MiB 原始字节读取上限",
        ));
    }
    if scan.skipped != 0 {
        if lang.is_en() {
            detail.push_str(&format!("\n{} candidates could not verify raw bytes", scan.skipped));
        } else {
            detail.push_str(&format!("\n{} 条候选无法核实原始字节", scan.skipped));
        }
    }
    if headers_only != 0 {
        if lang.is_en() {
            detail.push_str(&format!("\n{headers_only} frames inspected headers only"));
        } else {
            detail.push_str(&format!("\n{headers_only} 帧仅检查了报文头"));
        }
    }

    // Single-line, non-wrapping status bar with tabular numerals so live scanning
    // never flips between 1 and 2 lines or shakes sibling text.
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
        ui.add(egui::Label::new(tabular_text_job(&message, 11.5, theme::INK)).truncate())
            .on_hover_text(&detail);
        if partial {
            ui.label(
                egui::RichText::new(crate::i18n::t(lang, "Partial", "部分覆盖"))
                    .small()
                    .color(theme::ALERT),
            )
            .on_hover_text(&detail);
        }
        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
            ui.add(egui::Label::new(tabular_text_job(&scope_note, 11.5, theme::MUTED)).truncate())
                .on_hover_text(&detail);
        });
    });

    ui.add_space(3.0);
}

fn render_flow_stream(
    ui: &mut Ui,
    scan: &Scan,
    anchor: &DetailSnapshot,
    session: &Session,
    display_id_offset: u64,
    stream_cache: &mut Option<(usize, Arc<inspector_stream::ReconstructedStream>)>,
) -> Option<usize> {
    let evidence_len = scan.evidence.len();
    let needs_rebuild = stream_cache
        .as_ref()
        .is_none_or(|(cached_len, cached)| *cached_len != evidence_len || cached.key != scan.key);
    if needs_rebuild {
        let ids: Vec<usize> = scan.evidence.iter().map(|entry| entry.id).collect();
        let reconstructed = Arc::new(inspector_stream::reconstruct_stream(session, scan.key, &ids));
        *stream_cache = Some((evidence_len, reconstructed));
    }
    let (_, stream) = stream_cache.as_ref()?;
    let max_height = stream_pane_max_height(ui.available_height());
    render_stream_with_offset(
        ui,
        ("flow-stream", anchor.generation, anchor.index),
        stream,
        max_height,
        display_id_offset,
    )
    .filter(|&index| index != anchor.index)
}

fn render_stream_with_offset(
    ui: &mut Ui,
    id_salt: impl std::hash::Hash,
    stream: &inspector_stream::ReconstructedStream,
    max_height: f32,
    display_id_offset: u64,
) -> Option<usize> {
    inspector_stream::render_stream_view_with_offset(
        ui,
        id_salt,
        stream,
        max_height,
        display_id_offset,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_analyzer_core::{Observation, SourceMetadata};

    fn tcp_frame(reverse: bool, flags: u8, sequence: u32, acknowledgment: u32) -> Vec<u8> {
        let mut bytes = vec![0; 54];
        bytes[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        bytes[14] = 0x45;
        bytes[16..18].copy_from_slice(&40_u16.to_be_bytes());
        bytes[22] = 64;
        bytes[23] = 6;
        let a = ([192, 0, 2, 10], 50100_u16);
        let b = ([203, 0, 113, 24], 443_u16);
        let (source, destination) = if reverse { (b, a) } else { (a, b) };
        bytes[26..30].copy_from_slice(&source.0);
        bytes[30..34].copy_from_slice(&destination.0);
        bytes[34..36].copy_from_slice(&source.1.to_be_bytes());
        bytes[36..38].copy_from_slice(&destination.1.to_be_bytes());
        bytes[38..42].copy_from_slice(&sequence.to_be_bytes());
        bytes[42..46].copy_from_slice(&acknowledgment.to_be_bytes());
        bytes[46] = 0x50;
        bytes[47] = flags;
        bytes
    }

    fn tcp_payload(reverse: bool, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        let mut raw = tcp_frame(reverse, 0x18, seq, ack);
        raw[16..18].copy_from_slice(&((40 + payload.len()) as u16).to_be_bytes());
        raw.extend_from_slice(payload);
        raw
    }

    fn udp_payload(reverse: bool, payload: &[u8]) -> Vec<u8> {
        let mut raw = tcp_frame(reverse, 0, 0, 0);
        raw.truncate(42);
        raw[23] = 17;
        raw[16..18].copy_from_slice(&((28 + payload.len()) as u16).to_be_bytes());
        raw[38..40].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        raw.extend_from_slice(payload);
        raw
    }

    fn observation(ticks: u64, section: u32, interface: u32, raw: Vec<u8>) -> Observation {
        Observation {
            timestamp_ticks: Some(ticks),
            ticks_per_second: Some(1000),
            timestamp_offset_seconds: Some(0),
            interface_id: interface,
            section,
            linktype: 1,
            original_len: raw.len().max(54) as u32,
            data: raw,
        }
    }

    fn app(ctx: &egui::Context, frames: Vec<Observation>) -> Analyzer {
        let mut session = Session::new_live(SourceMetadata {
            backend: "flow evidence fixture".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session.append_live(frames).unwrap();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        app.load(session, "合成同流报文".to_owned());
        app.follow_live = false;
        app.selection = Some((-1.0, 60.0));
        app.rebuild_filter();
        app
    }

    fn show_frame(app: &mut Analyzer, id: usize) -> &DetailSnapshot {
        app.activate_frame(id);
        app.refresh_detail_snapshot();
        app.detail_snapshot.as_ref().unwrap()
    }

    #[test]
    fn flow_evidence_preserves_two_handshakes_and_excludes_other_interfaces_and_sections() {
        let mut bad = tcp_frame(true, 0x12, 400, 101);
        bad.truncate(47);
        let frames = vec![
            observation(1, 0, 7, tcp_frame(false, 0x02, 100, 0)),
            observation(2, 1, 7, tcp_frame(true, 0x12, 999, 101)),
            observation(3, 0, 9, tcp_frame(true, 0x12, 999, 101)),
            observation(4, 0, 7, tcp_frame(true, 0x12, 500, 101)),
            observation(5, 0, 7, tcp_frame(false, 0x10, 101, 501)),
            observation(6, 0, 7, tcp_frame(false, 0x02, 900, 0)),
            observation(7, 0, 7, tcp_frame(true, 0x12, 600, 901)),
            observation(8, 0, 7, tcp_frame(false, 0x10, 901, 601)),
            observation(9, 0, 7, bad),
        ];
        let ctx = egui::Context::default();
        let mut app = app(&ctx, frames);
        show_frame(&mut app, 0);
        let mut scan = app
            .start_flow_scan(app.detail_snapshot.as_ref().unwrap())
            .unwrap();
        while !scan.done() {
            scan.advance(&app.session, &[]);
        }
        let seen: Vec<_> = scan
            .evidence
            .iter()
            .map(|row| (row.id, row.direction, row.tcp_flags))
            .collect();
        use FlowDirection::{Forward, Reverse};
        assert_eq!(
            seen,
            vec![
                (0, Forward, Some(0x02)),
                (3, Reverse, Some(0x12)),
                (4, Forward, Some(0x10)),
                (5, Forward, Some(0x02)),
                (6, Reverse, Some(0x12)),
                (7, Forward, Some(0x10)),
            ]
        );
        assert_eq!(scan.key.interface, 7);
        assert_eq!(scan.key.section, 0);
        assert_eq!(app.session.raw(5).unwrap()[38..42], 900_u32.to_be_bytes());
        assert_eq!(app.session.raw(7).unwrap()[42..46], 601_u32.to_be_bytes());

        show_frame(&mut app, 3);
        let reverse = app
            .start_flow_scan(app.detail_snapshot.as_ref().unwrap())
            .unwrap();
        assert_eq!(reverse.key, scan.key);
        assert_eq!(reverse.evidence[0].direction, Reverse);

        show_frame(&mut app, 8);
        assert!(matches!(
            app.start_flow_scan(app.detail_snapshot.as_ref().unwrap()),
            Err(FlowUnavailable::UnsupportedFrame)
        ));
        app.selection = Some((1.0, 2.0));
        app.rebuild_filter();
        assert!(matches!(
            app.start_flow_scan(app.detail_snapshot.as_ref().unwrap()),
            Err(FlowUnavailable::OutsideList)
        ));
    }

    #[test]
    fn indexed_flow_scan_seeks_by_timestamp_and_arrival_id_and_stays_bounded() {
        let ctx = egui::Context::default();
        let mut app = app(
            &ctx,
            (0..600)
                .map(|i| observation(i / 2, 0, 0, tcp_frame(i % 2 == 1, 0x10, i as u32, 20)))
                .collect(),
        );
        assert!(app.indexed_filter.is_some());
        show_frame(&mut app, 300);
        let mut scan = app
            .start_flow_scan(app.detail_snapshot.as_ref().unwrap())
            .unwrap();
        assert_eq!(scan.total, 600);
        let mut candidates = scan.candidates.clone();
        candidates.sort_unstable();
        assert_eq!(candidates, (172..429).collect::<Vec<_>>());
        assert_eq!(&scan.candidates[..5], &[300, 299, 301, 298, 302]);
        scan.advance(&app.session, &[]);
        assert!(scan.examined <= FRAMES_PER_PASS + 1);
        while !scan.done() {
            scan.advance(&app.session, &[]);
        }
        assert_eq!(scan.evidence.len(), 257);
        assert_eq!(scan.evidence[0].id, 300);
        assert_eq!(scan.evidence[2].id, 301);
        assert_eq!(scan.evidence[2].direction, FlowDirection::Reverse);
        assert_eq!(scan.bytes, 54 * 256);

        app.apply_packet_filters(
            PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Port {
                        direction: source::AddressDirection::Destination,
                        range: 443..=443,
                    },
                }],
            )
            .unwrap(),
        );
        let mut filtered = app
            .start_flow_scan(app.detail_snapshot.as_ref().unwrap())
            .unwrap();
        while !filtered.done() {
            filtered.advance(&app.session, &[]);
        }
        assert_eq!(filtered.total, 300);
        assert_eq!(filtered.evidence.len(), 257);
        assert!(filtered
            .evidence
            .iter()
            .all(|row| row.direction == FlowDirection::Forward));
    }

    #[test]
    fn absolute_stream_headers_copy_and_jump_to_local_frames() {
        let ctx = egui::Context::default();
        let request = tcp_payload(false, 101, 901, b"request");
        let answer = tcp_payload(true, 901, 108, b"answer");
        let mut app = app(
            &ctx,
            vec![
                observation(1, 0, 0, request),
                observation(2, 0, 0, answer.clone()),
            ],
        );
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        app.remote_base_offset = 195_000;
        show_frame(&mut app, 0);
        app.pending_open_stream_disclosure = true;
        app.selected_field = Some((0, 6));
        let render = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 610.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            app.inspector(ui);
                        });
                },
            )
        };
        let _ = render(&mut app, Vec::new());
        let initial = render(&mut app, Vec::new());
        let text_center = |out: &egui::FullOutput, needle: &str| {
            out.shapes
                .iter()
                .find_map(|shape| {
                    if let egui::Shape::Text(text) = &shape.shape {
                        if text.galley.text() == needle {
                            return Some(
                                Rect::from_min_size(text.pos, text.galley.size()).center(),
                            );
                        }
                    }
                    None
                })
                .unwrap_or_else(|| panic!("missing rendered control {needle:?}"))
        };
        let click_at = |app: &mut Analyzer, pos: Pos2| {
            let button = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            render(app, vec![egui::Event::PointerMoved(pos), button(true)]);
            render(app, vec![button(false)])
        };

        text_center(&initial, "已检查 2 / 2 帧");
        let copy = click_at(&mut app, text_center(&initial, "复制流内容"));
        assert!(copy.platform_output.commands.iter().any(|command| {
            matches!(command, egui::OutputCommand::CopyText(text)
                if text.contains("A → B · #195001 ·") && text.contains("B → A · #195002 ·"))
        }));

        let toolbar = render(&mut app, Vec::new());
        let opened = click_at(&mut app, text_center(&toolbar, "查找"));
        text_center(&opened, "0 / 0");
        let found = render(&mut app, vec![egui::Event::Text("e".into())]);
        text_center(&found, "1 / 3");
        let key = |key, modifiers| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        };
        let next = render(&mut app, vec![key(egui::Key::Enter, egui::Modifiers::NONE)]);
        text_center(&next, "2 / 3");
        let previous = render(
            &mut app,
            vec![key(egui::Key::Enter, egui::Modifiers::SHIFT)],
        );
        text_center(&previous, "1 / 3");
        let closed = render(
            &mut app,
            vec![key(egui::Key::Escape, egui::Modifiers::NONE)],
        );
        assert!(!closed.shapes.iter().any(
            |shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "上一个")
        ));

        let answer_pos = text_center(&closed, "#195002");
        click_at(&mut app, answer_pos);
        let next = render(&mut app, Vec::new());
        assert!(app.drawer_open);
        assert_eq!(app.selected, Some(1));
        assert_eq!(app.selected_field, None);
        assert_eq!(
            app.detail_snapshot.as_ref().unwrap().raw.as_ref().unwrap(),
            &answer
        );
        assert!(next.shapes.iter().any(
            |shape| matches!(&shape.shape, egui::Shape::Text(text) if text.galley.text() == "#195002")
        ));

        let request_pos = text_center(&next, "#195001");
        click_at(&mut app, request_pos);
        assert_eq!(app.selected, Some(0));
    }

    #[test]
    fn header_only_tcp_and_udp_keep_their_flow_and_preview_hydrated_payload() {
        for protocol in [TransportProtocol::Tcp, TransportProtocol::Udp] {
            let ctx = egui::Context::default();
            let mut payload = vec![b'x'; 180];
            payload.extend_from_slice(b"hydrated-tail");
            let frame = |reverse| match protocol {
                TransportProtocol::Tcp => tcp_payload(reverse, 100, 50, &payload),
                TransportProtocol::Udp => udp_payload(reverse, &payload),
            };
            let request = frame(false);
            let answer = frame(true);
            let header = |ticks, raw: &[u8]| Observation {
                original_len: raw.len() as u32,
                ..observation(ticks, 0, 0, raw[..160].to_vec())
            };
            let mut app = app(&ctx, vec![header(1, &request), header(2, &answer)]);
            crate::analyzer::presentation::change(&ctx, |s| {
                s.language = crate::i18n::Language::ZhCn
            });
            app.workspace_remote = true;
            app.remote_base_offset = 195_000;
            app.remote_hydration.body_omitted = vec![true, true];
            show_frame(&mut app, 0);
            let mut scan = app
                .start_flow_scan(app.detail_snapshot.as_ref().unwrap())
                .unwrap();
            scan.advance(&app.session, &app.remote_hydration.body_omitted);
            assert_eq!(scan.key.protocol, protocol);
            assert_eq!(scan.deferred, vec![1]);
            assert!(scan.evidence.is_empty());
            show_frame(&mut app, 1);
            assert_eq!(
                app.start_flow_scan(app.detail_snapshot.as_ref().unwrap())
                    .unwrap()
                    .key,
                scan.key
            );

            app.pending_open_stream_disclosure = true;
            let render = |app: &mut Analyzer| {
                ctx.run(
                    egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(560.0, 700.0))),
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default()
                            .show(ctx, |ui| app.inspector(ui))
                            .inner
                    },
                )
            };
            let contains = |out: &egui::FullOutput, needle: &str| {
                out.shapes.iter().any(|shape| {
                    matches!(
                        &shape.shape,
                        egui::Shape::Text(text) if text.galley.text().contains(needle)
                    )
                })
            };
            let loading = render(&mut app);
            assert!(contains(&loading, "当前帧仅有报文头"));
            assert!(contains(&loading, "部分覆盖"));
            assert!(contains(&loading, "#195001"));
            assert!(!contains(&loading, "hydrated-tail"));

            app.remote_hydration.insert(1, answer);
            app.detail_snapshot = None;
            app.refresh_detail_snapshot();
            let loaded = render(&mut app);
            assert!(contains(&loaded, "单帧载荷 · #195002"));
            assert!(contains(&loaded, "hydrated-tail"));
            assert!(!contains(&loaded, "当前帧仅有报文头"));
            assert_eq!(app.session.raw(1).unwrap().len(), 160);
        }
    }

    #[test]
    fn closing_inspector_releases_derived_caches_but_preserves_frame_selection() {
        let ctx = egui::Context::default();
        let mut app = app(
            &ctx,
            vec![
                observation(1, 0, 0, tcp_frame(false, 0x02, 100, 0)),
                observation(2, 0, 0, tcp_frame(true, 0x12, 900, 101)),
            ],
        );
        show_frame(&mut app, 0);
        let render = |app: &mut Analyzer| {
            let mut states = None;
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 610.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            let disclosure = ui.make_persistent_id("same-flow-disclosure");
                            let packet = ui.make_persistent_id("packet-inspector-state");
                            let pane = ui.make_persistent_id("same-flow-pane");
                            ui.data_mut(|data| data.insert_temp(disclosure, true));
                            app.inspector(ui);
                            states = Some((
                                ui.data(|data| data.get_temp::<PacketInspector>(packet)),
                                ui.data(|data| data.get_temp::<FlowPane>(pane)),
                            ));
                        });
                },
            );
            states.unwrap()
        };

        app.selected_field = Some((34, 2));
        let (packet_state, flow_state) = render(&mut app);
        assert!(packet_state
            .as_ref()
            .is_some_and(|state| state.index.is_some()));
        assert!(packet_state
            .as_ref()
            .is_some_and(|state| state.span == Some((34, 2))));
        assert!(flow_state.is_some());

        app.drawer_open = false;
        let (packet_state, flow_state) = render(&mut app);
        assert!(packet_state
            .as_ref()
            .is_some_and(|state| state.index.is_none()));
        assert!(packet_state
            .as_ref()
            .is_some_and(|state| state.frame == Some((app.session_generation, 0))));
        assert!(packet_state
            .as_ref()
            .is_some_and(|state| state.span == Some((34, 2))));
        assert!(flow_state.is_none());

        app.drawer_open = true;
        let (packet_state, _) = render(&mut app);
        assert!(packet_state
            .as_ref()
            .is_some_and(|state| state.index.is_some()));
        assert!(packet_state
            .as_ref()
            .is_some_and(|state| state.span == Some((34, 2))));
        assert_eq!(app.selected, Some(0));
    }

    #[test]
    fn follow_stream_pill_opens_stream_directly_without_nested_frame_table_and_floors_heights() {
        let ctx = egui::Context::default();
        let req = b"GET /inline-stream HTTP/1.1\r\nHost: flow.test\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\n\r\nhello";
        let f0 = tcp_payload(false, 100, 1, req);
        let f1 = tcp_payload(true, 1, 100 + req.len() as u32, resp);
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
        let mut app = app(&ctx, vec![obs(1, f0), obs(2, f1)]);
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        show_frame(&mut app, 0);
        let render = |app: &mut Analyzer, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(360.0, 610.0))),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| {
                            app.inspector(ui);
                        });
                },
            )
        };
        let initial = render(&mut app, Vec::new());
        let stream_pill = initial
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == "追踪流" => {
                    Some(Rect::from_min_size(text.pos, text.galley.size()).center())
                }
                _ => None,
            })
            .expect("追踪流 pill rendered");
        let btn = |pressed| egui::Event::PointerButton {
            pos: stream_pill,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(
            &mut app,
            vec![egui::Event::PointerMoved(stream_pill), btn(true)],
        );
        render(&mut app, vec![btn(false)]);
        let opened = render(&mut app, Vec::new());
        assert!(
            opened.shapes.iter().any(
                |s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == "UTF-8 文本")
            ),
            "1-click 追踪流 pill must open stream viewer directly"
        );
        assert!(
            !opened
                .shapes
                .iter()
                .any(|s| matches!(&s.shape, egui::Shape::Text(t) if t.galley.text() == "帧列表")),
            "redundant nested 帧列表 tab must be removed"
        );

        // Verify all dynamic stream pane height calculations return exact integer pixels.
        for avail in [123.7_f32, 333.3, 451.9, 617.4, 900.2] {
            let h1 = stream_pane_max_height(avail);
            let h2 = paged_stream_pane_max_height(avail);
            assert_eq!(
                h1,
                h1.floor(),
                "stream_pane_max_height must be integer: {h1}"
            );
            assert_eq!(
                h2,
                h2.floor(),
                "paged_stream_pane_max_height must be integer: {h2}"
            );
        }
    }

    #[test]
    fn optional_capture_metadata_does_not_move_protocol_pane_at_compact_or_common_width() {
        use protocol_analyzer_core::{
            pktap::{ProcessAttribution, ProcessIdentity},
            ObservedFrame, PacketDirection,
        };

        let ctx = egui::Context::default();
        let raw = tcp_frame(false, 0x02, 100, 0);
        let raw_next = tcp_frame(false, 0x10, 101, 1);
        let identity = ProcessIdentity {
            name: Some("capture-process".into()),
            pid: Some(42),
        };
        let mut session = Session::new_live(SourceMetadata {
            backend: "metadata layout fixture".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live_evidenced(vec![
                ObservedFrame {
                    observation: observation(1, 0, 0, raw),
                    attribution: None,
                    direction: None,
                },
                ObservedFrame {
                    observation: observation(2, 1, 0, raw_next),
                    attribution: Some(ProcessAttribution {
                        process: Some(identity.clone()),
                        effective_process: Some(identity),
                    }),
                    direction: Some(PacketDirection::Outbound),
                },
            ])
            .unwrap();
        let mut app = Analyzer::new(&eframe::CreationContext::_new_kittest(ctx.clone()));
        crate::analyzer::presentation::change(&ctx, |s| s.language = crate::i18n::Language::ZhCn);
        app.load(session, "metadata layout fixture".into());

        let heading_y = |app: &mut Analyzer, width: f32, id| {
            app.activate_frame(id);
            app.refresh_detail_snapshot();
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 610.0))),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default()
                        .frame(panel_frame())
                        .show(ctx, |ui| app.inspector(ui));
                },
            );
            output.shapes.iter().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == "协议字段" => Some(text.pos.y),
                _ => None,
            })
        };

        for width in [360.0, 780.0] {
            let no_attribution = heading_y(&mut app, width, 0).expect("protocol pane is shown");
            let attributed = heading_y(&mut app, width, 1).expect("protocol pane is shown");
            assert!(
                (no_attribution - attributed).abs() < 0.5,
                "metadata changed protocol-pane y at width {width}: {no_attribution} -> {attributed}"
            );
        }
    }
}
