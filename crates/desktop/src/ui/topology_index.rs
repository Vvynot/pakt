//! Convert a bounded result into the same interactive canvas used for a small
//! recording. Raw packet data never travels with this model.
use super::*;
use protocol_analyzer_paged_history::topology::{
    Count, Mode as TopologyMode, Node, Rank, Summary, MAX_CHILDREN,
};

#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub(in super::super) struct PageOptions {
    pub rank: Rank,
    pub mode: TopologyMode,
    pub page: usize,
    pub search: String,
    pub related_only: bool,
}

const REQUEST_KEY: &str = "map-index-navigation";

// These controls are the same for an in-memory file and an indexed history.
// Keep at most one navigation state per source, including after reconnects.
pub(in super::super) fn activate(ctx: &egui::Context, options: &PageOptions) {
    // The analyzer owns the page. egui only lends it to the controls for
    // the current draw, including when remote and local generations match.
    ctx.data_mut(|d| d.insert_temp(egui::Id::new(REQUEST_KEY), options.clone()));
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in super::super) struct Layout {
    pub cards: [usize; 2],
    pub rank: Rank,
    pub mode: TopologyMode,
    pub limit: usize,
}
impl Layout {
    pub(in super::super) fn adaptive(rect: Rect, rank: Rank) -> Self {
        Self::adaptive_with_mode(rect, rank, TopologyMode::Application)
    }

    pub(in super::super) fn adaptive_for(rect: Rect, opt: &PageOptions) -> Self {
        Self::adaptive_with_mode(rect, opt.rank, opt.mode)
    }

    pub(in super::super) fn adaptive_with_mode(
        rect: Rect,
        rank: Rank,
        mode: TopologyMode,
    ) -> Self {
        let rows = ((rect.height() - 60.) / ROW_HEIGHT).floor().clamp(3., 24.) as usize;
        Self {
            cards: [rows; 2],
            rank,
            mode,
            limit: (rows * 4).clamp(24, 80),
        }
    }
}

pub(in super::super) fn preserve_positions(next: &mut TopologyGraph, previous: &TopologyGraph) {
    if next.display_mode != previous.display_mode {
        return;
    }
    // Move only the presentation indices. Edges stay attached to their
    // original keys and the sample frame, direction and time bins stay paired.
    let reorder = |nodes: &mut Vec<TopologyNode>, old: &[TopologyNode]| {
        let count = nodes.len();
        let mut positions = vec![usize::MAX; count];
        let mut used = vec![false; count];
        for (i, node) in nodes.iter().enumerate() {
            if let Some(pos) = old
                .iter()
                .take(count)
                .position(|n| n.key == node.key && n.is_process == node.is_process)
            {
                positions[i] = pos;
                used[pos] = true;
            }
        }
        let mut vacant = (0..count).filter(|&pos| !used[pos]);
        for pos in positions.iter_mut().filter(|p| **p == usize::MAX) {
            *pos = vacant.next().unwrap();
        }
        let mut order: Vec<_> = positions
            .iter()
            .copied()
            .zip(std::mem::take(nodes))
            .collect();
        order.sort_unstable_by_key(|v| v.0);
        *nodes = order.into_iter().map(|v| v.1).collect();
        positions
    };
    let left = reorder(&mut next.left_nodes, &previous.left_nodes);
    let right = reorder(&mut next.right_nodes, &previous.right_nodes);
    for edge in &mut next.edges {
        edge.left = left[edge.left];
        edge.right = right[edge.right];
    }
}

pub(in super::super) fn options(ctx: &egui::Context) -> PageOptions {
    ctx.data(|data| data.get_temp(egui::Id::new(REQUEST_KEY)))
        .unwrap_or_default()
}
fn update(ctx: &egui::Context, change: impl FnOnce(&mut PageOptions)) {
    let mut opt = options(ctx);
    change(&mut opt);
    ctx.data_mut(|data| data.insert_temp(egui::Id::new(REQUEST_KEY), opt));
    ctx.request_repaint();
}

fn mode_items(lang: crate::i18n::Language) -> [(TopologyMode, &'static str, &'static str); 3] {
    [
        (
            TopologyMode::Application,
            crate::i18n::t(lang, "By App", "按应用"),
            crate::i18n::t(lang, "Group by process and application", "按进程与应用分组"),
        ),
        (
            TopologyMode::Ip,
            crate::i18n::t(lang, "By IP", "按 IP"),
            crate::i18n::t(lang, "Group by local and peer IP", "按本端与对端 IP 分组"),
        ),
        (
            TopologyMode::Port,
            crate::i18n::t(lang, "By Port", "按端口"),
            crate::i18n::t(lang, "Group by transport port", "按传输层端口分组"),
        ),
    ]
}

fn rank_items(lang: crate::i18n::Language) -> [(Rank, &'static str); 4] {
    [
        (Rank::Bytes, crate::i18n::t(lang, "Bytes", "流量")),
        (Rank::Packets, crate::i18n::t(lang, "Packets", "报文数")),
        (Rank::Pairs, crate::i18n::t(lang, "Pairs", "端点对数")),
        (Rank::Name, crate::i18n::t(lang, "Name", "名称")),
    ]
}

pub(super) fn reset_stale_related_only(ctx: &egui::Context, has_active_filter: bool) {
    if !has_active_filter && options(ctx).related_only {
        update(ctx, |opt| opt.related_only = false);
    }
}

pub(super) fn show_mode_segments(ui: &mut Ui, width: f32) {
    let lang = crate::i18n::current(ui.ctx());
    let items = mode_items(lang);
    let current = options(ui.ctx()).mode;
    let segments = theme::controls::Segments::compact(ui, width, items.len());
    for (index, (mode, label, tip)) in items.into_iter().enumerate() {
        let response = segments
            .item(ui, index, label, current == mode)
            .on_hover_text(tip);
        if response.clicked() && current != mode {
            update(ui.ctx(), |opt| {
                opt.mode = mode;
                opt.page = 0;
            });
        }
    }
}

pub(super) fn show_rank_segments(ui: &mut Ui, width: f32) {
    let lang = crate::i18n::current(ui.ctx());
    let items = rank_items(lang);
    let current = options(ui.ctx()).rank;
    let segments = theme::controls::Segments::compact(ui, width, items.len());
    for (index, (rank, label)) in items.into_iter().enumerate() {
        if segments
            .item(ui, index, label, current == rank)
            .clicked()
            && current != rank
        {
            update(ui.ctx(), |opt| {
                opt.rank = rank;
                opt.page = 0;
            });
        }
    }
}

pub(super) fn show_related_only_toggle(ui: &mut Ui) {
    let lang = crate::i18n::current(ui.ctx());
    let mut related = options(ui.ctx()).related_only;
    if ui
        .checkbox(&mut related, crate::i18n::t(lang, "Related Only", "只看相关"))
        .on_hover_text(crate::i18n::t(
            lang,
            "Keep filters and switch between all traffic and matched traffic only",
            "保留筛选条件，切换全部通信和匹配的通信",
        ))
        .changed()
    {
        update(ui.ctx(), |opt| {
            opt.related_only = related;
            opt.page = 0;
        });
    }
}

pub(super) fn pagination(ui: &mut Ui, graph: &TopologyGraph, query: &str) {
    let Some(ref page) = graph.page else { return };
    let lang = crate::i18n::current(ui.ctx());
    let request = options(ui.ctx());
    if request.search != query {
        update(ui.ctx(), |o| {
            o.page = 0;
            o.search = query.chars().take(64).collect();
        });
    }
    if page.pages > 1 || page.number > 0 {
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    page.number > 0,
                    theme::compact_button(crate::i18n::t(lang, "Prev", "上一页")),
                )
                .clicked()
            {
                update(ui.ctx(), |o| o.page = page.number.saturating_sub(1));
            }
            ui.label(format!(
                "{} / {}",
                (page.number + 1).min(page.pages.max(1)),
                page.pages.max(1)
            ));
            if ui
                .add_enabled(
                    page.number + 1 < page.pages,
                    theme::compact_button(crate::i18n::t(lang, "Next", "下一页")),
                )
                .clicked()
            {
                update(ui.ctx(), |o| o.page = page.number + 1);
            }
        });
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Page {
    pub number: usize,
    pub pages: usize,
    pub left_overflow: usize,
    pub search: String,
}

fn traffic(count: &Count) -> Traffic {
    Traffic {
        frames: count.frames,
        bytes: count.bytes,
        matched_frames: count.hits,
        matched_bytes: count.hit_bytes,
        errors: 0,
        warnings: count.truncated,
    }
}
fn row(info: Node, selected: &HashSet<String>) -> TopologyNode {
    let mut node = TopologyNode::new(
        &info.label,
        info.application,
        None,
        selected.contains(&info.label),
        info.buckets.len(),
        traffic(&info.count),
    );
    node.sample_frame = info.count.example.saturating_sub(1) as usize;
    if !info.application {
        if let Some((a, b)) = info.label.split_once(" ↔ ") {
            node.title = a.to_owned();
            node.subtitle = Some(format!("↔ {b}"));
        }
    }
    node.observed_pairs = info.pairs;
    for (index, bin) in info.buckets.into_iter().enumerate() {
        let usize_series = |s: [u64; 7]| s.map(|n| usize::try_from(n).unwrap_or(usize::MAX));
        node.spark_total[index] = usize_series(bin.packets);
        node.spark_bytes[index] = usize_series(bin.bytes);
        node.spark_matched[index] = usize_series(bin.hits);
        node.spark_matched_bytes[index] = usize_series(bin.hit_bytes);
    }
    node
}

impl TopologyGraph {
    pub(in super::super) fn set_search(&mut self, search: String) {
        if let Some(page) = self.page.as_mut() {
            page.search = search;
        }
    }
    pub(in super::super) fn from_index(
        result: Summary,
        grid: plot_ui::StableGrid,
        page: usize,
        selection: (HashSet<String>, HashSet<String>, Vec<String>),
        filtered: bool,
    ) -> Self {
        let (apps, hosts, protocols) = selection;
        let [left, right] = result.sides;
        let mut graph = Self {
            page: Some(Page {
                number: page,
                search: String::new(),
                pages: left
                    .matching_more
                    .max(right.matching_more)
                    .div_ceil(MAX_CHILDREN),
                left_overflow: left.more.len(),
            }),
            omitted_left: left.total.saturating_sub(left.visible.len()),
            omitted_right: right.total.saturating_sub(right.visible.len()),
            total_frames: result.frames,
            matched_frames_total: result.hits,
            unknown_direction: result.unknown_direction,
            unpaired: result.unpaired,
            available_protocols: result.protocols,
            active_protocols: protocols,
            has_active_filter: filtered,
            spark_grid: Some(grid),
            ..Default::default()
        };
        graph.available_protocols.sort_by_key(|name| {
            PROTOCOL_ORDER
                .iter()
                .position(|&p| p == name)
                .unwrap_or(PROTOCOL_ORDER.len())
        });
        graph.left_nodes = left
            .visible
            .into_iter()
            .map(|n| {
                let selected = if n.application { &apps } else { &hosts };
                row(n, selected)
            })
            .collect();
        graph.right_nodes = right.visible.into_iter().map(|n| row(n, &hosts)).collect();
        for (is_right, more) in [(false, left.more), (true, right.more)] {
            for node in more {
                graph.overflow_nodes.push(OverflowNode {
                    kind: if is_right {
                        OverflowNodeKind::RemoteHost
                    } else if node.application {
                        OverflowNodeKind::Process
                    } else {
                        OverflowNodeKind::LocalHost
                    },
                    label: node.label.clone(),
                    key: node.label,
                    secondary_label: None,
                    matched_frames: node.count.hits,
                    total_frames: node.count.frames,
                    bytes: node.count.bytes,
                    sample_frame: node.count.example.saturating_sub(1) as usize,
                });
            }
        }
        let line_limit = (graph.left_nodes.len() + graph.right_nodes.len())
            .saturating_mul(2)
            .clamp(24, 80);
        for edge in result.links {
            let (Some(a), Some(b)) = (
                graph.left_nodes.get(edge.left),
                graph.right_nodes.get(edge.right),
            ) else {
                continue;
            };

            let dominant_proto = edge
                .protocols
                .into_iter()
                .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
                .map_or_else(String::new, |p| p.0);
            graph.edge_activity.push(edge.active_bins);
            graph
                .edge_splits
                .push((edge.forward, edge.forward_bytes, edge.unknown_direction));
            graph.edges.push(TopologyEdge {
                left: edge.left,
                right: edge.right,
                frames: edge.count.frames,
                bytes: edge.count.bytes,
                matched_frames: edge.count.hits,
                matched_bytes: edge.count.hit_bytes,
                dominant_proto,
                avg_rtt_ms: None,
                errors: 0,
                warnings: edge.count.truncated,
                sample_frame: edge.count.example.saturating_sub(1) as usize,
                filter_process: a.is_process.then(|| a.key.clone()),
                filter_remote_ip: b.key.clone(),
            });
        }
        graph.plan_links(line_limit);
        graph
    }
}
