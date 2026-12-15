//! A legible first view without losing the relationships behind it.
//! Both ends are already bounded by the number of on-screen cards.
use super::*;

impl TopologyGraph {
    // Edges arrive strongest first. Reserve one real link per reachable card
    // before filling the remaining slots by weight. An off-page neighbour
    // does not justify connecting a card to a different visible peer.
    pub(super) fn plan_links(&mut self, budget: usize) {
        self.primary_links.clear();
        if self.edges.len() <= budget {
            return;
        }
        let mut left = vec![false; self.left_nodes.len()];
        let mut right = vec![false; self.right_nodes.len()];
        // Pick the strongest link for *each* new endpoint, even when the
        // other end already has a main link.
        let mut slots = budget;
        for edge in &self.edges {
            let keep = !left[edge.left] || !right[edge.right];
            self.primary_links.push(keep);
            if keep {
                left[edge.left] = true;
                right[edge.right] = true;
                slots = slots.saturating_sub(1);
            }
        }
        for flag in self
            .primary_links
            .iter_mut()
            .filter(|keep| !**keep)
            .take(slots)
        {
            *flag = true;
        }
    }
    pub(super) fn prominent(&self, i: usize) -> bool {
        if self.primary_links.get(i).copied().unwrap_or(true) {
            return true;
        }
        let edge = &self.edges[i];
        edge.matched_frames > 0
            && (self.left_nodes[edge.left].selected || self.right_nodes[edge.right].selected)
    }
}

// Carry the identity of the highlighted card from the card to its lines.
// Never persist a raw row index, which can change during a live refresh.
pub(super) fn previous(ctx: &egui::Context, graph: &TopologyGraph, id: egui::Id) -> Option<Target> {
    if graph.primary_links.is_empty() {
        return None;
    }
    let prev = ctx.data(|d| d.get_temp::<egui::Id>(id))?;
    (0..graph.left_nodes.len())
        .map(Target::Left)
        .chain((0..graph.right_nodes.len()).map(Target::Right))
        .find(|t| t.focus_id(graph, id) == Some(prev))
}

pub(super) fn remember(
    ctx: &egui::Context,
    graph: &TopologyGraph,
    id: egui::Id,
    prior: Option<Target>,
    at: Option<Target>,
) {
    if graph.primary_links.is_empty() {
        return;
    }
    let keep = match at {
        Some(Target::Edge(i)) => prior.filter(|p| p.connects(i, &graph.edges[i])),
        node => node,
    };
    let key = keep.and_then(|t| t.focus_id(graph, id));
    ctx.data_mut(|d| {
        if let Some(key) = key {
            d.insert_temp(id, key)
        } else {
            d.remove::<egui::Id>(id)
        }
    });
}

// The graph only contains paired observations. An unmatched endpoint in
// this view is therefore known to have a neighbour in another page. The
// affordance offers a scoped query; it never fabricates a missing edge.
pub(super) fn outside_button(
    ui: &mut Ui,
    graph: &TopologyGraph,
    target: Target,
    card: Rect,
    interactive: bool,
    gutter: f32,
    has_edge: bool,
) -> Option<TopologyInteractiveAction> {
    if !interactive || graph.page.is_none() || gutter < 82. || has_edge {
        return None;
    }
    let node = target.node(graph)?;
    if node.frames == 0 || (graph.has_active_filter && node.matched_frames == 0) {
        return None;
    }
    let subject = Subject::at(graph, target)?;
    let on_left = matches!(target, Target::Left(_));
    let point = if on_left {
        card.right_center()
    } else {
        card.left_center()
    };
    let sign = if on_left { 1. } else { -1. };
    let xy = |x: f32, y: f32| point + vec2(x * sign, y);
    let hit = Rect::from_center_size(xy(17., 0.), vec2(32., 26.));
    let id = target.focus_id(graph, ui.id().with("outside-link"))?;
    let r = ui
        .interact(hit, id, Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    let lang = crate::i18n::current(ui.ctx());
    r.widget_info(|| {
        egui::WidgetInfo::labeled(
            egui::WidgetType::Button,
            true,
            if lang.is_en() {
                format!("View peers of {}", node.title)
            } else {
                format!("查看 {} 的通信对象", node.title)
            },
        )
    });
    let bright = r.hovered() || r.has_focus();
    let color = if bright {
        theme::ACCENT_STRONG
    } else {
        theme::MUTED
    };
    let p = ui.painter();
    if bright {
        p.rect_filled(hit, 6., theme::SELECTION);
    }
    for x in [6., 11., 16.] {
        p.circle_filled(xy(x, 0.), 1.15, color);
    }
    p.add(egui::Shape::line(
        vec![xy(21., -3.5), xy(24.5, 0.), xy(21., 3.5)],
        Stroke::new(1.35_f32, color),
    ));
    if r.on_hover_text(if lang.is_en() {
        format!("Peers of {} are outside the current list; click to inspect", node.title)
    } else {
        format!("{} 的通信对象在当前列表外，点击单独查看", node.title)
    })
    .clicked()
    {
        return Some(subject.select(Intent::Neighbours));
    }
    None
}
