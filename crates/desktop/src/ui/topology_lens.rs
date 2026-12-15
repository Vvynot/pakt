//! Reserve a paint position when the main chart is drawn. The relation canvas
//! later fills it during the same pass, below selection handles and the ruler.
//! This never changes a filter, seeks the recording, or schedules another query.
use super::*;

#[derive(Clone)]
struct Surface {
    pass: u64,
    layer: egui::LayerId,
    veil_slot: egui::layers::ShapeIdx,
    curve_slot: egui::layers::ShapeIdx,
    rect: Rect,
    clip: Rect,
    range: (f64, f64),
}

fn key(ctx: &egui::Context) -> egui::Id {
    egui::Id::new(("workbench-node-lens", ctx.viewport_id()))
}

pub(in super::super) fn chart_rect(ctx: &egui::Context) -> Option<Rect> {
    let id = key(ctx);
    ctx.data(|d| d.get_temp::<Surface>(id)).map(|s| s.clip)
}
pub(in super::super) fn reserve(painter: &Painter, rect: Rect, range: (f64, f64)) {
    let ctx = painter.ctx();
    let veil_slot = painter.add(egui::Shape::Noop);
    let curve_slot = painter.add(egui::Shape::Noop);
    let surface = Surface {
        pass: ctx.cumulative_pass_nr(),
        layer: painter.layer_id(),
        veil_slot,
        curve_slot,
        rect,
        clip: painter.clip_rect().intersect(rect),
        range,
    };
    let id = key(ctx);
    ctx.data_mut(|d| d.insert_temp(id, surface));
}

pub(super) fn paint(ctx: &egui::Context, graph: &TopologyGraph, node: &TopologyNode, bytes: bool) {
    let id = key(ctx);
    let Some(surface) = ctx.data(|d| d.get_temp::<Surface>(id)) else {
        return;
    };
    let Some(grid) = graph.spark_grid else { return };
    let Surface {
        pass,
        layer,
        veil_slot,
        curve_slot,
        clip,
        rect,
        range,
    } = surface;
    if ctx.cumulative_pass_nr() != pass
        || !clip.is_positive()
        || graph.view_range != Some(range)
        || grid.step <= 0.
        || range.1 <= range.0
    {
        return;
    }
    let bins = match (bytes, graph.has_active_filter && node.matched_frames > 0) {
        (true, true) => &node.spark_matched_bytes,
        (true, false) => &node.spark_bytes,
        (false, true) => &node.spark_matched,
        (false, false) => &node.spark_total,
    };
    if bins.len() != grid.bins || bins.is_empty() {
        return;
    }
    let span = plot_ui::chart_span(range);
    let width = (grid.step / span) as f32 * rect.width();
    if !(width > 0. && width.is_finite()) || width > rect.width() * 4.0 {
        return;
    }
    let painter = ctx.layer_painter(layer).with_clip_rect(clip);
    let background =
        egui::Shape::rect_filled(rect, 0., theme::with_alpha(super::super::TIMELINE_BG, 210));
    painter.set(veil_slot, background);

    let mut bounds = rect;
    let ppp = ctx.pixels_per_point().max(0.1);
    let spark_end = super::effective_spark_end(graph);
    if let Some((first, last)) = graph.live_bounds {
        let left = plot_ui::latest_pixel_edge(rect, range, first, ppp);
        let right = plot_ui::latest_pixel_edge(rect, range, spark_end.unwrap_or(last), ppp);
        bounds.min.x = left.min(right);
        bounds.max.x = right;
    }
    let curve_clip = bounds.intersect(clip);
    if !curve_clip.is_positive() {
        return;
    }
    let tail_seconds = spark_end.and_then(|end| plot_ui::partial_tail_bin(grid, end));
    let mut shape = plot_ui::metric_shape_with_tail(
        bins,
        plot_ui::protocol_order(bins),
        width,
        rect.height(),
        ppp,
        graph.spark_style,
        grid.step,
        bytes,
        tail_seconds,
    );
    let x = rect.left() + ((grid.start - range.0) / span) as f32 * rect.width();
    shape.translate(vec2(
        super::super::pixel_edge(x, ppp),
        super::super::pixel_edge(rect.top(), ppp),
    ));
    painter.with_clip_rect(curve_clip).set(curve_slot, shape);
}

/// A time crosshair only activates a link whose own matching packets were
/// observed in that bin. Two busy nodes do not imply a busy edge.
pub(super) fn bin(graph: &TopologyGraph, frac: Option<f32>) -> Option<usize> {
    let f = frac.filter(|v| v.is_finite() && (0.0..=1.0).contains(v))?;
    let (lo, hi) = graph.view_range?;
    let grid = graph.spark_grid?;
    let t = (lo + (hi - lo) * f as f64).min(hi.next_down());
    if graph.live_bounds.is_some_and(|(a, b)| t < a || t > b) {
        return None;
    }
    grid.bin_index(t)
}
pub(super) fn has(words: &[u64], bin: usize) -> bool {
    words
        .get(bin / 64)
        .is_some_and(|word| (word & (1u64 << (bin % 64))) != 0)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn relationship_activity_does_not_leak_across_bins_or_future_space() {
        let mut g = TopologyGraph {
            view_range: Some((0., 100.)),
            spark_grid: Some(plot_ui::StableGrid {
                start: 0.,
                step: 1.,
                bins: 100,
            }),
            ..Default::default()
        };
        let bits = [1_u64 << 63, 1_u64];
        assert!(has(&bits, 63) && has(&bits, 64));
        assert!(!has(&bits, 65) && !has(&bits, 162));
        assert_eq!(bin(&g, Some(1.)), Some(99));
        g.live_bounds = Some((5., 80.));
        assert_eq!(bin(&g, Some(0.9)), None);
        assert_eq!(bin(&g, Some(0.5)), Some(50));
    }

    #[test]
    fn veil_covers_full_timeline_rect_while_curve_clips_at_spark_end() {
        let ctx = egui::Context::default();
        let rect = Rect::from_min_size(Pos2::new(20.0, 10.0), vec2(400.0, 80.0));
        let range = (0.0, 10.0);
        let graph = TopologyGraph {
            view_range: Some(range),
            spark_grid: Some(plot_ui::StableGrid {
                start: 0.0,
                step: 1.0,
                bins: 10,
            }),
            live_bounds: Some((0.0, 9.5)),
            spark_data_end: Some(8.0),
            ..Default::default()
        };
        let node = TopologyNode {
            key: "curl".into(),
            title: "curl".into(),
            subtitle: None,
            is_process: true,
            is_unattributed: false,
            observed_pairs: None,
            spark_total: vec![[3, 0, 0, 0, 0, 0, 0]; 10],
            spark_matched: vec![[0; 7]; 10],
            spark_bytes: vec![[300, 0, 0, 0, 0, 0, 0]; 10],
            spark_matched_bytes: vec![[0; 7]; 10],
            frames: 30,
            bytes: 3000,
            matched_frames: 0,
            matched_bytes: 0,
            selected: false,
            errors: 0,
            warnings: 0,
            sample_frame: 0,
        };
        let output = ctx.run(
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(500.0, 140.0))),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let painter = ui.painter().with_clip_rect(rect);
                    reserve(&painter, rect, range);
                    paint(ctx, &graph, &node, false);
                });
            },
        );
        let veil_fill = theme::with_alpha(crate::analyzer::TIMELINE_BG, 210);
        let veil = output
            .shapes
            .iter()
            .find(|s| matches!(&s.shape, egui::Shape::Rect(r) if r.fill == veil_fill))
            .expect("veil rect must be painted");
        assert_eq!(veil.clip_rect, rect);

        let ppp = ctx.pixels_per_point().max(0.1);
        let expected_curve_right = plot_ui::latest_pixel_edge(rect, range, 8.0, ppp);
        assert!(expected_curve_right < rect.right());
        let expected_curve_clip = Rect::from_min_max(
            Pos2::new(plot_ui::latest_pixel_edge(rect, range, 0.0, ppp), rect.top()),
            Pos2::new(expected_curve_right, rect.bottom()),
        );
        let curve = output
            .shapes
            .iter()
            .find(|s| {
                s.clip_rect == expected_curve_clip
                    && matches!(&s.shape, egui::Shape::Mesh(_) | egui::Shape::Vec(_))
            })
            .expect("curve mesh must be painted in curve_slot clipped at spark_data_end");
        assert_eq!(curve.clip_rect.max.x, expected_curve_right);
    }
}
