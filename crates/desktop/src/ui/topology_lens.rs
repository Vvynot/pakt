//! Reserve a paint position when the main chart is drawn. The relation canvas
//! later fills it during the same pass, below selection handles and the ruler.
//! This never changes a filter, seeks the recording, or schedules another query.
use super::*;

#[derive(Clone)]
struct Surface {
    pass: u64,
    layer: egui::LayerId,
    slot: egui::layers::ShapeIdx,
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
    let surface = Surface {
        pass: ctx.cumulative_pass_nr(),
        layer: painter.layer_id(),
        slot: painter.add(egui::Shape::Noop),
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
        slot,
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
    let painter = ctx.layer_painter(layer).with_clip_rect(clip);
    let mut bounds = rect;
    let ppp = ctx.pixels_per_point().max(0.1);
    let spark_end = super::effective_spark_end(graph);
    if let Some((first, last)) = graph.live_bounds {
        bounds.min.x = plot_ui::latest_pixel_edge(rect, range, first, ppp);
        bounds.max.x = plot_ui::latest_pixel_edge(rect, range, spark_end.unwrap_or(last), ppp);
        if !bounds.is_positive() {
            return;
        }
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
    let px_per_second = rect.width() as f64 / (range.1 - range.0);
    let width = (grid.step * px_per_second) as f32;
    if !(width > 0. && width.is_finite()) || width > rect.width() * 4.0 {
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
    shape.translate(vec2(
        super::super::pixel_edge(
            rect.left() + ((grid.start - range.0) * px_per_second) as f32,
            ppp,
        ),
        super::super::pixel_edge(rect.top(), ppp),
    ));
    let background =
        egui::Shape::rect_filled(rect, 0., theme::with_alpha(super::super::TIMELINE_BG, 210));
    painter
        .with_clip_rect(bounds.intersect(clip))
        .set(slot, egui::Shape::Vec(vec![background, shape]));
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
}
