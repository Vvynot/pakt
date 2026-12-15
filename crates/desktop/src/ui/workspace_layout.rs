//! Space negotiation for the live workspace. Only the window size, view
//! and explicitly opened panels choose the dock. Async counts and the first
//! results of a new filter must not move controls under the pointer.
use super::{visual_filter, MainView};
use crate::theme;
use eframe::egui::{self, Pos2, Rect};

#[derive(Clone, Copy)]
pub(super) struct Split {
    pub panel: Rect,
    pub clip: Rect,
    pub content: Rect,
    pub separator: [Pos2; 2],
    pub side: bool,
}

pub(super) struct Workspace {
    pub view: MainView,
    pub screen_height: f32,
    pub expanded: bool,
    pub indexed: bool,
    pub editing_track: bool,
}

impl Workspace {
    pub fn split(&self, bounds: Rect, progress: f32) -> Split {
        let side = match self.view {
            MainView::Topology => true,
            MainView::Packets => {
                bounds.width() >= 660.
                    && (self.screen_height < 650. || self.expanded || self.editing_track)
            }
            MainView::Diagnostics => false,
        };
        let mut panel = bounds;
        let mut clip = bounds;
        let mut content = bounds;
        let separator;
        let t = progress.clamp(0., 1.);
        if side {
            // Preserve a usable endpoint pair on the left and two searchable
            // columns on the right whenever the window is wide enough.
            let width = (bounds.width() * 0.36)
                .clamp(278., 480.)
                .min(bounds.width() * 0.45);
            let edge = bounds.right() - width * t;
            clip.min.x = edge;
            panel = Rect::from_min_size(
                egui::pos2(edge + theme::CONTROL_GAP, bounds.top()),
                egui::vec2((width - theme::CONTROL_GAP).max(0.), bounds.height()),
            );
            content.max.x = (edge - theme::CONTROL_GAP * t).max(bounds.left());
            separator = [clip.left_top(), clip.left_bottom()];
        } else {
            let h = visual_filter::drawer_height(bounds.height(), self.indexed, self.editing_track);
            panel.max.y = bounds.top() + h;
            clip.max.y = bounds.top() + h * t;
            content.min.y = clip.bottom();
            separator = [clip.left_bottom(), clip.right_bottom()];
        }
        Split {
            panel,
            clip,
            content,
            separator,
            side,
        }
    }
}

/// Keep one complete track interactive when the result pane becomes tight.
/// All other lanes stay accessible through the existing virtual scroller.
pub(super) fn tracks_height(remaining: f32, searching: bool) -> f32 {
    let normal = (remaining * 0.45).clamp(56., 200.);
    if !searching {
        return normal;
    }
    let minimum = super::timeline_ui::TRACK_ROW_HEIGHT + theme::CONTROL_HEIGHT + theme::CONTROL_GAP;
    normal.min((remaining - 290.).max(minimum))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn packet_filters_leave_a_readable_result_pane_without_crossing_its_clip() {
        for (width, height, screen, tracks, side) in [
            (1160., 428., 727., false, false),
            (1160., 280., 727., true, true),
            (714., 210., 508., true, true),
            (714., 270., 508., false, true),
        ] {
            let bounds = Rect::from_min_size(egui::pos2(12., 189.), egui::vec2(width, height));
            let layout = Workspace {
                view: MainView::Packets,
                screen_height: screen,
                expanded: tracks,
                indexed: false,
                editing_track: tracks,
            };
            let mut area = bounds.area();
            for t in [0., 0.25, 0.50, 0.75, 1.] {
                let split = layout.split(bounds, t);
                assert_eq!(split.side, side);
                assert!(split.content.area() <= area);
                area = split.content.area();
                assert!(split.content.width() >= 412. && split.content.height() >= 200.);
                assert!(!split.content.intersect(split.clip).is_positive());
                if t == 1. {
                    assert!(bounds.expand(0.1).contains_rect(split.panel));
                }
            }
        }
    }
}
