//! Portable boundary around the native auxiliary-window presentation adapter.
#[cfg(target_os = "macos")]
#[path = "native_drawer.rs"]
mod native;

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
pub enum Status {
    Waiting,
    Animating,
    Open,
    Closed,
    Fallback(String),
    Unavailable(String),
}

pub struct Presenter {
    #[cfg(windows)]
    placement: Option<eframe::egui::Rect>,
    #[cfg(target_os = "macos")]
    inner: native::NativeDrawer,
}
impl Default for Presenter {
    fn default() -> Self {
        Self {
            #[cfg(windows)]
            placement: None,
            #[cfg(target_os = "macos")]
            inner: native::NativeDrawer::new(),
        }
    }
}
impl Presenter {
    /// Only choose the starting position. Repainting for a different frame
    /// must not snap a manually moved Inspector back to its old coordinates.
    #[cfg(windows)]
    pub fn place(
        &mut self,
        ctx: &eframe::egui::Context,
        builder: eframe::egui::ViewportBuilder,
        opening: bool,
    ) -> eframe::egui::ViewportBuilder {
        if opening {
            self.placement = ctx.input(|i| {
                let v = i.viewport();
                adjacent(v.outer_rect?, v.inner_rect?.height(), v.monitor_size?)
            });
        }
        match self.placement {
            Some(rect) => builder.with_position(rect.min).with_inner_size(rect.size()),
            None => builder,
        }
    }

    pub fn shutdown(&mut self) {
        #[cfg(target_os = "macos")]
        {
            let _ = self.inner.shutdown();
        }
    }
    pub fn title(&self) -> &str {
        #[cfg(target_os = "macos")]
        {
            self.inner.creation_title()
        }
        #[cfg(not(target_os = "macos"))]
        {
            crate::i18n::t(
                crate::theme::thread_language(),
                "Packet Inspector",
                "报文详情",
            )
        }
    }
    pub fn native_animation(&self) -> bool {
        cfg!(target_os = "macos")
    }
    pub fn update(&mut self, frame: &eframe::Frame, open: bool, content_ready: bool) -> Status {
        #[cfg(target_os = "macos")]
        {
            match self.inner.update(frame, open, content_ready) {
                native::DrawerStatus::Waiting => Status::Waiting,
                native::DrawerStatus::Animating => Status::Animating,
                native::DrawerStatus::Open => Status::Open,
                native::DrawerStatus::Closed => Status::Closed,
                native::DrawerStatus::Fallback(e) => Status::Fallback(e),
                native::DrawerStatus::Unavailable(e) => Status::Unavailable(e),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (frame, content_ready);
            if open {
                Status::Open
            } else {
                Status::Closed
            }
        }
    }
}

/// egui reports physical-desktop origins in points but only reports the size
/// of the current monitor. Leave positioning to the OS for other origins.
#[cfg(any(windows, test))]
fn adjacent(
    parent: eframe::egui::Rect,
    inner_height: f32,
    monitor: eframe::egui::Vec2,
) -> Option<eframe::egui::Rect> {
    use eframe::egui::{pos2, vec2, Rect};
    if !parent.is_positive()
        || !parent.is_finite()
        || !monitor.is_finite()
        || !inner_height.is_finite()
        || inner_height < 320.0
        || parent.left() < 0.0
        || parent.top() < 0.0
        || parent.right() > monitor.x
        || parent.bottom() > monitor.y
    {
        return None;
    }
    let gap = 8.0;
    let right = monitor.x - parent.right() - 2.0 * gap;
    let left = parent.left() - 2.0 * gap;
    let (x, width) = if right >= 340.0 {
        (parent.right() + gap, right.min(480.0))
    } else if left >= 340.0 {
        let width = left.min(480.0);
        (parent.left() - gap - width, width)
    } else {
        // A narrow laptop still needs clickable packet rows on the left.
        // Overlap only the trailing end of the parent if we can fit.
        let width = (parent.width() * 0.38).clamp(340.0, 440.0);
        let x = monitor.x - width - gap;
        if x < parent.left() + 250.0 {
            return None;
        }
        (x, width)
    };
    Some(Rect::from_min_size(
        pos2(x, parent.top()),
        vec2(width, inner_height),
    ))
}

#[test]
fn adjacent_inspector_leaves_the_packet_list_reachable() {
    use eframe::egui::{pos2, vec2, Rect};
    let main = Rect::from_min_size(pos2(4.0, 30.0), vec2(1120.0, 760.0));
    let roomy = adjacent(main, 720.0, vec2(1920.0, 1080.0)).unwrap();
    assert_eq!(roomy.top(), main.top());
    assert_eq!(roomy.left(), main.right() + 8.0);
    let compact = adjacent(main, 720.0, vec2(1366.0, 900.0)).unwrap();
    assert!(compact.left() > main.center().x && compact.right() < 1366.0);
    let shifted = main.translate(vec2(560.0, 0.0));
    let left = adjacent(shifted, 720.0, vec2(1720.0, 900.0)).unwrap();
    assert_eq!(left.right(), shifted.left() - 8.0);
    assert!(adjacent(shifted, 720.0, vec2(1250.0, 900.0)).is_none());
    assert!(adjacent(
        main.translate(vec2(-50.0, 0.0)),
        720.0,
        vec2(1920.0, 1080.0)
    )
    .is_none());
}
