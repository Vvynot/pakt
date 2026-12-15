//! Toolbar regressions must measure the painted frames, not only label centers.
use super::*;

fn app_window() -> (egui::Context, Analyzer) {
    let ctx = egui::Context::default();
    let mut style = (*ctx.style()).clone();
    theme::configure(&mut style);
    crate::platform::configure_fonts(
        &eframe::CreationContext::_new_kittest(ctx.clone()),
        &mut style,
    );
    theme::install_numeric_font(&ctx);
    ctx.set_style(style);
    let mut app = test_app();
    app.load_file(source::sample(), PathBuf::from("500k.pcap"));
    app.capture.interface = "en0".into();
    app.selection = None;
    app.timeline_tracks_expanded = false;
    (ctx, app)
}

fn render(
    ctx: &egui::Context,
    app: &mut Analyzer,
    width: f32,
    pixels: f32,
    events: Vec<egui::Event>,
) -> egui::FullOutput {
    let mut input = egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 680.0))),
        events,
        ..Default::default()
    };
    input
        .viewports
        .get_mut(&egui::ViewportId::ROOT)
        .unwrap()
        .native_pixels_per_point = Some(pixels);
    ctx.run(input, |ctx| {
        app.workspace_header(ctx, false);
        app.show_workbench_timeline(ctx);
        app.show_workspace_navigation(ctx);
    })
}

fn label(output: &egui::FullOutput, prefix: &str) -> Rect {
    output
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text().starts_with(prefix) => {
                let box_ = t.galley.rect.translate(t.pos.to_vec2());
                (!t.galley.elided && s.clip_rect.expand(0.75).contains_rect(box_)).then_some(box_)
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing or clipped control: {prefix}"))
}

fn frame(output: &egui::FullOutput, prefix: &str) -> Rect {
    let bounds = label(output, prefix);
    output
        .shapes
        .iter()
        .filter_map(|s| match &s.shape {
            egui::Shape::Rect(r)
                if r.fill != Color32::TRANSPARENT
                    && r.rect.expand(0.5).contains_rect(bounds)
                    && s.clip_rect.expand(0.75).contains_rect(r.rect)
                    && r.rect.width() < 200. =>
            {
                Some(r.rect)
            }
            _ => None,
        })
        .min_by(|a, b| a.area().total_cmp(&b.area()))
        .unwrap_or_else(|| panic!("no visible control behind {prefix} at {bounds:?}"))
}

#[test]
fn chrome_active_source_and_timeline_actions_have_equal_edges_and_full_hit_areas() {
    for (width, pixels) in [(960. / 1.3, 2.6), (1120., 1.), (1140., 1.75), (1440., 2.)] {
        let (ctx, mut app) = app_window();
        let paint = |app: &mut Analyzer, events| render(&ctx, app, width, pixels, events);
        let _ = paint(&mut app, vec![]);
        let output = paint(&mut app, vec![]);
        let rate = frame(&output, "包/秒");
        let replay = frame(&output, "回放");
        let track = frame(&output, "多轨");
        let source = frame(&output, "本机");
        let button = frame(&output, "开始采集");
        let tolerance = 1. / pixels + 0.1;
        for (name, rect, reference) in [
            ("多轨", track, rate),
            ("回放", replay, rate),
            ("本机", source, button),
        ] {
            assert!(
                (rect.height() - theme::CONTROL_HEIGHT).abs() <= tolerance
                    && (rect.top() - reference.top()).abs() <= tolerance
                    && (rect.bottom() - reference.bottom()).abs() <= tolerance,
                "at {width} pt {name}: {rect:?}, peer {reference:?}"
            );
        }
        for (pressed, delta) in [(true, 1.), (false, 1.)] {
            let pt = egui::pos2(track.center().x, track.bottom() - delta);
            let _ = paint(
                &mut app,
                timeline_pointer(pt, egui::PointerButton::Primary, pressed),
            );
        }
        assert!(
            app.timeline_tracks_expanded,
            "bottom of track disclosure is not clickable"
        );
        let expanded = paint(&mut app, vec![]);
        let open = frame(&expanded, "收起多轨");
        assert!(
            (open.right() - track.right()).abs() <= tolerance
                && (open.height() - rate.height()).abs() <= tolerance
        );
    }
}

/// A live count, a metric change, and editing the scale should never move
/// the replay button. A small screen can lose passive metadata first.
#[test]
fn chrome_keeps_navigation_stationary_while_the_scale_changes() {
    for (width, pixels) in [(600., 2.6), (960. / 1.3, 1.3), (1000., 1.), (1140., 1.75)] {
        let (ctx, mut app) = app_window();
        let mut anchor = None;
        for (span, edit, metric) in [
            (0.001, false, false),
            (30., false, true),
            (18000., true, true),
            (360000., false, false),
        ] {
            app.view = (0., span);
            app.view_span_draft = edit.then(|| "12.5s".to_owned());
            timeline_ui::set_timeline_metric(
                &ctx,
                if metric {
                    timeline_ui::TimelineMetric::BytesPerSecond
                } else {
                    timeline_ui::TimelineMetric::PacketsPerSecond
                },
            );
            let _ = render(&ctx, &mut app, width, pixels, vec![]);
            let output = render(&ctx, &mut app, width, pixels, vec![]);
            let replay = frame(&output, "回放");
            let unit = frame(&output, if metric { "字节/秒" } else { "包/秒" });
            let previous = *anchor.get_or_insert(replay);
            assert!(
                (unit.center().y - replay.center().y).abs() < 1.1
                    && (replay.left() - previous.left()).abs() < 1.1,
                "jitter or forced wrap at {width}: unit {unit:?} {previous:?} → {replay:?}"
            );
            let minus = label(&output, "−");
            let plus = label(&output, "+");
            let tracks = frame(&output, "多轨");
            assert!(
                unit.right() < minus.left()
                    && minus.right() < plus.left()
                    && plus.right() < replay.left()
                    && replay.right() < tracks.left()
            );
            for wanted in ["−", "+"] {
                let family = output
                    .shapes
                    .iter()
                    .find_map(|s| match &s.shape {
                        egui::Shape::Text(t) if t.galley.text() == wanted => {
                            Some(t.galley.job.sections[0].format.font_id.family.clone())
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| panic!("missing step button {wanted}"));
                assert_eq!(
                    family,
                    egui::FontFamily::Monospace,
                    "step button {wanted} must use uniform-stroke monospace glyph"
                );
            }
        }
    }
}

/// Opening a file over a populated workbench doesn't move the timeline.
/// Cancel must also win against a completed, queued file-open reply.
#[test]
fn cancel_open_keeps_the_current_view_and_ignores_a_queued_success() {
    let (ctx, mut app) = app_window();
    let paint = |app: &mut Analyzer, events| render(&ctx, app, 960. / 1.3, 2.6, events);
    let _ = paint(&mut app, vec![]);
    let normal = paint(&mut app, vec![]);
    let before = label(&normal, "包/秒");
    let (tx, rx) = std::sync::mpsc::channel();
    app.open_rx = Some(rx);
    app.opening = open_activity::Opening::new("some-long-name.pcap".repeat(32));
    let _ = paint(&mut app, vec![]);
    let current = paint(&mut app, vec![]);
    assert_eq!(before, label(&current, "包/秒"));
    let target = label(&current, "取消").center();
    for down in [true, false] {
        let _ = paint(
            &mut app,
            timeline_pointer(target, egui::PointerButton::Primary, down),
        );
    }
    assert!(app.opening.progress.is_cancelled());
    let generation = app.session_generation;
    let original = (app.view, app.selection, app.selected);
    tx.send((
        generation,
        PathBuf::from("other.pcap"),
        OpenKind::Capture,
        Ok(OpenedData::Capture(Box::new(source::sample()))),
    ))
    .unwrap();
    app.poll_open(&ctx);
    assert!(app.open_rx.is_none() && app.open_issue.is_none());
    assert_eq!(app.status, "已取消打开文件");
    assert_eq!(app.session_generation, generation);
    assert_eq!((app.view, app.selection, app.selected), original);
    assert!(matches!(&app.viewed_source, ViewedSource::File(p) if p.ends_with("500k.pcap")));
}

#[test]
fn opening_a_long_name_from_welcome_keeps_a_clickable_cancel() {
    for (width, scale) in [(264., 1.), (360., 1.75), (1024., 2.6)] {
        let (ctx, _) = app_window();
        let mut app = test_app();
        let (_tx, rx) = std::sync::mpsc::channel();
        app.open_rx = Some(rx);
        app.opening = open_activity::Opening::new("一份稍长的抓包文件.pcapng".repeat(25));
        let paint = |app: &mut Analyzer, events| {
            let mut input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(width, 480.))),
                events,
                ..Default::default()
            };
            input
                .viewports
                .get_mut(&egui::ViewportId::ROOT)
                .unwrap()
                .native_pixels_per_point = Some(scale);
            ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| app.welcome(ui));
            })
        };
        let _ = paint(&mut app, vec![]);
        let current = paint(&mut app, vec![]);
        let cancel = label(&current, "取消");
        let activity = label(&current, "正在打开录制");
        assert!(cancel.left() > activity.right() && cancel.right() < width);
        assert!((cancel.center().y - activity.center().y).abs() < 1.1);
        for down in [true, false] {
            let _ = paint(
                &mut app,
                timeline_pointer(cancel.center(), egui::PointerButton::Primary, down),
            );
        }
        assert!(app.opening.progress.is_cancelled());
    }
}
