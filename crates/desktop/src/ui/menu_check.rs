//! Compiled only for the isolated menu exercise. Each pass runs in an
//! actual native viewer with a different process and a fresh renderer.
use super::*;
pub(super) fn step(app: &mut Analyzer, ctx: &egui::Context) -> bool {
    let Some(c) = app.capture.companion.as_ref() else {
        return false;
    };
    if c.session() != Some("lab-foreground")
        || std::env::var_os("PROTOCOL_ANALYZER_QA_RESIDENT_DIR").is_none()
    {
        return false;
    }
    let Some(v) = &app.viewport_provider else {
        return true;
    };
    let key = egui::Id::new("menu-exercise-state");
    let stage = ctx.data(|d| d.get_temp::<u8>(key)).unwrap_or(0);
    if stage == 3 {
        let Some(profile) = std::env::var_os("PROTOCOL_ANALYZER_QA_VIEW") else {
            return true;
        };
        if app.capture.companion.as_ref().unwrap().markers().len() < 2 {
            return true;
        }
        let readout = egui::Id::new("qa-display-counters");
        let (pass, last) = ctx.data_mut(|d| {
            let (pass, last) = d.get_temp::<(u32, u64)>(readout).unwrap_or_default();
            d.insert_temp(readout, (pass + 1, v.through_id));
            (pass, last)
        });
        // A renderer readback allocates its own full-resolution render target,
        // buffer and RGBA image. Keep those out of normal resource trials.
        if std::env::var_os("PROTOCOL_ANALYZER_QA_SCREENSHOT").is_some() {
            if let Some((frames, bytes)) = v.check_lane(&app.track_scope) {
                let id = egui::Id::new("rejoined-lane-screenshot");
                if let Some(image) = ctx.input(|i| {
                    i.events.iter().find_map(|e| match e {
                        egui::Event::Screenshot { image, .. } => Some(image.clone()),
                        _ => None,
                    })
                }) {
                    let mut ppm =
                        format!("P6\n{} {}\n255\n", image.width(), image.height()).into_bytes();
                    ppm.reserve(image.pixels.len() * 3);
                    for pixel in &image.pixels {
                        ppm.extend_from_slice(&pixel.to_array()[..3]);
                    }
                    let output = std::path::PathBuf::from(
                        std::env::var_os("PROTOCOL_ANALYZER_QA_RESIDENT_DIR").unwrap(),
                    )
                    .join("restored.ppm");
                    if let Ok(mut out) = std::fs::File::create_new(output) {
                        use std::io::Write;
                        out.write_all(&ppm).unwrap();
                        eprintln!(
                            "MENU_LANE restored={} bytes={} head={} inspector={}",
                            frames, bytes, v.through_id, app.drawer_open
                        );
                    }
                } else if pass > 1
                    && v.overview.is_some()
                    && v.idle()
                    && !ctx.data(|d| d.get_temp::<bool>(id)).unwrap_or(false)
                    && frames > 0
                {
                    ctx.data_mut(|d| d.insert_temp(id, true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
                    ctx.request_repaint();
                }
            }
        }
        if pass == 0
            || last / 50000 != v.through_id / 50000
            || v.through_id > last && !v.is_appending()
        {
            let size = ctx
                .input(|i| i.viewport().inner_rect)
                .map(|v| v.size())
                .unwrap_or_default();
            eprintln!("MENU_PROFILE view={} pass={pass} head={} page={} embedded={} inspector={} points={}x{} ppp={} atlas={:?} idle={}",
                profile.to_string_lossy(), v.through_id, v.rows.len(),app.use_embedded_inspector(),app.drawer_open,
                size.x,size.y,ctx.pixels_per_point(),ctx.fonts(|f|f.font_image_size()),v.idle());
        }
        return true;
    }
    ctx.request_repaint_after(std::time::Duration::from_millis(50));
    if c.markers().is_empty() {
        if stage == 0 && v.through_id >= 30000 && v.bounds.duration_seconds() > 0. {
            let end = v.bounds.duration_seconds();
            app.follow_live = false;
            app.view = (0., end);
            app.selection = Some((0., end * 0.8));
            let rule = PacketFilterSet::new(
                FilterMode::All,
                vec![FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol("TCP".into()),
                }],
            )
            .unwrap();
            let track = app.add_custom_track("TCP 流量".into(), rule.clone());
            app.track_scope = TrackScope::Custom(track);
            app.timeline_tracks_expanded = true;
            app.apply_packet_filters(rule);
            app.switch_to_packets(ctx);
            app.rebuild_filter();
            ctx.data_mut(|d| d.insert_temp(key, 1u8));
        } else if stage == 1
            && !v.rows_pending()
            && !v.rows.is_empty()
            && v.rows.iter().all(|r| r.protocol == "TCP")
        {
            let id = v.rows[0].packet_id;
            app.activate_frame((id - 1) as usize);
            eprintln!("MENU_CHECK open pid={} frame={id}", std::process::id());
            ctx.data_mut(|d| d.insert_temp(key, 2u8));
        } else if stage == 2 && v.detail.is_some() && v.through_id >= 60000 {
            app.selected_field = Some((0, 6));
            ctx.data_mut(|d| d.insert_temp(key, 3u8));
            // Deliver the native close event to the existing close-action path.
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    } else if c.markers().len() == 1 && stage == 0 && !v.rows_pending() && v.detail.is_some() {
        let snapshot = v.detail.as_ref().unwrap();
        let present = v.rows.iter().any(|r| r.packet_id == snapshot.row.packet_id);
        if !present {
            return true;
        }
        let passed = app.main_view == MainView::Packets
            && !app.follow_live
            && app.selection.is_some()
            && matches!(app.track_scope, TrackScope::Custom(_))
            && app.timeline_tracks_expanded
            && !app.packet_filters.is_empty()
            && app.selected == Some((snapshot.row.packet_id - 1) as usize)
            && app.drawer_open
            && !snapshot.raw.is_empty()
            && app.selected_field == Some((0, 6));
        eprintln!("MENU_RESTORE view={:?} following={} range={:?} expanded={} selected={:?} expected={} at={}",
            app.main_view, app.follow_live, app.selection, app.timeline_tracks_expanded, app.selected, snapshot.row.packet_id-1, v.through_id);
        eprintln!("MENU_CHECK restored={passed} pid={} frame={} rows={} track={} filter={} field={:?} detail={} raw={}",
            std::process::id(),snapshot.row.packet_id,v.rows.len(),matches!(app.track_scope,TrackScope::Custom(_)),
            !app.packet_filters.is_empty(),app.selected_field,app.drawer_open,snapshot.raw.len());
        ctx.data_mut(|d| d.insert_temp(key, 3u8));
        let _ = c.mark();
        match std::env::var("PROTOCOL_ANALYZER_QA_VIEW").as_deref() {
            Ok("embedded") if !app.use_embedded_inspector() => app.toggle_inspector_embedded(ctx),
            Ok("closed") => app.drawer_open = false,
            Ok("follow") => {
                app.drawer_open = false;
                app.return_to_latest();
            }
            _ => (),
        }
    }
    true
}
