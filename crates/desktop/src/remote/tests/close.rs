use super::*;

fn render(
    remote: &mut Remote,
    ctx: &egui::Context,
    close: bool,
    events: Vec<egui::Event>,
) -> egui::FullOutput {
    let mut input = egui::RawInput {
        events,
        ..Default::default()
    };
    if close {
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .events
            .push(egui::ViewportEvent::Close);
    }
    ctx.run(input, |c| remote.review_close(c))
}
fn label(output: &egui::FullOutput, title: &str) -> Option<egui::Pos2> {
    output.shapes.iter().find_map(|s| {
        let egui::Shape::Text(t) = &s.shape else {
            return None;
        };
        (t.galley.text() == title).then(|| t.visual_bounding_rect().center())
    })
}
fn cancelled(output: &egui::FullOutput) -> bool {
    output.viewport_output[&egui::ViewportId::ROOT]
        .commands
        .contains(&egui::ViewportCommand::CancelClose)
}
fn closing(output: &egui::FullOutput) -> bool {
    output.viewport_output[&egui::ViewportId::ROOT]
        .commands
        .contains(&egui::ViewportCommand::Close)
}
fn prompt(remote: &mut Remote, ctx: &egui::Context) -> egui::FullOutput {
    assert!(cancelled(&render(remote, ctx, true, vec![])));
    render(remote, ctx, false, vec![]);
    render(remote, ctx, false, vec![])
}
fn click(remote: &mut Remote, ctx: &egui::Context, title: &str) -> egui::FullOutput {
    let out = render(remote, ctx, false, vec![]);
    let pos = label(&out, title).expect("button missing");
    let button = |pressed| egui::Event::PointerButton {
        pos,
        button: egui::PointerButton::Primary,
        pressed,
        modifiers: egui::Modifiers::NONE,
    };
    render(
        remote,
        ctx,
        false,
        vec![egui::Event::PointerMoved(pos), button(true)],
    );
    render(remote, ctx, false, vec![button(false)])
}

#[test]
fn local_tab_refreshes_known_recording_slowly_without_remote_table() {
    let mut r = fixture_remote();
    let ctx = egui::Context::default();
    r.observe_session(&session("live", "running", 10), true);
    r.follow_rows = true;
    assert!(!r.open);
    assert_eq!(r.poll_interval(), POLL_INTERVAL);
    r.last_poll = Instant::now() - POLL_INTERVAL;
    r.schedule(&ctx);
    finish(&mut r, &ctx, Op::Status, Ok(session("live", "running", 42)));
    assert_eq!(r.recording["packets"], "42");
    assert!(r.pending.is_none());
    assert!(r.follow_rows);
    r.disconnect();
    r.last_poll = Instant::now() - POLL_INTERVAL;
    r.schedule(&ctx);
    assert!(r.pending.is_none());
}
#[test]
fn leaving_is_scoped_and_never_stops_a_remote_recording() {
    let mut r = fixture_remote();
    let ctx = egui::Context::default();
    assert!(!cancelled(&render(&mut r, &ctx, true, vec![])));
    r.observe_session(&session("live", "running", 333), true);
    let ui = prompt(&mut r, &ctx);
    assert!(label(&ui, "远端还在录制").is_some());
    click(&mut r, &ctx, "取消");
    assert!(r.close_check.is_none());
    prompt(&mut r, &ctx);
    assert!(closing(&click(&mut r, &ctx, "仅关闭窗口")));
    assert!(!cancelled(&render(&mut r, &ctx, true, vec![])));
    assert!(r.pending.is_none());
    assert!(cancelled(&render(&mut r, &ctx, true, vec![])));
    click(&mut r, &ctx, "仅关闭窗口");
    r.observe_session(&session("other", "running", 1), true);
    assert!(cancelled(&render(&mut r, &ctx, true, vec![])));
    assert!(r.pending.is_none());
}
#[test]
fn close_after_stop_waits_for_server_and_passes_generation() {
    let ctx = egui::Context::default();
    let mut r = fixture_remote();
    let mut row = session("live", "running", 2);
    row["generation"] = json!("a".repeat(32));
    r.session_generation_capable = true;
    r.observe_session(&row, true);
    prompt(&mut r, &ctx);
    assert!(!closing(&click(&mut r, &ctx, "停止并关闭")));
    assert_eq!(
        r.pending.as_ref().unwrap().args["generation"],
        row["generation"]
    );
    row["state"] = json!("stopping");
    finish(&mut r, &ctx, Op::Stop, Ok(row.clone()));
    assert!(!closing(&render(&mut r, &ctx, false, vec![])));
    assert!(r.pending.is_none());
    row["state"] = json!("stopped");
    r.observe_session(&row, false);
    assert!(closing(&render(&mut r, &ctx, false, vec![])));
    assert!(r.close_check.is_none());
}
#[test]
fn stale_and_uncertain_recordings_do_not_offer_stop() {
    for state in ["pending", "lost", "stale"] {
        let ctx = egui::Context::default();
        let mut r = fixture_remote();
        if state == "pending" {
            r.pending_start = Some(("pa21a".into(), "own".into()))
        } else {
            r.observe_session(&session("live", "running", 12), true);
            if state == "lost" {
                r.disconnect();
            } else {
                r.recording_checked = None;
            }
        }
        let ui = prompt(&mut r, &ctx);
        assert!(label(&ui, "远端状态待确认").is_some());
        assert!(label(&ui, "停止并关闭").is_none());
        assert!(closing(&click(&mut r, &ctx, "仅关闭窗口")));
        assert!(r.pending.is_none());
    }
}
#[test]
fn stop_cannot_cross_recording_reuse_or_a_failed_heartbeat() {
    for mode in ["failed", "reused", "replaced", "stopped"] {
        let ctx = egui::Context::default();
        let mut r = fixture_remote();
        let mut row = session("live", "running", 12);
        r.observe_session(&row, true);
        r.request_status("live", &ctx);
        r.stop_capture("live".into(), &ctx);
        match mode {
            "reused" => row["started_ns"] = json!("2000000000"),
            "replaced" => row["session_id"] = json!("other"),
            "stopped" => row["state"] = json!("stopped"),
            _ => {}
        }
        let result = if mode == "failed" {
            Err(Error::InvalidRequest("cannot verify".into()))
        } else {
            Ok(row)
        };
        finish(&mut r, &ctx, Op::Status, result);
        assert!(r.pending.is_none(), "dispatched on {mode}");
        assert!(r.queued_user_op.is_none());
    }
}
#[test]
fn disconnect_during_stop_neither_retries_nor_closes() {
    let ctx = egui::Context::default();
    let mut r = fixture_remote();
    r.observe_session(&session("live", "running", 12), true);
    prompt(&mut r, &ctx);
    click(&mut r, &ctx, "停止并关闭");
    finish(
        &mut r,
        &ctx,
        Op::Stop,
        Err(Error::Transport("transport lost".into())),
    );
    let ui = render(&mut r, &ctx, false, vec![]);
    assert!(!closing(&ui));
    assert!(label(&ui, "未能确认停止").is_some());
    assert!(r.pending.is_none());
    assert!(r.queued_user_op.is_none());
}

pub(super) fn confirm_switch(r: &mut Remote, ctx: &egui::Context) {
    for _ in 0..2 {
        render(r, ctx, false, vec![]);
    }
    let output = click(r, ctx, "仅切换主机");
    assert!(!closing(&output));
}

#[test]
fn switching_host_can_be_cancelled_and_stopping_waits_for_original_session() {
    let ctx = egui::Context::default();
    let mut r = fixture_remote();
    let id = r.store.add_profile_inactive(
        "other".into(),
        config::RemoteConfig {
            host: "other".into(),
            ..Default::default()
        },
    );
    let old = r.active_profile_id().to_string();
    r.observe_session(&session("original", "running", 222), true);
    let review = |r: &mut Remote| {
        r.request_profile_switch(&id, &ctx);
        for _ in 0..2 {
            render(r, &ctx, false, vec![]);
        }
        assert_eq!(r.active_profile_id(), old);
    };
    review(&mut r);
    click(&mut r, &ctx, "取消");
    assert!(r.pending.is_none() && r.close_check.is_none());
    review(&mut r);
    assert!(!closing(&click(&mut r, &ctx, "停止后切换")));
    assert_eq!(r.pending.as_ref().unwrap().args["session_id"], "original");
    finish(
        &mut r,
        &ctx,
        Op::Stop,
        Ok(session("original", "stopping", 270)),
    );
    render(&mut r, &ctx, false, vec![]);
    assert_eq!(r.active_profile_id(), old);
    r.observe_session(&session("original", "stopped", 285), false);
    assert!(!closing(&render(&mut r, &ctx, false, vec![])));
    assert_eq!(r.active_profile_id(), id);
    assert_eq!(r.pending.as_ref().unwrap().op, Op::Hello);
}

#[test]
fn lost_host_never_receives_stop_or_keeps_an_old_switch_approval() {
    let ctx = egui::Context::default();
    let mut r = fixture_remote();
    let id = r.store.add_profile_inactive(
        "other".into(),
        config::RemoteConfig {
            host: "other".into(),
            ..Default::default()
        },
    );
    let old = r.active_profile_id().to_string();
    r.observe_session(&session("first", "running", 10), true);
    r.disconnect();
    r.request_profile_switch(&id, &ctx);
    render(&mut r, &ctx, false, vec![]);
    let ui = render(&mut r, &ctx, false, vec![]);
    assert!(label(&ui, "仅切换主机").is_some() && label(&ui, "停止后切换").is_none());
    r.observe_session(&session("second", "running", 1), true);
    render(&mut r, &ctx, false, vec![]);
    assert!(r.close_check.is_none() && r.pending.is_none());
    assert_eq!(r.active_profile_id(), old);
}
