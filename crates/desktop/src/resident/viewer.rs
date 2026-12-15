use super::{transport, Command, MenuBarStyle, Phase, Publication, Resume, Snapshot};
use crate::{
    local_viewport::{ActiveRecording, ActiveWindow},
    platform::{CaptureEvent, CapturePhase},
};
use protocol_analyzer_core::StopReason;
use protocol_analyzer_paged_history::active::PrefixReader;
use std::sync::Arc;

struct Joined {
    session: String,
    recording: Arc<ActiveRecording>,
    reader: PrefixReader,
    published: Option<Publication>,
}
#[derive(Default)]
pub(crate) struct Effects {
    pub events: Vec<CaptureEvent>,
    pub front: bool,
    pub minute: bool,
    pub open_page: Option<String>,
    pub open_file: Option<String>,
    pub focus_watch_rule: Option<serde_json::Value>,
    pub unpinned_watch_ids: Vec<String>,
    pub menu_pinned_rules: Vec<crate::live_telemetry::WatchRule>,
    #[allow(dead_code)]
    pub style_changed: Option<MenuBarStyle>,
    pub quit: bool,
    pub resume: Option<Resume>,
    pub saved: Option<std::path::PathBuf>,
    pub issue: Option<String>,
    pub drain_again: bool,
}
pub(crate) struct Client {
    link: transport::Viewer,
    latest: Option<Snapshot>,
    joined: Option<Joined>,
    pending: Option<u64>,
    closing: bool,
    stop_op_seq: u64,
    pending_stop_op: u64,
    lost: bool,
    last_options: Option<(MenuBarStyle, bool, u8, u64)>,
    last_watches: Option<(Vec<crate::live_telemetry::WatchRule>, u64, u64)>,
    stop_for_save: bool,
    stop_for_discard: bool,
    pub(crate) suspend: Option<u64>,
    pub(crate) close_ticket: Option<u64>,
    releasing: Option<(String, u64)>,
    pub(crate) prompt: bool,
    pub(crate) remember: bool,
    pub(crate) can_close: bool,
    pub(crate) close_is_detach: bool,
    quit_sent: bool,
    pub(crate) quit_requested: bool,
    synced_session: Option<String>,
    synced_markers: Vec<u64>,
    synced_marker_ack: u64,
    marker_op_seq: u64,
    open_page_seq: u64,
    open_file_seq: u64,
    focus_watch_seq: u64,
    unpin_watch_seq: u64,
    pin_watch_seq: u64,
    style_seq: u64,
}
impl Client {
    pub fn connect(ctx: &eframe::egui::Context) -> Result<Option<Self>, String> {
        if !transport::in_viewer() {
            return Ok(None);
        }
        let link = transport::attach(ctx).map_err(|e| e.to_string())?;
        Ok(Some(Self::new(link)))
    }
    fn new(link: transport::Viewer) -> Self {
        Self {
            link,
            latest: None,
            joined: None,
            pending: None,
            closing: false,
            stop_op_seq: 0,
            pending_stop_op: 0,
            lost: false,
            last_options: None,
            last_watches: None,
            stop_for_save: false,
            stop_for_discard: false,
            suspend: None,
            close_ticket: None,
            releasing: None,
            prompt: false,
            remember: false,
            can_close: false,
            close_is_detach: false,
            quit_sent: false,
            quit_requested: false,
            synced_session: None,
            synced_markers: Vec::new(),
            synced_marker_ack: 0,
            marker_op_seq: 0,
            open_page_seq: 0,
            open_file_seq: 0,
            focus_watch_seq: 0,
            unpin_watch_seq: 0,
            pin_watch_seq: 0,
            style_seq: 0,
        }
    }
    #[cfg(test)]
    pub(crate) fn test_active_for_exit() -> (Self, std::os::unix::net::UnixStream) {
        let (parent_sock, viewer_sock) = std::os::unix::net::UnixStream::pair().unwrap();
        let viewer = transport::Viewer::new(viewer_sock, || {}).unwrap();
        let mut client = Self::new(viewer);
        client.latest = Some(Snapshot {
            session: "detached-live".into(),
            phase: Phase::Live,
            ..Default::default()
        });
        (client, parent_sock)
    }
    #[cfg(test)]
    pub(crate) fn test_pair_with_parent() -> (Self, TestParent) {
        let (parent_sock, viewer_sock) = std::os::unix::net::UnixStream::pair().unwrap();
        let (parent_tx, parent_rx) = std::sync::mpsc::channel();
        let (viewer_tx, viewer_rx) = std::sync::mpsc::channel();
        let parent = transport::Parent::new(parent_sock, move || {
            let _ = parent_tx.send(());
        })
        .unwrap();
        let viewer = transport::Viewer::new(viewer_sock, move || {
            let _ = viewer_tx.send(());
        })
        .unwrap();
        let mut client = Self::new(viewer);
        client.latest = Some(Snapshot::default());
        (
            client,
            TestParent {
                parent,
                parent_rx,
                viewer_rx,
            },
        )
    }
    #[cfg(test)]
    pub(crate) fn test_set_stopped_session(&mut self, session: &str) {
        self.latest = Some(Snapshot {
            session: session.into(),
            phase: Phase::Idle,
            publication: Some(Publication {
                location: super::Location {
                    scratch: std::path::PathBuf::new(),
                    original: std::path::PathBuf::new(),
                    dir_id: (0, 0),
                    file_id: (0, 0),
                },
                frames: 1,
                bytes: 64,
                sections: Vec::new(),
                sealed: true,
                recent: Vec::new(),
                tail_rows: Vec::new(),
            }),
            ..Default::default()
        });
    }

    #[allow(dead_code)]
    pub fn has_snapshot(&self) -> bool {
        self.latest.is_some()
    }

    pub fn phase(&self) -> CapturePhase {
        if self.lost {
            return CapturePhase::Idle;
        }
        if self.pending.is_some() {
            return CapturePhase::Starting;
        }
        if self.closing {
            return CapturePhase::Stopping;
        }
        self.latest
            .as_ref()
            .map_or(CapturePhase::Idle, |s| s.phase.into())
    }
    pub fn start(&mut self, interface: String, filter: String) -> Result<String, String> {
        self.start_in(interface, filter, None)
    }
    pub fn start_in(
        &mut self,
        interface: String,
        filter: String,
        folder: Option<std::path::PathBuf>,
    ) -> Result<String, String> {
        if self.lost {
            return Err("菜单栏录制进程已断开，请重新启动应用。".into());
        }
        if self.phase().active() {
            return Err("现有录制尚未结束。".into());
        }
        let request = super::now_ns();
        self.link.send(Command::Start {
            interface,
            filter,
            request,
            folder,
        })?;
        self.pending = Some(request);
        self.stop_for_save = false;
        self.stop_for_discard = false;
        self.pending_stop_op = 0;
        Ok("正在启动采集，可能需要系统授权".into())
    }
    pub fn stop(&mut self, save: bool) -> Result<(), String> {
        let op = self.stop_op_seq + 1;
        self.link.send(Command::Stop { save, op })?;
        self.stop_op_seq = op;
        self.pending_stop_op = op;
        self.closing = true;
        Ok(())
    }
    pub fn request_quit(&mut self) -> Result<(), String> {
        if self.quit_sent {
            return Ok(());
        }
        self.link.send(Command::Quit)?;
        self.quit_sent = true;
        Ok(())
    }
    pub fn release_previous(&mut self, session: String) {
        let _ = self.link.send(Command::ReleasePrevious { session });
    }
    pub fn sync_watches(&mut self, watches: Vec<crate::live_telemetry::WatchRule>) {
        let ack_unpin_seq = self.unpin_watch_seq;
        let ack_pin_seq = self.pin_watch_seq;
        if self.lost
            || self.last_watches.as_ref().is_some_and(|(w, u, p)| {
                w == &watches && *u == ack_unpin_seq && *p == ack_pin_seq
            })
        {
            return;
        }
        if self
            .link
            .send(Command::SyncWatches {
                watches: watches.clone(),
                ack_unpin_seq,
                ack_pin_seq,
            })
            .is_ok()
        {
            self.last_watches = Some((watches, ack_unpin_seq, ack_pin_seq));
        }
    }
    pub fn wait_to_quit(&mut self) {
        self.stop_for_save = true;
    }
    pub fn stop_then_close(&mut self) -> Result<(), String> {
        self.stop(true)?;
        self.stop_for_save = true;
        self.stop_for_discard = false;
        self.prompt = false;
        Ok(())
    }
    pub fn stop_discard_then_close(&mut self) -> Result<(), String> {
        self.stop(false)?;
        self.stop_for_discard = true;
        self.stop_for_save = false;
        self.prompt = false;
        Ok(())
    }
    pub fn detach(&mut self, state: Option<Resume>) -> Result<(), String> {
        if serde_json::to_vec(&state).map_or(true, |v| v.len() > 128 * 1024) {
            return Err("当前轨道和条件过多，无法完整保存视图。请先减少一些条件。".into());
        }
        let ticket = super::now_ns();
        self.link.send(Command::Suspend { state, ticket })?;
        self.suspend = Some(ticket);
        self.prompt = false;
        Ok(())
    }
    pub fn mark(&self) -> Result<(), String> {
        self.link.send(Command::Mark)
    }
    pub fn mark_at(&mut self, session: String, ns: u64) -> Result<(), String> {
        let op = self.marker_op_seq + 1;
        self.link.send(Command::MarkAt { session, ns, op })?;
        self.marker_op_seq = op;
        Ok(())
    }
    pub fn remove_mark(&mut self, session: String, ns: u64) -> Result<(), String> {
        let op = self.marker_op_seq + 1;
        self.link.send(Command::RemoveMark { session, ns, op })?;
        self.marker_op_seq = op;
        Ok(())
    }
    pub fn clear_marks(&mut self, session: String) -> Result<(), String> {
        let op = self.marker_op_seq + 1;
        self.link.send(Command::ClearMarks { session, op })?;
        self.marker_op_seq = op;
        Ok(())
    }
    #[cfg(feature = "qa-resident")]
    pub fn markers(&self) -> &[u64] {
        self.latest.as_ref().map_or(&[], |v| v.markers.as_slice())
    }
    pub(crate) fn sync_markers_for_session(&mut self, session: &str) -> Option<Vec<u64>> {
        let latest = self
            .latest
            .as_ref()
            .filter(|s| s.publication.is_some() && s.session == session)?;
        if latest.marker_ack < self.marker_op_seq {
            return None;
        }
        let session_changed = self.synced_session.as_deref() != Some(session);
        let mut current = latest.markers.clone();
        current.sort_unstable();
        current.dedup();
        if !session_changed
            && current == self.synced_markers
            && latest.marker_ack == self.synced_marker_ack
        {
            return None;
        }
        self.synced_session = Some(session.to_owned());
        self.synced_markers = current.clone();
        self.synced_marker_ack = latest.marker_ack;
        Some(current)
    }
    pub fn session(&self) -> Option<&str> {
        self.latest
            .as_ref()
            .filter(|s| s.publication.is_some())
            .map(|s| s.session.as_str())
    }
    pub fn detached(&self) -> bool {
        self.lost
    }
    pub fn forget(&mut self, session: String) -> Result<(), String> {
        self.release(session, false)
    }
    pub fn close_stopped(&mut self, session: String) -> Result<(), String> {
        self.release(session, true)
    }
    fn release(&mut self, session: String, close: bool) -> Result<(), String> {
        if self.phase().active() || self.session() != Some(session.as_str()) {
            return Err("录制已更改，请重试。".into());
        }
        let ticket = super::now_ns();
        self.link.send(Command::Forget {
            session: session.clone(),
            ticket,
        })?;
        if close {
            self.close_ticket = Some(ticket);
        }
        self.releasing = Some((session, ticket));
        self.joined = None;
        Ok(())
    }
    pub fn copied(
        &self,
        session: String,
        frames: u64,
        bytes: u64,
        path: std::path::PathBuf,
    ) -> Result<(), String> {
        self.link.send(Command::CopySaved {
            session,
            frames,
            bytes,
            path,
        })
    }
    fn prefix(
        &mut self,
        s: &Snapshot,
        publication: &Publication,
        tail_rows: Vec<crate::live_tail::LiveTailRow>,
    ) -> Result<Option<CaptureEvent>, String> {
        if self.joined.as_ref().is_none_or(|r| r.session != s.session) {
            let (recording, reader) = ActiveRecording::rejoin(&publication.location, s.id())?;
            self.joined = Some(Joined {
                session: s.session.clone(),
                recording,
                reader,
                published: None,
            });
        }
        let joined = self.joined.as_mut().unwrap();
        if joined.published.as_ref() == Some(publication) {
            return Ok(None);
        }
        if joined
            .published
            .as_ref()
            .is_some_and(|p| p.location != publication.location)
        {
            return Err("录制文件的身份发生了变化。".into());
        }
        let prefix = joined
            .reader
            .publish_recent(
                publication.frames,
                publication.bytes,
                publication.sections.clone(),
                publication.sealed,
                &publication.recent,
            )
            .map_err(|e| e.to_string())?;
        let window = ActiveWindow::new(prefix)?.with_tail_rows(tail_rows.into());
        joined.published = Some(publication.clone());
        Ok(Some(CaptureEvent::CommittedPaged {
            recording: joined.recording.clone(),
            window,
        }))
    }
    fn observe(&mut self, mut next: Snapshot, e: &mut Effects) {
        if self.pending.is_some_and(|r| r != next.request) {
            return;
        }
        self.pending = None;
        if let Some((session, ticket)) = self.releasing.as_ref() {
            if next.forgotten >= *ticket {
                self.releasing = None;
            } else if &next.session == session {
                return;
            } else {
                self.releasing = None;
            }
        }
        if let Some(ticket) = self.close_ticket {
            if next.forgotten >= ticket {
                self.close_ticket = None;
                if next.phase == Phase::Idle {
                    self.can_close = true;
                    self.close_is_detach = false;
                }
            }
        }
        let before = self.latest.take().unwrap_or_default();
        let new = next.session != before.session;
        let restored = new
            && self
                .joined
                .as_ref()
                .is_some_and(|j| j.session == next.session);
        let released = next.phase == Phase::Idle && (new || before.phase != Phase::Idle);
        if restored {
            self.stop_for_save = false;
            self.stop_for_discard = false;
            self.closing = false;
            self.pending_stop_op = 0;
        }
        let stop_settled = next.phase == Phase::Idle && next.stop_ack >= self.pending_stop_op;
        if stop_settled {
            self.closing = false;
            self.pending_stop_op = 0;
        }
        // Tail rows belong to this delivery only. Compare and remember the
        // prefix without them, including for subsequent sealed heartbeats.
        let tail_rows = next
            .publication
            .as_mut()
            .map(|p| std::mem::take(&mut p.tail_rows))
            .unwrap_or_default();
        if let Some(p) = &next.publication {
            match self.prefix(&next, p, tail_rows) {
                Ok(Some(ev)) => e.events.push(ev),
                Ok(None) => {}
                Err(reason) => e.issue = Some(format!("无法接回录制。{reason}")),
            }
        }
        if new && !restored && next.publication.is_some() {
            e.resume = next.resume.clone();
        }
        if released && !restored && !next.session.is_empty() {
            let reason = match &next.failed {
                Some(error) => StopReason::Failed(error.clone()),
                None => StopReason::UserStopped,
            };
            e.events.push(CaptureEvent::FinishedPaged {
                source: next.id(),
                reason,
                kernel_dropped: next.kernel_dropped,
            });
        }
        if !restored && next.saved != before.saved {
            e.saved = next.saved.clone();
        }
        if next.save_error.is_some() {
            self.quit_requested = false;
            self.stop_for_save = false;
            if next.save_error != before.save_error {
                e.issue = next.save_error.clone();
            }
        }
        if next.warn != before.warn && next.warn.is_some() {
            e.issue = next.warn.clone();
        }
        if self.stop_for_discard && stop_settled {
            self.stop_for_discard = false;
            self.can_close = true;
            self.close_is_detach = false;
        }
        if self.stop_for_save && stop_settled {
            self.stop_for_save = false;
            self.can_close =
                next.saved.is_some() || next.publication.is_none() && next.failed.is_none();
            if self.can_close {
                self.close_is_detach = false;
            }
        }
        if self.suspend == Some(next.suspended) {
            self.suspend = None;
            self.can_close = true;
            self.close_is_detach = true;
        }
        e.front |= next.front > before.front;
        e.quit |= next.quit > before.quit;
        e.minute |= next.minute > before.minute;
        if next.open_page_seq > self.open_page_seq {
            self.open_page_seq = next.open_page_seq;
            e.open_page = next.open_page.clone();
            e.front = true;
        }
        if next.open_file_seq > self.open_file_seq {
            self.open_file_seq = next.open_file_seq;
            if let Some(path) = next.open_file.clone() {
                e.open_file = Some(path);
                e.front = true;
            }
        }
        if next.focus_watch_seq > self.focus_watch_seq {
            self.focus_watch_seq = next.focus_watch_seq;
            e.focus_watch_rule = next.focus_watch_rule.clone();
            e.front = true;
        }
        if next.unpin_watch_seq > self.unpin_watch_seq {
            self.unpin_watch_seq = next.unpin_watch_seq;
            for id in &next.unpinned_watch_ids {
                if !e.unpinned_watch_ids.contains(id) {
                    e.unpinned_watch_ids.push(id.clone());
                }
            }
        }
        if next.pin_watch_seq > self.pin_watch_seq {
            self.pin_watch_seq = next.pin_watch_seq;
            e.menu_pinned_rules = next.menu_pinned_rules.clone();
        }
        if next.style_seq > self.style_seq {
            self.style_seq = next.style_seq;
            if let Some(style) = next.style {
                e.style_changed = Some(style);
            }
        }
        self.latest = Some(next);
    }
    pub fn pump(
        &mut self,
        style: crate::resident::MenuBarStyle,
        show_menu_bar: bool,
        reserve_gib: u8,
    ) -> Effects {
        let mut effects = Effects::default();
        if self.lost {
            return effects;
        }
        // Drain incoming snapshots before echoing Preferences so menu-bar style
        // changes are observed first and never reverted by stale workbench state.
        // A repaint can cover a whole burst of messages including EOF.
        // If we spent the entire budget we still owe the channel a read.
        const BUDGET: usize = transport::VIEWER_BURST;
        for received in 1..=BUDGET {
            match self.link.next() {
                Ok(Some(s)) => {
                    self.observe(s, &mut effects);
                    effects.drain_again = received == BUDGET;
                }
                Ok(None) => break,
                Err(problem) => {
                    if self.phase().active() {
                        if let Some(s) = self.latest.as_ref().filter(|s| !s.session.is_empty()) {
                            effects.events.push(CaptureEvent::FinishedPaged {
                                source: s.id(),
                                reason: StopReason::Failed(problem.clone()),
                                kernel_dropped: None,
                            });
                        }
                    }
                    self.lost = true;
                    self.closing = false;
                    self.pending_stop_op = 0;
                    self.stop_for_save = false;
                    self.stop_for_discard = false;
                    self.close_ticket = None;
                    self.releasing = None;
                    self.prompt = false;
                    self.pending = None;
                    self.suspend = None;
                    self.close_is_detach = false;
                    effects.issue = Some(problem);
                    break;
                }
            }
        }
        if self.lost {
            return effects;
        }
        let effective_style = effects.style_changed.unwrap_or(style);
        let ack_style_seq = self.style_seq;
        if self.last_options != Some((effective_style, show_menu_bar, reserve_gib, ack_style_seq))
            && self
                .link
                .send(Command::Preferences {
                    speed: effective_style != MenuBarStyle::IconOnly,
                    style: Some(effective_style),
                    show_menu_bar,
                    reserve_gib,
                    ack_style_seq,
                })
                .is_ok()
        {
            self.last_options = Some((effective_style, show_menu_bar, reserve_gib, ack_style_seq));
        }
        effects
    }
}

#[cfg(test)]
pub(crate) struct TestParent {
    parent: transport::Parent,
    parent_rx: std::sync::mpsc::Receiver<()>,
    viewer_rx: std::sync::mpsc::Receiver<()>,
}

#[cfg(test)]
impl TestParent {
    fn send_snapshot(&self, snapshot: &Snapshot) {
        self.parent.send(snapshot).unwrap();
        self.viewer_rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .unwrap();
    }

    pub(crate) fn send_live(&self, session: &str) {
        self.send_snapshot(&Snapshot {
            session: session.into(),
            phase: Phase::Live,
            ..Default::default()
        });
    }

    pub(crate) fn send_settled_stop(
        &self,
        session: &str,
        saved: Option<std::path::PathBuf>,
        stop_ack: u64,
    ) {
        self.send_snapshot(&Snapshot {
            session: session.into(),
            phase: Phase::Idle,
            saved,
            stop_ack,
            ..Default::default()
        });
    }

    pub(crate) fn send_forgotten(&self, ticket: u64) {
        self.send_snapshot(&Snapshot {
            phase: Phase::Idle,
            forgotten: ticket,
            ..Default::default()
        });
    }

    pub(crate) fn send_suspended(&self, ticket: u64) {
        self.send_snapshot(&Snapshot {
            phase: Phase::Live,
            suspended: ticket,
            ..Default::default()
        });
    }

    pub(crate) fn send_open_file(&self, path: &str, seq: u64) {
        self.send_snapshot(&Snapshot {
            open_file: Some(path.into()),
            open_file_seq: seq,
            front: seq,
            ..Default::default()
        });
    }

    pub(crate) fn collect_commands_until_mark(&self) -> Vec<&'static str> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut names = Vec::new();
        loop {
            while let Some(cmd) = self.parent.next().unwrap() {
                if matches!(cmd, Command::Mark) {
                    return names;
                }
                let name = match cmd {
                    Command::Start { .. } => "Start",
                    Command::Stop { .. } => "Stop",
                    Command::Preferences { .. } => "Preferences",
                    Command::Suspend { .. } => "Suspend",
                    Command::Mark => unreachable!(),
                    Command::MarkAt { .. } => "MarkAt",
                    Command::RemoveMark { .. } => "RemoveMark",
                    Command::ClearMarks { .. } => "ClearMarks",
                    Command::Front => "Front",
                    Command::Quit => "Quit",
                    Command::Forget { .. } => "Forget",
                    Command::CopySaved { .. } => "CopySaved",
                    Command::ReleasePrevious { .. } => "ReleasePrevious",
                    Command::SyncWatches { .. } => "SyncWatches",
                };
                names.push(name);
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            assert!(!remaining.is_zero(), "timed out waiting for Mark sentinel");
            self.parent_rx.recv_timeout(remaining).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_tail_retries_unsent_rows_delivers_every_prefix_and_ignores_heartbeats() {
        use super::super::{menu::send_changed, worker::Recorder};
        use crate::{live_tail::extract_live_tail_row, platform::pktap::test_recording};
        use protocol_analyzer_core::{FileCaptureStream, SourceMetadata};
        use std::io::Write;

        let bytes = include_bytes!("../../../../fixtures/coursework_attribution.pcapng");
        let (file, mut output) = test_recording();
        output.write_all(bytes).unwrap();
        let mut recorder = Recorder::default();
        recorder.state.session = "tail-rejoin".into();
        recorder.state.interface = "lo0".into();
        recorder.state.phase = Phase::Live;
        let (owner, mut index) = ActiveRecording::prepare(
            file,
            output,
            recorder.state.id(),
            SourceMetadata {
                backend: "Apple PKTAP / tcpdump".into(),
                interface: Some("lo0".into()),
                clock: None,
            },
        )
        .unwrap();
        let mut source = FileCaptureStream::new(bytes.as_slice()).unwrap();
        let mut snapshots = Vec::new();
        let mut last = None;
        let mut deliver = |state: &mut Snapshot, full: bool| {
            send_changed(&mut last, state, |s| {
                if full {
                    return Err("queue full".into());
                }
                snapshots.push(
                    serde_json::from_slice::<Snapshot>(&serde_json::to_vec(s).unwrap()).unwrap(),
                );
                Ok(())
            });
            assert_eq!(
                state.publication.as_ref().unwrap().tail_rows.is_empty(),
                !full
            );
            if !full {
                send_changed(&mut last, state, |_| panic!("unchanged heartbeat was sent"));
            }
        };
        for id in 1..=7 {
            let frame = source.next_frame().unwrap().unwrap();
            let row = extract_live_tail_row(id, &frame.observation).unwrap();
            let window = ActiveWindow::new(index.commit(vec![frame]).unwrap())
                .unwrap()
                .with_tail_rows(Arc::from([row]));
            recorder.publish(owner.clone(), window).unwrap();
            deliver(&mut recorder.state, id == 1 || id == 7);
            if id == 2 {
                recorder.state.front += 1;
                deliver(&mut recorder.state, false);
            }
        }
        assert!(source.next_frame().unwrap().is_none());
        let prefix = index.finish(&source.metadata().unwrap()).unwrap();
        recorder
            .publish(owner, ActiveWindow::new(prefix).unwrap())
            .unwrap();
        recorder.state.phase = Phase::Idle;
        deliver(&mut recorder.state, false);
        recorder.state.minute += 1;
        deliver(&mut recorder.state, false);

        assert_eq!(snapshots.len(), transport::VIEWER_BURST);
        let mut client = Client::new(transport::Viewer::queued_for_test(snapshots.into_iter()));
        let effects = client.pump(MenuBarStyle::IconOnly, true, 1);
        assert!(effects.issue.is_none(), "{:?}", effects.issue);
        assert!(effects.front && effects.minute && effects.drain_again);
        let mut ids = Vec::new();
        let mut prefixes = Vec::new();
        for event in &effects.events {
            if let CaptureEvent::CommittedPaged { window, .. } = event {
                prefixes.push(window.prefix.frames());
                ids.extend(window.tail_rows.iter().map(|r| r.packet_id));
            }
        }
        assert_eq!(prefixes, [2, 3, 4, 5, 6, 7]);
        assert_eq!(ids, [1, 2, 3, 4, 5, 6, 7]);
        assert!(matches!(
            effects.events.last(),
            Some(CaptureEvent::FinishedPaged { .. })
        ));
    }

    #[test]
    fn a_full_batch_does_not_hide_recorder_exit_or_spin_after_it() {
        let snapshots = (1..=transport::VIEWER_BURST).map(|n| Snapshot {
            phase: Phase::Live,
            front: n as u64,
            ..Default::default()
        });
        let mut client = Client::new(transport::Viewer::queued_for_test(snapshots));
        let effects = client.pump(MenuBarStyle::IconOnly, true, 1);
        assert!(client.phase().active());
        assert!(effects.drain_again && effects.front && effects.issue.is_none());
        let closed = client.pump(MenuBarStyle::IconOnly, true, 1);
        assert!(!client.phase().active());
        assert!(!closed.drain_again && closed.issue.is_some());
        let idle = client.pump(MenuBarStyle::IconOnly, true, 1);
        assert!(!idle.drain_again && idle.issue.is_none());
    }

    #[test]
    fn close_ticket_survives_unrelated_snapshots_until_matching_forgotten() {
        let mut client = Client::new(transport::Viewer::queued_for_test(std::iter::empty()));
        client.close_ticket = Some(42);
        let mut effects = Effects::default();
        client.observe(
            Snapshot {
                phase: Phase::Idle,
                forgotten: 11,
                ..Default::default()
            },
            &mut effects,
        );
        assert_eq!(
            client.close_ticket,
            Some(42),
            "unrelated snapshot must not clear pending close_ticket"
        );
        assert!(!client.can_close);

        client.observe(
            Snapshot {
                phase: Phase::Idle,
                forgotten: 42,
                ..Default::default()
            },
            &mut effects,
        );
        assert_eq!(client.close_ticket, None);
        assert!(client.can_close);
    }

    #[test]
    fn sync_markers_for_session_reconciles_ipc_edits_and_ignores_stale_snapshots() {
        use std::{os::unix::net::UnixStream, sync::mpsc, time::Duration};

        let dummy_pub = || Publication {
            location: super::super::Location {
                scratch: std::path::PathBuf::new(),
                original: std::path::PathBuf::new(),
                dir_id: (0, 0),
                file_id: (0, 0),
            },
            frames: 1,
            bytes: 64,
            sections: Vec::new(),
            sealed: false,
            recent: Vec::new(),
            tail_rows: Vec::new(),
        };
        let (parent_sock, viewer_sock) = UnixStream::pair().unwrap();
        let (woke_tx, woke_rx) = mpsc::channel();
        let parent = transport::Parent::new(parent_sock, move || {
            let _ = woke_tx.send(());
        })
        .unwrap();
        let viewer = transport::Viewer::new(viewer_sock, || {}).unwrap();
        let mut client = Client::new(viewer);
        let timeout = Duration::from_secs(3);

        // Initial snapshot syncs all companion markers; unchanged subsequent snapshots return None.
        client.latest = Some(Snapshot {
            session: "s1".into(),
            publication: Some(dummy_pub()),
            markers: vec![100, 200],
            marker_ack: 0,
            ..Default::default()
        });
        assert_eq!(client.sync_markers_for_session("s1"), Some(vec![100, 200]));
        assert_eq!(client.sync_markers_for_session("s1"), None);

        // Menu-bar addition appears immediately.
        client.latest.as_mut().unwrap().markers.push(300);
        assert_eq!(
            client.sync_markers_for_session("s1"),
            Some(vec![100, 200, 300])
        );
        assert_eq!(client.sync_markers_for_session("s1"), None);

        // Mismatched session returns None and does not disturb sync state.
        assert_eq!(client.sync_markers_for_session("other"), None);

        // Deleting a mark sends RemoveMark with op=1; stale snapshots with marker_ack=0 are ignored.
        client.remove_mark("s1".into(), 200).unwrap();
        woke_rx.recv_timeout(timeout).unwrap();
        assert!(matches!(
            parent.next().unwrap(),
            Some(Command::RemoveMark {
                ref session,
                ns: 200,
                op: 1
            }) if session == "s1"
        ));
        // Stale snapshot (even with concurrent menu-bar mark 400) must not resurrect deleted 200.
        client.latest = Some(Snapshot {
            session: "s1".into(),
            publication: Some(dummy_pub()),
            markers: vec![100, 200, 300, 400],
            marker_ack: 0,
            ..Default::default()
        });
        assert_eq!(client.sync_markers_for_session("s1"), None);

        // Acked snapshot preserves concurrent menu-bar mark 400 while keeping 200 deleted.
        client.latest = Some(Snapshot {
            session: "s1".into(),
            publication: Some(dummy_pub()),
            markers: vec![100, 300, 400],
            marker_ack: 1,
            ..Default::default()
        });
        assert_eq!(
            client.sync_markers_for_session("s1"),
            Some(vec![100, 300, 400])
        );

        // ClearMarks sends op=2 and suppresses stale snapshots until marker_ack=2.
        client.clear_marks("s1".into()).unwrap();
        woke_rx.recv_timeout(timeout).unwrap();
        assert!(matches!(
            parent.next().unwrap(),
            Some(Command::ClearMarks { ref session, op: 2 }) if session == "s1"
        ));
        assert_eq!(client.sync_markers_for_session("s1"), None);
        client.latest = Some(Snapshot {
            session: "s1".into(),
            publication: Some(dummy_pub()),
            markers: Vec::new(),
            marker_ack: 2,
            ..Default::default()
        });
        assert_eq!(client.sync_markers_for_session("s1"), Some(Vec::new()));

        // MarkAt sends op=3 and reconciles on marker_ack=3.
        client.mark_at("s1".into(), 50).unwrap();
        woke_rx.recv_timeout(timeout).unwrap();
        assert!(matches!(
            parent.next().unwrap(),
            Some(Command::MarkAt {
                ref session,
                ns: 50,
                op: 3
            }) if session == "s1"
        ));
        client.latest = Some(Snapshot {
            session: "s1".into(),
            publication: Some(dummy_pub()),
            markers: vec![50],
            marker_ack: 3,
            ..Default::default()
        });
        assert_eq!(client.sync_markers_for_session("s1"), Some(vec![50]));

        // Switching to a new session resets sync state cleanly.
        client.latest = Some(Snapshot {
            session: "s2".into(),
            publication: Some(dummy_pub()),
            markers: vec![400, 100],
            marker_ack: 3,
            ..Default::default()
        });
        assert_eq!(client.sync_markers_for_session("s2"), Some(vec![100, 400]));
    }

    #[test]
    fn stop_discard_then_close_allows_close_even_without_saved_file() {
        let mut client = Client::new(transport::Viewer::queued_for_test(std::iter::empty()));
        let mut effects = Effects::default();
        client.observe(
            Snapshot {
                session: "live-1".into(),
                phase: Phase::Live,
                ..Default::default()
            },
            &mut effects,
        );
        client.stop_for_discard = true;
        client.observe(
            Snapshot {
                session: "live-1".into(),
                phase: Phase::Idle,
                saved: None,
                ..Default::default()
            },
            &mut effects,
        );
        assert!(client.can_close);
        assert!(!client.stop_for_discard);
    }

    #[test]
    fn pump_preferences_request_quit_and_release_previous_send_expected_commands() {
        use std::{os::unix::net::UnixStream, sync::mpsc, time::Duration};

        let (parent_sock, viewer_sock) = UnixStream::pair().unwrap();
        let (woke_tx, woke_rx) = mpsc::channel();
        let parent = transport::Parent::new(parent_sock, move || {
            let _ = woke_tx.send(());
        })
        .unwrap();
        let viewer = transport::Viewer::new(viewer_sock, || {}).unwrap();
        let mut client = Client::new(viewer);
        let timeout = Duration::from_secs(3);

        let _ = client.pump(MenuBarStyle::DualRate, true, 2);
        woke_rx.recv_timeout(timeout).unwrap();
        assert!(matches!(
            parent.next().unwrap(),
            Some(Command::Preferences {
                speed: true,
                style: Some(MenuBarStyle::DualRate),
                show_menu_bar: true,
                reserve_gib: 2,
                ack_style_seq: 0,
            })
        ));

        // Same options do not re-send Preferences.
        let _ = client.pump(MenuBarStyle::DualRate, true, 2);
        assert!(parent.next().unwrap().is_none());

        // Switching to IconOnly sends speed=false and style=Some(IconOnly).
        let _ = client.pump(MenuBarStyle::IconOnly, true, 2);
        woke_rx.recv_timeout(timeout).unwrap();
        assert!(matches!(
            parent.next().unwrap(),
            Some(Command::Preferences {
                speed: false,
                style: Some(MenuBarStyle::IconOnly),
                show_menu_bar: true,
                reserve_gib: 2,
                ack_style_seq: 0,
            })
        ));

        // Toggling show_menu_bar off sends updated Preferences.
        let _ = client.pump(MenuBarStyle::IconOnly, false, 2);
        woke_rx.recv_timeout(timeout).unwrap();
        assert!(matches!(
            parent.next().unwrap(),
            Some(Command::Preferences {
                speed: false,
                style: Some(MenuBarStyle::IconOnly),
                show_menu_bar: false,
                reserve_gib: 2,
                ack_style_seq: 0,
            })
        ));

        // Same options with show_menu_bar=false do not re-send.
        let _ = client.pump(MenuBarStyle::IconOnly, false, 2);
        assert!(parent.next().unwrap().is_none());

        client.release_previous("session-2".into());
        woke_rx.recv_timeout(timeout).unwrap();
        assert!(matches!(
            parent.next().unwrap(),
            Some(Command::ReleasePrevious { ref session }) if session == "session-2"
        ));

        client.request_quit().unwrap();
        woke_rx.recv_timeout(timeout).unwrap();
        assert!(matches!(parent.next().unwrap(), Some(Command::Quit)));
    }

    #[test]
    fn open_page_seq_triggers_open_page_and_front_once() {
        let mut client = Client::new(transport::Viewer::queued_for_test(std::iter::empty()));

        let mut first = Effects::default();
        client.observe(
            Snapshot {
                open_page: Some("diagnostics".into()),
                open_page_seq: 1,
                ..Default::default()
            },
            &mut first,
        );
        assert_eq!(first.open_page.as_deref(), Some("diagnostics"));
        assert!(first.front);

        // Re-observing the same sequence does not re-trigger page switch or front.
        let mut duplicate = Effects::default();
        client.observe(
            Snapshot {
                open_page: Some("diagnostics".into()),
                open_page_seq: 1,
                ..Default::default()
            },
            &mut duplicate,
        );
        assert_eq!(duplicate.open_page, None);
        assert!(!duplicate.front);

        // A stale/regressed sequence is ignored.
        let mut stale = Effects::default();
        client.observe(
            Snapshot {
                open_page: Some("topology".into()),
                open_page_seq: 0,
                ..Default::default()
            },
            &mut stale,
        );
        assert_eq!(stale.open_page, None);
        assert!(!stale.front);

        // A higher sequence triggers the new page and front once.
        let mut second = Effects::default();
        client.observe(
            Snapshot {
                open_page: Some("packets".into()),
                open_page_seq: 2,
                ..Default::default()
            },
            &mut second,
        );
        assert_eq!(second.open_page.as_deref(), Some("packets"));
        assert!(second.front);
    }

    #[test]
    fn declined_start_echoes_request_and_unblocks_subsequent_snapshots() {
        use super::super::worker::Recorder;
        use std::{os::unix::net::UnixStream, sync::mpsc, time::Duration};

        let (parent_sock, viewer_sock) = UnixStream::pair().unwrap();
        let (woke_tx, woke_rx) = mpsc::channel();
        let parent = transport::Parent::new(parent_sock, move || {
            let _ = woke_tx.send(());
        })
        .unwrap();
        let viewer = transport::Viewer::new(viewer_sock, || {}).unwrap();
        let mut client = Client::new(viewer);

        // Client thinks daemon is idle while daemon is already actively recording.
        let mut recorder = Recorder::default();
        recorder.state.session = "active-1".into();
        recorder.state.interface = "en0".into();
        recorder.state.phase = Phase::Live;

        client.start("en0".into(), String::new()).unwrap();
        assert_eq!(client.phase(), CapturePhase::Starting);
        let pending_req = client.pending.expect("pending start request");

        woke_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let cmd = parent.next().unwrap().expect("Start command received");
        assert!(matches!(cmd, Command::Start { request, .. } if request == pending_req));

        // Stale snapshot from before Start was processed is ignored while pending.
        let mut ignored = Effects::default();
        client.observe(recorder.state.clone(), &mut ignored);
        assert_eq!(client.pending, Some(pending_req));
        assert_eq!(client.phase(), CapturePhase::Starting);

        // Daemon rejects Start because it is busy, echoing request + warn.
        recorder.command(cmd);
        assert_eq!(recorder.state.request, pending_req);
        assert!(recorder.state.warn.is_some());

        let mut rejected = Effects::default();
        client.observe(recorder.state.clone(), &mut rejected);
        assert_eq!(client.pending, None);
        assert_eq!(client.phase(), CapturePhase::Capturing);
        assert_eq!(
            rejected.issue.as_deref(),
            Some("已有录制正在进行。")
        );

        // Future snapshots continue flowing normally instead of being discarded.
        recorder.state.front += 1;
        recorder.state.phase = Phase::Idle;
        let mut follow_up = Effects::default();
        client.observe(recorder.state.clone(), &mut follow_up);
        assert!(follow_up.front);
        assert_eq!(client.phase(), CapturePhase::Idle);
    }

    #[test]
    fn declined_forget_advances_forgotten_and_unblocks_client_without_closing_while_busy() {
        use super::super::worker::Recorder;
        use std::{os::unix::net::UnixStream, sync::mpsc, time::Duration};

        let dummy_pub = Publication {
            location: super::super::Location {
                scratch: std::path::PathBuf::new(),
                original: std::path::PathBuf::new(),
                dir_id: (0, 0),
                file_id: (0, 0),
            },
            frames: 1,
            bytes: 64,
            sections: Vec::new(),
            sealed: true,
            recent: Vec::new(),
            tail_rows: Vec::new(),
        };

        let (parent_sock, viewer_sock) = UnixStream::pair().unwrap();
        let (woke_tx, woke_rx) = mpsc::channel();
        let parent = transport::Parent::new(parent_sock, move || {
            let _ = woke_tx.send(());
        })
        .unwrap();
        let viewer = transport::Viewer::new(viewer_sock, || {}).unwrap();
        let mut client = Client::new(viewer);

        let mut recorder = Recorder::default();
        recorder.state.session = "s1".into();
        recorder.state.interface = "lo0".into();
        recorder.state.phase = Phase::Idle;
        recorder.state.publication = Some(dummy_pub.clone());
        client.latest = Some(recorder.state.clone());

        // Workbench requests Forget + close for stopped session "s1".
        client.close_stopped("s1".into()).unwrap();
        let ticket = client.close_ticket.expect("close_ticket set");
        assert_eq!(
            client.releasing.as_ref().map(|(s, _)| s.as_str()),
            Some("s1")
        );

        woke_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let cmd = parent.next().unwrap().expect("Forget command received");
        assert!(matches!(
            cmd,
            Command::Forget { ref session, ticket: t } if session == "s1" && t == ticket
        ));

        // Pre-ack snapshot of "s1" (forgotten < ticket) is still discarded.
        let mut pre_ack = Effects::default();
        client.observe(recorder.state.clone(), &mut pre_ack);
        assert!(client.releasing.is_some());
        assert_eq!(client.close_ticket, Some(ticket));

        // Daemon flipped busy on "s1" before Forget arrived (e.g. Save started).
        recorder.state.phase = Phase::Saving;
        recorder.command(cmd);
        assert_eq!(recorder.state.session, "s1");
        assert_eq!(recorder.state.forgotten, ticket);
        assert_eq!(
            recorder.state.warn.as_deref(),
            Some("录制仍在进行，无法清理当前会话。")
        );

        // Client observes declined Forget: clears releasing & close_ticket without auto-closing,
        // surfaces the warning, and allows subsequent snapshots of "s1" to flow.
        let mut declined = Effects::default();
        let mut snap = recorder.state.clone();
        snap.publication = None; // Avoid touching filesystem in rejoin during unit test.
        client.observe(snap, &mut declined);
        assert!(client.releasing.is_none());
        assert_eq!(client.close_ticket, None);
        assert!(!client.can_close);
        assert_eq!(
            declined.issue.as_deref(),
            Some("录制仍在进行，无法清理当前会话。")
        );
        assert_eq!(client.phase(), CapturePhase::Stopping);

        // Subsequent snapshot for the same session "s1" is NOT blackholed.
        recorder.state.phase = Phase::Idle;
        recorder.state.front += 1;
        let mut next_snap = recorder.state.clone();
        next_snap.publication = None;
        let mut resumed = Effects::default();
        client.observe(next_snap, &mut resumed);
        assert!(resumed.front);
        assert_eq!(client.phase(), CapturePhase::Idle);

        // Non-close forget() declined while busy also unblocks releasing and resumes snapshots.
        client.latest = Some(Snapshot {
            session: "s2".into(),
            phase: Phase::Idle,
            publication: Some(dummy_pub.clone()),
            forgotten: ticket,
            ..Default::default()
        });
        client.forget("s2".into()).unwrap();
        woke_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let forget_cmd = parent.next().unwrap().expect("second Forget command");
        let second_ticket = match forget_cmd {
            Command::Forget { ticket, .. } => ticket,
            other => panic!("unexpected command: {other:?}"),
        };
        assert!(client.close_ticket.is_none());
        assert!(client.releasing.is_some());
        let mut declined_non_close = Effects::default();
        client.observe(
            Snapshot {
                session: "s2".into(),
                phase: Phase::Live,
                forgotten: second_ticket.max(ticket),
                warn: Some("录制仍在进行，无法清理当前会话。".into()),
                ..Default::default()
            },
            &mut declined_non_close,
        );
        assert!(client.releasing.is_none());
        assert!(!client.can_close);
        assert_eq!(client.phase(), CapturePhase::Capturing);

        // close_stopped() declined because session already changed to an idle replacement still allows close.
        client.latest = Some(Snapshot {
            session: "s3".into(),
            phase: Phase::Idle,
            publication: Some(dummy_pub),
            forgotten: second_ticket.max(ticket),
            ..Default::default()
        });
        client.close_stopped("s3".into()).unwrap();
        let third_ticket = client.close_ticket.unwrap();
        let mut stale_session_idle = Effects::default();
        client.observe(
            Snapshot {
                session: "s4".into(),
                phase: Phase::Idle,
                forgotten: third_ticket,
                ..Default::default()
            },
            &mut stale_session_idle,
        );
        assert!(client.releasing.is_none());
        assert_eq!(client.close_ticket, None);
        assert!(client.can_close);
    }

    #[test]
    fn sync_watches_deduplicates_and_observe_delivers_focus_and_unpin_once() {
        use crate::live_telemetry::{WatchMatcher, WatchPred, WatchRule, WatchTerm};
        use std::{os::unix::net::UnixStream, sync::mpsc, time::Duration};

        let (parent_sock, viewer_sock) = UnixStream::pair().unwrap();
        let (woke_tx, woke_rx) = mpsc::channel();
        let parent = transport::Parent::new(parent_sock, move || {
            let _ = woke_tx.send(());
        })
        .unwrap();
        let viewer = transport::Viewer::new(viewer_sock, || {}).unwrap();
        let mut client = Client::new(viewer);
        let timeout = Duration::from_secs(3);

        let w1 = WatchRule {
            id: "w1".into(),
            name: "TLS".into(),
            color_idx: 0,
            rule_json: serde_json::json!({"proto": "TLS"}),
            matcher: WatchMatcher {
                groups: vec![vec![vec![WatchTerm {
                    negated: false,
                    pred: WatchPred::Protocol("TLS".into()),
                }]]],
            },
        };
        let w2 = WatchRule {
            id: "w2".into(),
            name: "DNS".into(),
            color_idx: 1,
            rule_json: serde_json::json!({"proto": "DNS"}),
            matcher: WatchMatcher {
                groups: vec![vec![vec![WatchTerm {
                    negated: false,
                    pred: WatchPred::Protocol("DNS".into()),
                }]]],
            },
        };

        // has_snapshot is false before observing any snapshot.
        assert!(!client.has_snapshot());

        // First sync_watches sends Command::SyncWatches with initial zero acks.
        client.sync_watches(vec![w1.clone()]);
        woke_rx.recv_timeout(timeout).unwrap();
        assert!(matches!(
            parent.next().unwrap(),
            Some(Command::SyncWatches {
                ref watches,
                ack_unpin_seq: 0,
                ack_pin_seq: 0,
            }) if watches == &[w1.clone()]
        ));

        // Identical watches + identical acks are deduplicated and do NOT re-send.
        client.sync_watches(vec![w1.clone()]);
        assert!(parent.next().unwrap().is_none());

        // Updated watches send a fresh Command::SyncWatches.
        client.sync_watches(vec![w1.clone(), w2.clone()]);
        woke_rx.recv_timeout(timeout).unwrap();
        assert!(matches!(
            parent.next().unwrap(),
            Some(Command::SyncWatches {
                ref watches,
                ack_unpin_seq: 0,
                ack_pin_seq: 0,
            }) if watches == &[w1.clone(), w2.clone()]
        ));

        // focus_watch_seq delivers focus_watch_rule + front=true once per monotonic increment.
        let mut fx1 = Effects::default();
        client.observe(
            Snapshot {
                focus_watch_rule: Some(serde_json::json!({"proto": "TLS"})),
                focus_watch_seq: 1,
                ..Default::default()
            },
            &mut fx1,
        );
        assert_eq!(fx1.focus_watch_rule, Some(serde_json::json!({"proto": "TLS"})));
        assert!(fx1.front);

        // Duplicate or regressed focus_watch_seq does not re-trigger.
        let mut fx_dup = Effects::default();
        client.observe(
            Snapshot {
                focus_watch_rule: Some(serde_json::json!({"proto": "TLS"})),
                focus_watch_seq: 1,
                ..Default::default()
            },
            &mut fx_dup,
        );
        assert_eq!(fx_dup.focus_watch_rule, None);
        assert!(!fx_dup.front);

        let mut fx_stale = Effects::default();
        client.observe(
            Snapshot {
                focus_watch_rule: Some(serde_json::json!({"proto": "DNS"})),
                focus_watch_seq: 0,
                ..Default::default()
            },
            &mut fx_stale,
        );
        assert_eq!(fx_stale.focus_watch_rule, None);
        assert!(!fx_stale.front);

        // unpin_watch_seq delivers unpinned_watch_ids once without forcing front.
        let mut unpin1 = Effects::default();
        client.observe(
            Snapshot {
                unpinned_watch_ids: vec!["w1".into()],
                unpin_watch_seq: 1,
                focus_watch_seq: 1,
                ..Default::default()
            },
            &mut unpin1,
        );
        assert_eq!(unpin1.unpinned_watch_ids, vec!["w1".to_owned()]);
        assert!(!unpin1.front);

        // Duplicate unpin_watch_seq is ignored; higher seq delivers new unpins.
        let mut unpin_dup = Effects::default();
        client.observe(
            Snapshot {
                unpinned_watch_ids: vec!["w1".into()],
                unpin_watch_seq: 1,
                focus_watch_seq: 1,
                ..Default::default()
            },
            &mut unpin_dup,
        );
        assert!(unpin_dup.unpinned_watch_ids.is_empty());

        let mut unpin2 = Effects::default();
        client.observe(
            Snapshot {
                unpinned_watch_ids: vec!["w1".into(), "w2".into()],
                unpin_watch_seq: 2,
                focus_watch_seq: 2,
                focus_watch_rule: Some(serde_json::json!({"proto": "DNS"})),
                ..Default::default()
            },
            &mut unpin2,
        );
        assert_eq!(
            unpin2.unpinned_watch_ids,
            vec!["w1".to_owned(), "w2".to_owned()]
        );
        assert_eq!(
            unpin2.focus_watch_rule,
            Some(serde_json::json!({"proto": "DNS"}))
        );
        assert!(unpin2.front);
        assert!(client.has_snapshot());

        // pin_watch_seq delivers menu_pinned_rules once without forcing front, ignoring dup/stale seq.
        let mut pin1 = Effects::default();
        client.observe(
            Snapshot {
                unpin_watch_seq: 2,
                focus_watch_seq: 2,
                pin_watch_seq: 1,
                menu_pinned_rules: vec![w2.clone()],
                ..Default::default()
            },
            &mut pin1,
        );
        assert_eq!(pin1.menu_pinned_rules, vec![w2.clone()]);
        assert!(!pin1.front);

        let mut pin_dup = Effects::default();
        client.observe(
            Snapshot {
                unpin_watch_seq: 2,
                focus_watch_seq: 2,
                pin_watch_seq: 1,
                menu_pinned_rules: vec![w2.clone()],
                ..Default::default()
            },
            &mut pin_dup,
        );
        assert!(pin_dup.menu_pinned_rules.is_empty());

        let mut pin_stale = Effects::default();
        client.observe(
            Snapshot {
                unpin_watch_seq: 2,
                focus_watch_seq: 2,
                pin_watch_seq: 0,
                menu_pinned_rules: vec![w1.clone()],
                ..Default::default()
            },
            &mut pin_stale,
        );
        assert!(pin_stale.menu_pinned_rules.is_empty());

        // Even with identical watches vec, advancing unpin_watch_seq/pin_watch_seq resends SyncWatches with new acks.
        client.sync_watches(vec![w1.clone(), w2.clone()]);
        woke_rx.recv_timeout(timeout).unwrap();
        assert!(matches!(
            parent.next().unwrap(),
            Some(Command::SyncWatches {
                ref watches,
                ack_unpin_seq: 2,
                ack_pin_seq: 1,
            }) if watches == &[w1.clone(), w2.clone()]
        ));

        // Repeating with identical watches AND identical acks deduplicates again.
        client.sync_watches(vec![w1, w2]);
        assert!(parent.next().unwrap().is_none());
    }

    #[test]
    fn stop_ack_prevents_stopping_wedge_and_stale_idle_close_race() {
        use std::{os::unix::net::UnixStream, sync::mpsc, time::Duration};

        let (parent_sock, viewer_sock) = UnixStream::pair().unwrap();
        let (woke_tx, woke_rx) = mpsc::channel();
        let parent = transport::Parent::new(parent_sock, move || {
            let _ = woke_tx.send(());
        })
        .unwrap();
        let viewer = transport::Viewer::new(viewer_sock, || {}).unwrap();
        let mut client = Client::new(viewer);
        let timeout = Duration::from_secs(3);

        // Start in Live state.
        let mut effects = Effects::default();
        client.observe(
            Snapshot {
                session: "s-race".into(),
                phase: Phase::Live,
                ..Default::default()
            },
            &mut effects,
        );
        // Viewer sends stop_then_close -> op = 1.
        client.stop_then_close().unwrap();
        woke_rx.recv_timeout(timeout).unwrap();
        assert!(matches!(
            parent.next().unwrap(),
            Some(Command::Stop { save: true, op: 1 })
        ));
        assert_eq!(client.phase(), CapturePhase::Stopping);

        // Stale Idle snapshot (stop_ack = 0 < pending_stop_op = 1) arrives before
        // daemon processed Stop { save: true, op: 1 }: must NOT clear closing/stop_for_save!
        client.observe(
            Snapshot {
                session: "s-race".into(),
                phase: Phase::Idle,
                saved: None,
                stop_ack: 0,
                ..Default::default()
            },
            &mut effects,
        );
        assert_eq!(client.phase(), CapturePhase::Stopping);
        assert!(client.stop_for_save);
        assert!(!client.can_close);

        // Daemon processes Stop { save: true, op: 1 } and enters Saving with stop_ack = 1.
        client.observe(
            Snapshot {
                session: "s-race".into(),
                phase: Phase::Saving,
                stop_ack: 1,
                ..Default::default()
            },
            &mut effects,
        );
        assert_eq!(client.phase(), CapturePhase::Stopping);
        assert!(client.stop_for_save);
        assert!(!client.can_close);

        // Save completes: Idle + stop_ack = 1 + saved path -> clears closing/stop_for_save and allows close.
        client.observe(
            Snapshot {
                session: "s-race".into(),
                phase: Phase::Idle,
                saved: Some(std::path::PathBuf::from("/tmp/saved.pcapng")),
                stop_ack: 1,
                ..Default::default()
            },
            &mut effects,
        );
        assert_eq!(client.phase(), CapturePhase::Idle);
        assert!(!client.stop_for_save);
        assert!(client.can_close);

        // Second case: calling stop(false) while already Idle still clears `closing` once stop_ack arrives.
        client.can_close = false;
        client.stop_discard_then_close().unwrap();
        woke_rx.recv_timeout(timeout).unwrap();
        assert!(matches!(
            parent.next().unwrap(),
            Some(Command::Stop { save: false, op: 2 })
        ));
        assert_eq!(client.phase(), CapturePhase::Stopping);
        client.observe(
            Snapshot {
                session: "s-race".into(),
                phase: Phase::Idle,
                stop_ack: 2,
                ..Default::default()
            },
            &mut effects,
        );
        assert_eq!(client.phase(), CapturePhase::Idle);
        assert!(!client.stop_for_discard);
        assert!(client.can_close);
    }

    #[test]
    fn pump_surfaces_menu_bar_style_change_before_sending_preferences() {
        use std::{os::unix::net::UnixStream, sync::mpsc, time::Duration};

        let (parent_sock, viewer_sock) = UnixStream::pair().unwrap();
        let (parent_woke_tx, parent_woke_rx) = mpsc::channel();
        let (viewer_woke_tx, viewer_woke_rx) = mpsc::channel();
        let parent = transport::Parent::new(parent_sock, move || {
            let _ = parent_woke_tx.send(());
        })
        .unwrap();
        let viewer = transport::Viewer::new(viewer_sock, move || {
            let _ = viewer_woke_tx.send(());
        })
        .unwrap();
        let mut client = Client::new(viewer);
        let timeout = Duration::from_secs(3);

        // Menu bar cycled style to DualRate (style_seq = 1) while workbench was closed.
        parent
            .send(&Snapshot {
                style: Some(MenuBarStyle::DualRate),
                style_seq: 1,
                ..Default::default()
            })
            .unwrap();
        viewer_woke_rx.recv_timeout(timeout).unwrap();

        // Reopened workbench still holds stale TotalRate in its settings on the first pump().
        let effects = client.pump(MenuBarStyle::TotalRate, true, 2);
        assert_eq!(effects.style_changed, Some(MenuBarStyle::DualRate));
        parent_woke_rx.recv_timeout(timeout).unwrap();
        // Viewer echoes DualRate (not stale TotalRate) with ack_style_seq = 1.
        assert!(matches!(
            parent.next().unwrap(),
            Some(Command::Preferences {
                speed: true,
                style: Some(MenuBarStyle::DualRate),
                show_menu_bar: true,
                reserve_gib: 2,
                ack_style_seq: 1,
            })
        ));

        // Duplicate Snapshot with same style_seq must not re-fire style_changed.
        let mut dup = Effects::default();
        client.observe(
            Snapshot {
                style: Some(MenuBarStyle::DualRate),
                style_seq: 1,
                ..Default::default()
            },
            &mut dup,
        );
        assert_eq!(dup.style_changed, None);
    }

    #[test]
    fn open_file_seq_delivers_path_once_and_ignores_cleared_payload() {
        let mut client = Client::new(transport::Viewer::queued_for_test(std::iter::empty()));

        // A sequence bump with open_file = None (after window reap) updates seq without triggering.
        let mut empty = Effects::default();
        client.observe(
            Snapshot {
                open_file: None,
                open_file_seq: 1,
                ..Default::default()
            },
            &mut empty,
        );
        assert_eq!(empty.open_file, None);
        assert!(!empty.front);

        // A new open_file_seq delivers the file path and requests front once.
        let mut first = Effects::default();
        client.observe(
            Snapshot {
                open_file: Some("/tmp/capture.pcapng".into()),
                open_file_seq: 2,
                ..Default::default()
            },
            &mut first,
        );
        assert_eq!(first.open_file.as_deref(), Some("/tmp/capture.pcapng"));
        assert!(first.front);

        // Duplicate or regressed sequence does not re-open the file.
        let mut dup = Effects::default();
        client.observe(
            Snapshot {
                open_file: Some("/tmp/capture.pcapng".into()),
                open_file_seq: 2,
                ..Default::default()
            },
            &mut dup,
        );
        assert_eq!(dup.open_file, None);
        assert!(!dup.front);
    }

    #[test]
    fn close_is_detach_distinguishes_suspend_from_user_close_paths() {
        let mut client = Client::new(transport::Viewer::queued_for_test(std::iter::empty()));
        let mut fx = Effects::default();

        client.suspend = Some(77);
        client.observe(
            Snapshot {
                phase: Phase::Live,
                suspended: 77,
                ..Default::default()
            },
            &mut fx,
        );
        assert!(client.can_close);
        assert!(client.close_is_detach);

        client.can_close = false;
        client.close_ticket = Some(88);
        client.observe(
            Snapshot {
                phase: Phase::Idle,
                forgotten: 88,
                ..Default::default()
            },
            &mut fx,
        );
        assert!(client.can_close);
        assert!(!client.close_is_detach);

        client.can_close = false;
        client.close_is_detach = true;
        client.stop_for_discard = true;
        client.observe(
            Snapshot {
                phase: Phase::Idle,
                ..Default::default()
            },
            &mut fx,
        );
        assert!(client.can_close);
        assert!(!client.close_is_detach);
    }
}
