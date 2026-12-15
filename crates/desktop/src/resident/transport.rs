//! Only an inherited socket pair. There is no listening address, no helper
//! installation and no IPC endpoint accepting third-party clients.
use super::{Command, Snapshot};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    borrow::Borrow,
    io::{self, Read, Write},
    marker::PhantomData,
    net::Shutdown,
    os::unix::{
        io::{AsRawFd, FromRawFd, OwnedFd},
        net::UnixStream,
    },
    process::{Child, Stdio},
    sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    thread,
};
pub(super) const VIEWER_BURST: usize = 8;
const LIMIT: usize = 512 * 1024;
const CHANNEL: &str = "PROTOCOL_ANALYZER_MENU_CHILD";
fn encode_frame(v: &impl Serialize) -> Result<Vec<u8>, String> {
    // Encode once for both admission and the socket writer. No second copy
    // of the row strings is needed while a snapshot waits in the queue.
    let mut frame = vec![0; 4];
    serde_json::to_writer(&mut frame, v).map_err(|e| e.to_string())?;
    let len = frame.len() - 4;
    if len == 0 || len > LIMIT {
        return Err("当前筛选和视图过大，请减少规则后再试。".into());
    }
    frame[..4].copy_from_slice(&(len as u32).to_be_bytes());
    Ok(frame)
}
fn read_frame<T: DeserializeOwned>(stream: &mut impl Read) -> io::Result<T> {
    let mut size = [0; 4];
    stream.read_exact(&mut size)?;
    let len = u32::from_be_bytes(size) as usize;
    if len == 0 || len > LIMIT {
        return Err(io::Error::other("窗口状态长度无效"));
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}
pub(super) struct Channel<O, I> {
    tx: SyncSender<Vec<u8>>,
    output: PhantomData<fn(O)>,
    rx: Receiver<I>,
    socket: UnixStream,
}
impl<O, I> Drop for Channel<O, I> {
    fn drop(&mut self) {
        let _ = self.socket.shutdown(Shutdown::Both);
    }
}
impl<O: Serialize + Send + 'static, I: DeserializeOwned + Send + 'static> Channel<O, I> {
    pub(super) fn new(socket: UnixStream, wake: impl Fn() + Send + 'static) -> io::Result<Self> {
        Self::new_with_hook(socket, move |_: &I| {}, wake)
    }

    pub(super) fn new_with_hook(
        socket: UnixStream,
        mut inspect: impl FnMut(&I) + Send + 'static,
        wake: impl Fn() + Send + 'static,
    ) -> io::Result<Self> {
        let (tx, outgoing) = mpsc::sync_channel::<Vec<u8>>(4);
        let (incoming, rx) = mpsc::sync_channel::<I>(VIEWER_BURST);
        let mut writer = socket.try_clone()?;
        let mut reader = socket.try_clone()?;
        thread::Builder::new()
            .name("capture-control-out".into())
            .spawn(move || {
                while let Ok(value) = outgoing.recv() {
                    if writer.write_all(&value).is_err() {
                        break;
                    }
                }
                let _ = writer.shutdown(Shutdown::Both);
            })?;
        thread::Builder::new()
            .name("capture-control-in".into())
            .spawn(move || {
                while let Ok(value) = read_frame::<I>(&mut reader) {
                    inspect(&value);
                    if incoming.send(value).is_err() {
                        break;
                    }
                    wake();
                }
                drop(incoming);
                wake();
            })?;
        Ok(Self {
            tx,
            output: PhantomData,
            rx,
            socket,
        })
    }
    pub(super) fn send(&self, message: impl Borrow<O>) -> Result<(), String> {
        let frame = encode_frame(message.borrow())?;
        self.tx.try_send(frame).map_err(|e| match e {
            TrySendError::Full(_) => "正在处理上一项操作，请稍后重试。".into(),
            TrySendError::Disconnected(_) => "菜单栏与窗口的连接已断开。".into(),
        })
    }
    pub(super) fn next(&self) -> Result<Option<I>, String> {
        match self.rx.try_recv() {
            Ok(v) => Ok(Some(v)),
            Err(TryRecvError::Empty) => Ok(None),
            Err(_) => Err("窗口与录制进程的连接已断开。".into()),
        }
    }
}
pub(super) type Parent = Channel<Snapshot, Command>;
pub(super) type Viewer = Channel<Command, Snapshot>;
pub(super) fn launch(args: &[std::ffi::OsString], wake: fn()) -> io::Result<(Parent, Child)> {
    let (parent, child) = UnixStream::pair()?;
    let channel = Parent::new(parent, wake)?;
    let child = std::process::Command::new(std::env::current_exe()?)
        .args(args)
        .env(CHANNEL, std::process::id().to_string())
        .stdin(Stdio::from(OwnedFd::from(child)))
        .spawn()?;
    Ok((channel, child))
}
pub(super) fn in_viewer() -> bool {
    std::env::var_os(CHANNEL).is_some()
}
fn snapshot_needs_window_wake(
    snapshot: &Snapshot,
    last_front: &mut u64,
    last_minute: &mut u64,
    last_quit: &mut u64,
) -> bool {
    let needs_wake = (snapshot.front != 0 && snapshot.front != *last_front)
        || (snapshot.minute != 0 && snapshot.minute != *last_minute)
        || (snapshot.quit != 0 && snapshot.quit != *last_quit);
    *last_front = snapshot.front;
    *last_minute = snapshot.minute;
    *last_quit = snapshot.quit;
    needs_wake
}

pub(super) fn attach(ctx: &eframe::egui::Context) -> io::Result<Viewer> {
    let parent = std::env::var(CHANNEL)
        .ok()
        .and_then(|s| s.parse::<i32>().ok());
    if parent != Some(unsafe { libc::getppid() }) {
        return Err(io::Error::other("无法验证窗口所属的录制进程"));
    }
    // Duplicate, do not take ownership of Rust's stdin handle, and prevent
    // any future subprocess from inheriting this channel via stdin.
    let fd = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let (mut uid, mut gid) = (0u32, 0u32);
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0
        || uid != unsafe { libc::geteuid() }
    {
        return Err(io::Error::other("录制进程必须与工作台使用相同的用户"));
    }
    let null = std::fs::File::open("/dev/null")?;
    if unsafe { libc::dup2(null.as_raw_fd(), 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let ctx = ctx.clone();
    let mut last_front = 0u64;
    let mut last_minute = 0u64;
    let mut last_quit = 0u64;
    Viewer::new_with_hook(
        stream,
        move |snapshot: &Snapshot| {
            let needs_wake = snapshot_needs_window_wake(
                snapshot,
                &mut last_front,
                &mut last_minute,
                &mut last_quit,
            );
            if needs_wake {
                #[cfg(not(test))]
                crate::platform_window::wake_mac_window_to_front_from_any_thread();
            }
        },
        move || ctx.request_repaint(),
    )
}
#[cfg(test)]
impl Viewer {
    pub(super) fn queued_for_test(snapshots: impl Iterator<Item = Snapshot>) -> Self {
        let (socket, _) = UnixStream::pair().unwrap();
        let (tx, _) = mpsc::sync_channel(1);
        let (incoming, rx) = mpsc::sync_channel(VIEWER_BURST);
        for update in snapshots {
            incoming.try_send(update).unwrap();
        }
        Self {
            tx,
            output: PhantomData,
            rx,
            socket,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_and_large_snapshots_wake_both_ends_without_polling() {
        let (parent, viewer) = UnixStream::pair().unwrap();
        let (a, recorder_woke) = mpsc::channel();
        let (b, viewer_woke) = mpsc::channel();
        let parent = Parent::new(parent, move || {
            let _ = a.send(());
        })
        .unwrap();
        let viewer = Viewer::new(viewer, move || {
            let _ = b.send(());
        })
        .unwrap();
        let deadline = std::time::Duration::from_secs(3);
        viewer.send(Command::Mark).unwrap();
        recorder_woke.recv_timeout(deadline).unwrap();
        assert!(matches!(parent.next(), Ok(Some(Command::Mark))));
        let snapshot = Snapshot {
            warn: Some("x".repeat(300 * 1024)),
            ..Default::default()
        };
        parent.send(&snapshot).unwrap();
        viewer_woke.recv_timeout(deadline).unwrap();
        assert_eq!(viewer.next().unwrap(), Some(snapshot));
    }

    #[test]
    fn older_publications_and_resume_points_have_safe_defaults() {
        let legacy_snapshot: Snapshot = serde_json::from_value(serde_json::json!({
            "session": "", "interface": "", "request": 0, "phase": "Idle",
            "publication": null, "markers": [], "failed": null, "saved": null,
            "save_error": null, "warn": null, "suspended": 0, "forgotten": 0,
            "resume": null, "front": 0, "minute": 0, "quit": 0
        }))
        .unwrap();
        assert_eq!(legacy_snapshot.open_file, None);
        assert_eq!(legacy_snapshot.open_file_seq, 0);
        let publication: super::super::Publication = serde_json::from_value(serde_json::json!({
            "location": {"scratch": "index", "original": "capture", "dir_id": [0,1], "file_id": [0,2]},
            "frames": 1, "bytes": 128, "sections": [], "sealed": false
        })).unwrap();
        assert!(publication.tail_rows.is_empty());
        let resume: super::super::Resume = serde_json::from_value(serde_json::json!({
            "view":[0.0,1.0], "follow":true, "section":0, "page":"packets",
            "filter":null, "search":"", "lanes":[], "scope":"All", "expanded":false,
            "comparison":false, "dimension":"Subject", "replay":false, "playhead":1.0,
            "inspector":false, "show_all":false, "origin":0
        }))
        .unwrap();
        assert!(
            !resume.filter_panel_open && !resume.inspector_embedded && !resume.timeline_bytes_mode
        );
        let updated = super::super::Resume {
            filter_panel_open: true,
            inspector_embedded: true,
            timeline_bytes_mode: true,
            ..resume
        };
        let frame = encode_frame(&updated).unwrap();
        assert_eq!(
            read_frame::<super::super::Resume>(&mut frame.as_slice()).unwrap(),
            updated
        );
    }

    #[test]
    fn sleeping_viewer_is_woken_by_both_data_and_disconnect() {
        let ctx = eframe::egui::Context::default();
        let (tx, rx) = mpsc::channel();
        ctx.set_request_repaint_callback(move |_| {
            let _ = tx.send(());
        });
        let settle = || {
            for _ in 0..3 {
                let _ = ctx.run(Default::default(), |_| {});
            }
            while rx.try_recv().is_ok() {}
        };
        let (mut publisher, socket) = UnixStream::pair().unwrap();
        let repaint = ctx.clone();
        let viewer = Viewer::new(socket, move || repaint.request_repaint()).unwrap();
        settle();
        publisher
            .write_all(&encode_frame(&Snapshot::default()).unwrap())
            .unwrap();
        rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        assert!(viewer.next().unwrap().is_some());
        settle();
        drop(publisher);
        rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        assert!(viewer.next().is_err());
    }

    #[test]
    fn transport_rejects_oversize_corruption_and_partial_frames() {
        let bytes = encode_frame(&Command::Stop { save: true, op: 1 }).unwrap();
        let mut input = bytes.as_slice();
        assert!(matches!(
            read_frame::<Command>(&mut input).unwrap(),
            Command::Stop { save: true, op: 1 }
        ));
        for end in 0..bytes.len() {
            assert!(read_frame::<Command>(&mut &bytes[..end]).is_err())
        }
        assert!(read_frame::<Command>(&mut &[255, 255, 255, 255][..]).is_err());
        assert!(encode_frame(&"x".repeat(LIMIT)).is_err());
    }

    #[test]
    fn quit_front_and_minute_counters_each_trigger_window_wake_once() {
        let (mut last_front, mut last_minute, mut last_quit) = (0u64, 0u64, 0u64);
        let idle = Snapshot::default();
        assert!(!snapshot_needs_window_wake(
            &idle,
            &mut last_front,
            &mut last_minute,
            &mut last_quit
        ));

        let front1 = Snapshot {
            front: 1,
            ..Default::default()
        };
        assert!(snapshot_needs_window_wake(
            &front1,
            &mut last_front,
            &mut last_minute,
            &mut last_quit
        ));
        assert!(!snapshot_needs_window_wake(
            &front1,
            &mut last_front,
            &mut last_minute,
            &mut last_quit
        ));

        let minute1 = Snapshot {
            front: 1,
            minute: 1,
            ..Default::default()
        };
        assert!(snapshot_needs_window_wake(
            &minute1,
            &mut last_front,
            &mut last_minute,
            &mut last_quit
        ));

        let quit1 = Snapshot {
            front: 1,
            minute: 1,
            quit: 1,
            ..Default::default()
        };
        assert!(snapshot_needs_window_wake(
            &quit1,
            &mut last_front,
            &mut last_minute,
            &mut last_quit
        ));
        assert!(!snapshot_needs_window_wake(
            &quit1,
            &mut last_front,
            &mut last_minute,
            &mut last_quit
        ));
    }
}
