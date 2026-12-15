//! One-shot PKTAP capture. The GUI remains unprivileged; a fixed system
//! supervisor owns exactly one tcpdump and watches the lifetime pipe.
use crate::{
    live_tail::{extract_live_tail_row, merge_tail_rows, LiveTailRow, IPC_TAIL_BATCH_LIMIT},
    local_viewport::{ActiveRecording, ActiveWindow},
    remote::feed::SourceId,
};
use protocol_analyzer_core::{ObservedFrame, PktapStream, SourceMetadata, StopReason};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        io::AsRawFd,
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[path = "pktap_diagnostics.rs"]
mod diagnostics;
#[path = "pktap_spool.rs"]
mod spool;
const LIMIT: u64 = 4 * 1024 * 1024 * 1024;
const QUEUE: usize = 4096;
const QUEUE_BYTES: usize = 8 * 1024 * 1024;
const POLL_BYTES: usize = 4 * 1024 * 1024;
const STDERR_LIMIT: usize = 16 * 1024;
// Only fixed code is passed to perl. User data are separate argv elements.
// The child cannot retain the control pipe. EOF or a byte requests SIGTERM;
// after five seconds SIGKILL bounds a stalled child and reports failure.
const WATCHDOG: &str = r#"use strict; use warnings; use POSIX ':sys_wait_h'; use IO::Select; my $pid=fork(); defined($pid) or die 'fork'; if (!$pid) { $SIG{INT}='DEFAULT'; $SIG{TERM}='DEFAULT'; my $signals=POSIX::SigSet->new(POSIX::SIGINT,POSIX::SIGTERM); POSIX::sigprocmask(POSIX::SIG_UNBLOCK,$signals)==0 or die 'signal mask'; open STDIN, '<', '/dev/null' or die 'stdin'; my @args=('-i', $ARGV[0], '-B', '4096', '--immediate-mode', '-U', '-w', '-'); push @args, ('--', $ARGV[1]) if length $ARGV[1]; exec '/usr/sbin/tcpdump', @args or die 'exec'; } close STDOUT; my $s=IO::Select->new(\*STDIN); my $stop=0; my $when=0; while (1) { my $r=waitpid($pid,WNOHANG); if ($r==$pid) { exit(($? & 127) ? 128+($? & 127) : ($? >> 8)); } if (!$stop && $s->can_read(0.5)) { my $n=sysread(STDIN,my $b,1); $stop=1; $when=time(); kill 'TERM',$pid; } if ($stop && time()-$when>=5) { kill 'KILL',$pid; waitpid($pid,0); exit 124; } select undef,undef,undef,0.05 if $stop; }"#;

// The shell receives only fixed code and individually quoted argv values.
// The default macOS local stream stalls after ~8 KiB on a slow write.
// Ask for at most 4 MiB (falling back to 2 MiB) on this sender only, after the explicit handshake.
// The existing system limit is a safe fallback. No new queue or system setting.
const SOCKET_SETUP: &str = include_str!("pktap_socket.pl");
const APPLESCRIPT: &str =
    "on run argv\n do shell script (item 1 of argv) with administrator privileges\nend run";

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}
fn privileged_command(path: &str, interface: &str, filter: &str) -> String {
    let code = format!("{SOCKET_SETUP}{WATCHDOG}");
    [
        "/usr/bin/env",
        "-i",
        "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
        "/usr/bin/perl",
        "-e",
        &code,
        "--",
        path,
        interface,
        filter,
    ]
    .into_iter()
    .map(shell_quote)
    .collect::<Vec<_>>()
    .join(" ")
}
fn read_marker(peer: &mut UnixStream) -> io::Result<u8> {
    // Darwin can inherit O_NONBLOCK from the listener. A timeout alone does
    // not clear it, and would let delayed PCAPNG headers fail with EAGAIN.
    peer.set_nonblocking(false)?;
    peer.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut marker = [0];
    peer.read_exact(&mut marker)?;
    peer.set_read_timeout(None)?;
    Ok(marker[0])
}

struct SocketDir(PathBuf);
impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("s"));
        let _ = fs::remove_dir(&self.0);
    }
}
fn socket_listener() -> io::Result<(SocketDir, UnixListener)> {
    for i in 0..100u32 {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = PathBuf::from(format!("/tmp/pa-{}-{n:x}-{i}", std::process::id()));
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                let guard = SocketDir(dir);
                let listener = UnixListener::bind(guard.0.join("s"))?;
                listener.set_nonblocking(true)?;
                return Ok((guard, listener));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "socket directory unavailable",
    ))
}
fn root_peer(stream: &UnixStream) -> bool {
    unsafe extern "C" {
        fn getpeereid(fd: i32, uid: *mut u32, gid: *mut u32) -> i32;
    }
    let (mut uid, mut gid) = (u32::MAX, u32::MAX);
    unsafe { getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) == 0 && uid == 0 }
}

#[derive(Debug)]
pub(crate) struct Recording {
    dir: PathBuf,
    pub path: PathBuf,
    managed: bool,
}
impl Drop for Recording {
    fn drop(&mut self) {
        if self.managed {
            return;
        }
        let _ = fs::remove_file(&self.path);
        let _ = fs::remove_dir(&self.dir);
    }
}
#[cfg(any(test, feature = "qa-resident"))]
pub(crate) fn test_recording() -> (Arc<Recording>, File) {
    recording().unwrap()
}
fn recording() -> io::Result<(Arc<Recording>, File)> {
    let base = std::env::temp_dir();
    for i in 0..100u32 {
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = base.join(format!(
            "protocol-analyzer-pktap-{}-{t}-{i}",
            std::process::id()
        ));
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                let path = dir.join("capture.pcapng");
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)
                {
                    Ok(f) => {
                        return Ok((
                            Arc::new(Recording {
                                dir,
                                path,
                                managed: false,
                            }),
                            f,
                        ))
                    }
                    Err(e) => {
                        let _ = fs::remove_dir(&dir);
                        return Err(e);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "cannot allocate private capture directory",
    ))
}
fn valid_interface(s: &str) -> bool {
    ["en", "lo"].iter().any(|p| {
        s.strip_prefix(p)
            .is_some_and(|n| !n.is_empty() && n.len() <= 4 && n.bytes().all(|b| b.is_ascii_digit()))
    })
}
fn validate(interface: &str, filter: &str, interfaces: &[String]) -> Result<(), String> {
    if !valid_interface(interface) || !interfaces.iter().any(|s| s == interface) {
        return Err("请选择已枚举的 enN 或 loN 接口".into());
    }
    let f = filter.trim();
    if f.len() > 1024 || f.starts_with('-') || f.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err("BPF 过滤表达式不能超过 1024 字节，也不能以短横线开头或包含控制字符".into());
    }
    Ok(())
}
const TEE_BUFFER: usize = 64 * 1024;
struct Tee<R> {
    inner: io::BufReader<R>,
    file: io::BufWriter<File>,
    written: u64,
}
impl<R: Read> Tee<R> {
    fn new(inner: R, file: File) -> Self {
        Self {
            inner: io::BufReader::with_capacity(TEE_BUFFER, inner),
            file: io::BufWriter::with_capacity(TEE_BUFFER, file),
            written: 0,
        }
    }
}
impl<R> Drop for Tee<R> {
    fn drop(&mut self) {
        let _ = self.file.flush();
    }
}
impl<R: Read> Read for Tee<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.written >= LIMIT {
            let _ = self.file.flush();
            return Err(io::Error::other("capture reached 4 GiB recording limit"));
        }
        let remaining = (LIMIT - self.written).min(buf.len() as u64) as usize;
        let n = match self.inner.read(&mut buf[..remaining]) {
            Ok(0) => {
                self.file.flush()?;
                return Ok(0);
            }
            Ok(n) => n,
            Err(e) => {
                let _ = self.file.flush();
                return Err(e);
            }
        };
        self.file.write_all(&buf[..n])?;
        self.written += n as u64;
        Ok(n)
    }
}

enum WorkerEvent {
    Frame(ObservedFrame, usize),
    End(Result<(), String>),
}
struct CommittedRecording {
    recording: Arc<ActiveRecording>,
    window: ActiveWindow,
}
type Wake = Arc<dyn Fn() + Send + Sync>;
#[derive(Default)]
struct PagedProgress {
    latest: Option<CommittedRecording>,
    sealed: Option<CommittedRecording>,
    wake: Option<Wake>,
}
impl PagedProgress {
    fn take(&mut self, reason: Option<&StopReason>) -> Option<CommittedRecording> {
        match reason {
            None => self.latest.take(),
            Some(StopReason::Failed(_)) => {
                self.sealed = None;
                self.latest.take()
            }
            Some(_) => {
                // Sealing adds no frames. Transfer only rows not already
                // consumed, and only once the child has exited successfully.
                let latest = self.latest.take();
                let Some(mut sealed) = self.sealed.take() else {
                    return latest;
                };
                if let Some(latest) = latest {
                    sealed.window.tail_rows = latest.window.tail_rows;
                }
                Some(sealed)
            }
        }
    }
}
#[derive(Clone, Default)]
struct PagedMailbox(Arc<Mutex<PagedProgress>>);

impl PagedMailbox {
    fn set_wake(&self, wake: Option<Wake>) {
        let mut progress = self.0.lock().unwrap();
        progress.wake = wake.clone();
        let pending = progress.latest.is_some() || progress.sealed.is_some();
        drop(progress);
        // A first commit can win the race with hook installation.
        if pending {
            if let Some(wake) = wake {
                wake();
            }
        }
    }

    fn publish(&self, mut update: CommittedRecording) {
        let mut progress = self.0.lock().unwrap();
        if update.window.prefix.is_finished() {
            progress.sealed = Some(update);
        } else {
            if let Some(previous) = progress.latest.take() {
                update.window.tail_rows = merge_tail_rows(
                    &previous.window.tail_rows,
                    &update.window.tail_rows,
                    2 * IPC_TAIL_BATCH_LIMIT,
                )
                .into();
            }
            progress.latest = Some(update);
        }
        let wake = progress.wake.clone();
        drop(progress);
        if let Some(wake) = wake {
            wake();
        }
    }
}

impl super::CaptureController {
    pub(crate) fn set_pktap_wake(&self, wake: Option<Wake>) {
        if let Some(run) = &self.pktap {
            run.set_wake(wake);
        }
    }
}
struct PagedFeed {
    // Drop the SQLite ActiveIndex writer BEFORE `recording` (which retains the Scratch lease).
    index: protocol_analyzer_paged_history::active::ActiveIndex,
    recording: Arc<ActiveRecording>,
}
impl PagedFeed {
    fn prepare(
        original: Arc<Recording>,
        output: &File,
        capture_id: SourceId,
        source: SourceMetadata,
    ) -> Result<Self, String> {
        let (recording, index) = ActiveRecording::prepare(
            original,
            output.try_clone().map_err(|e| e.to_string())?,
            capture_id,
            source,
        )?;
        Ok(Self { index, recording })
    }
}
pub(super) struct Run {
    child: Child,
    events: Receiver<WorkerEvent>,
    dropped: Arc<AtomicU64>,
    queued_bytes: Arc<AtomicUsize>,
    pub recording: Arc<Recording>,
    pub source: SourceMetadata,
    pub count: usize,
    pub stopping: bool,
    end: Option<Result<(), String>>,
    diagnostic_rx: Receiver<Vec<u8>>,
    diagnostic: Option<Vec<u8>>,
    exit_seen: Option<Instant>,
    ready: Arc<AtomicBool>,
    cancelled: Arc<AtomicBool>,
    control: Arc<Mutex<Option<UnixStream>>>,
    capture_diagnostic: Arc<diagnostics::Report>,
    paged: Option<(SourceId, PagedMailbox)>,
    stop_requested: Arc<AtomicBool>,
}
pub(crate) fn managed_recording(
    reserved: &crate::recording_staging::ReservedCapture,
) -> io::Result<(Arc<Recording>, File)> {
    reserved.validate_active()?;
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&reserved.capture_pcapng)?;
    Ok((
        Arc::new(Recording {
            dir: reserved.directory.clone(),
            path: reserved.capture_pcapng.clone(),
            managed: true,
        }),
        file,
    ))
}
impl Run {
    fn set_wake(&self, wake: Option<Wake>) {
        if let Some((_, mailbox)) = &self.paged {
            mailbox.set_wake(wake);
        }
    }

    pub fn start(interface: &str, filter: &str, interfaces: &[String]) -> Result<Self, String> {
        Self::start_inner(interface, filter, interfaces, None, false)
    }
    pub fn start_bounded(
        interface: &str,
        filter: &str,
        interfaces: &[String],
    ) -> Result<Self, String> {
        Self::start_inner(interface, filter, interfaces, None, true)
    }
    pub(super) fn start_library(
        interface: &str,
        filter: &str,
        interfaces: &[String],
        reservation: &crate::recording_staging::ReservedCapture,
    ) -> Result<Self, String> {
        Self::start_inner(interface, filter, interfaces, Some(reservation), true)
    }
    pub fn start_managed(
        interface: &str,
        filter: &str,
        interfaces: &[String],
        reserved: &crate::recording_staging::ReservedCapture,
    ) -> Result<Self, String> {
        Self::start_inner(interface, filter, interfaces, Some(reserved), false)
    }
    fn start_inner(
        interface: &str,
        filter: &str,
        interfaces: &[String],
        reserved: Option<&crate::recording_staging::ReservedCapture>,
        bounded: bool,
    ) -> Result<Self, String> {
        validate(interface, filter, interfaces)?;
        let (recording, file) = match reserved {
            Some(reserved) => managed_recording(reserved),
            None => recording(),
        }
        .map_err(|e| format!("无法创建私有采集文件：{e}"))?;
        let source = SourceMetadata {
            backend: "Apple PKTAP / tcpdump".into(),
            interface: Some(interface.into()),
            clock: None,
        };
        let paged = bounded.then(|| (paged_source(interface), PagedMailbox::default()));
        let worker_paged = paged
            .clone()
            .map(|(source, mailbox)| (recording.clone(), source, mailbox));
        let worker_source = source.clone();
        let stop_requested = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop_requested);
        let (socket_dir, listener) =
            socket_listener().map_err(|e| format!("无法创建采集连接：{e}"))?;
        let path = socket_dir.0.join("s");
        let command = privileged_command(
            path.to_str().ok_or("无效采集连接路径")?,
            &format!("pktap,{interface}"),
            filter.trim(),
        );
        let mut cmd = Command::new("/usr/bin/osascript");
        cmd.args(["-e", APPLESCRIPT, "--", &command])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child =
            super::spawn_child(&mut cmd).map_err(|e| format!("无法启动系统授权：{e}"))?;
        let stderr = child.stderr.take().ok_or("无法读取系统授权结果")?;
        let (diagnostic_tx, diagnostic_rx) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let _ = diagnostic_tx.send(drain_diagnostics_with_ready(
                stderr,
                &AtomicBool::new(false),
            ));
        });
        let (tx, events) = mpsc::sync_channel(QUEUE);
        let dropped = Arc::new(AtomicU64::new(0));
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let ready = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        let control = Arc::new(Mutex::new(None));
        let capture_diagnostic = Arc::new(diagnostics::Report::default());
        let (cancel_worker, control_worker, ready_worker, diagnostic_worker, drops, bytes) = (
            Arc::clone(&cancelled),
            Arc::clone(&control),
            Arc::clone(&ready),
            Arc::clone(&capture_diagnostic),
            Arc::clone(&dropped),
            Arc::clone(&queued_bytes),
        );
        thread::spawn(move || {
            let _guard = socket_dir;
            let mut data = None;
            let mut diag = None;
            while !cancel_worker.load(Ordering::Acquire) && (data.is_none() || diag.is_none()) {
                match listener.accept() {
                    Ok((mut peer, _)) if root_peer(&peer) => match read_marker(&mut peer) {
                        Ok(b'D') if data.is_none() => data = Some(peer),
                        Ok(b'E') if diag.is_none() => diag = Some(peer),
                        _ => (),
                    },
                    Ok(_) => (),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25))
                    }
                    Err(_) => break,
                }
            }
            if cancel_worker.load(Ordering::Acquire) || data.is_none() || diag.is_none() {
                let _ = tx.send(WorkerEvent::End(Ok(())));
                return;
            }
            let data = data.unwrap();
            let paged = match worker_paged {
                Some((recording, source, mailbox)) => {
                    match PagedFeed::prepare(recording, &file, source, worker_source) {
                        Ok(feed) => Some((feed, mailbox)),
                        Err(error) => {
                            let _ = tx.send(WorkerEvent::End(Err(format!(
                                "无法准备本机采集索引：{error}"
                            ))));
                            return;
                        }
                    }
                }
                None => None,
            };
            {
                let mut slot = control_worker.lock().unwrap();
                if cancel_worker.load(Ordering::Acquire) {
                    let _ = tx.send(WorkerEvent::End(Ok(())));
                    return;
                }
                *slot = data.try_clone().ok();
                if slot.is_none() {
                    let _ = tx.send(WorkerEvent::End(Err("无法控制采集进程".into())));
                    return;
                }
                // Start only after both authenticated channels are connected.
                if cancel_worker.load(Ordering::Acquire)
                    || slot.as_mut().unwrap().write_all(b"G").is_err()
                {
                    slot.take();
                    let _ = tx.send(WorkerEvent::End(Err("采集启动已取消或连接失败".into())));
                    return;
                }
            }
            let report = Arc::clone(&diagnostic_worker);
            thread::spawn(move || {
                let result = drain_diagnostics_with_ready(diag.unwrap(), &ready_worker);
                diagnostic_worker.finish(result);
            });
            read_capture_input(data, file, tx, drops, bytes, paged, &worker_stop, &report);
        });
        Ok(Self {
            child,
            events,
            dropped,
            queued_bytes,
            recording,
            source,
            count: 0,
            stopping: false,
            end: None,
            diagnostic_rx,
            diagnostic: None,
            exit_seen: None,
            ready,
            cancelled,
            control,
            capture_diagnostic,
            paged,
            stop_requested,
        })
    }
    pub(super) fn paged_source(&self) -> Option<&SourceId> {
        self.paged.as_ref().map(|(source, _)| source)
    }
    pub(super) fn paged_event(
        &mut self,
        reason: Option<&StopReason>,
    ) -> Option<super::CaptureEvent> {
        let (_, progress) = self.paged.as_ref()?;
        let update = progress.0.lock().unwrap().take(reason)?;
        self.count = update.window.prefix.frames() as usize;
        Some(super::CaptureEvent::CommittedPaged {
            recording: update.recording,
            window: update.window,
        })
    }
    /// True only after tcpdump reports that it opened the selected capture.
    pub fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub(super) fn kernel_dropped(&self) -> Option<u64> {
        self.capture_diagnostic.dropped()
    }
    pub fn stop(&mut self) {
        self.stopping = true;
        self.stop_requested.store(true, Ordering::Release);
        self.cancelled.store(true, Ordering::Release);
        if let Some(mut socket) = self.control.lock().unwrap().take() {
            let _ = socket.write_all(&[1]);
        }
        if !self.ready() {
            // Closing the listener prevents a late authorization from starting capture.
            let _ = self.child.kill();
        }
    }
    pub fn poll(&mut self) -> (Vec<ObservedFrame>, Option<Result<(), String>>, u64) {
        let mut frames = Vec::new();
        let mut batch_bytes = 0usize;
        while frames.len() < 4096 && batch_bytes < POLL_BYTES {
            match self.events.try_recv() {
                Ok(WorkerEvent::Frame(f, size)) => {
                    self.queued_bytes.fetch_sub(size, Ordering::AcqRel);
                    batch_bytes = batch_bytes.saturating_add(size);
                    frames.push(f);
                }
                Ok(WorkerEvent::End(r)) => {
                    self.end = Some(r);
                    break;
                }
                Err(_) => break,
            }
        }
        self.count += frames.len();
        if self.end.as_ref().is_some_and(Result::is_err) {
            self.stop();
        }
        let exit = match self.child.try_wait() {
            Ok(x) => x,
            Err(e) => {
                self.stop();
                self.end = Some(Err(format!("无法等待采集进程：{e}")));
                None
            }
        };
        if exit.is_some() && self.exit_seen.is_none() {
            self.cancelled.store(true, Ordering::Release);
            self.exit_seen = Some(Instant::now());
        }
        if self.diagnostic.is_none() {
            match self.diagnostic_rx.try_recv() {
                Ok(bytes) => self.diagnostic = Some(bytes),
                Err(mpsc::TryRecvError::Disconnected) => self.diagnostic = Some(Vec::new()),
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        // Never block the UI on stderr. Normally EOF arrives with child exit;
        // tolerate a leaked inherited descriptor by continuing without stderr.
        let diagnostic_ready = (self.diagnostic.is_some()
            && (!self.ready() || self.capture_diagnostic.complete()))
            || self
                .exit_seen
                .is_some_and(|t| t.elapsed() >= Duration::from_secs(1));
        let finished = if let (Some(status), true) = (exit, self.end.is_some() && diagnostic_ready)
        {
            let result = self.end.take().unwrap();
            let mut combined = self.capture_diagnostic.diagnostics();
            combined.extend_from_slice(self.diagnostic.as_deref().unwrap_or_default());
            let process_ok = status.success();
            Some(match result {
                Err(error) => Err(classify_failure(
                    &combined,
                    Some(&error),
                    &status.to_string(),
                )),
                Ok(()) if process_ok => Ok(()),
                Ok(()) => Err(classify_failure(&combined, None, &status.to_string())),
            })
        } else {
            None
        };
        (frames, finished, self.dropped.load(Ordering::Relaxed))
    }
}
fn reap_child_bounded(child: &mut Child, grace: Duration) {
    let deadline = Instant::now() + grace;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
                thread::sleep(Duration::from_millis(10).min(deadline - now));
            }
            Err(_) => return,
        }
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        self.stop_requested.store(true, Ordering::Release);
        self.cancelled.store(true, Ordering::Release);
        if let Some(mut socket) = self
            .control
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = socket.write_all(&[1]);
        }
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            if !self.ready() {
                let _ = self.child.kill();
                let _ = self.child.wait();
            } else {
                reap_child_bounded(&mut self.child, Duration::from_millis(200));
            }
        }
    }
}
// Keep draining even after the cap so stderr backpressure cannot stall tcpdump.
#[cfg(test)]
fn drain_diagnostics<R: Read>(reader: R) -> Vec<u8> {
    drain_diagnostics_with_ready(reader, &AtomicBool::new(false))
}

fn drain_diagnostics_with_ready<R: Read>(mut reader: R, ready: &AtomicBool) -> Vec<u8> {
    let mut retained = Vec::new();
    let mut line = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                for &byte in &buf[..n] {
                    if byte == b'\n' {
                        if line
                            .windows(b"listening on ".len())
                            .any(|w| w == b"listening on ")
                        {
                            ready.store(true, Ordering::Release);
                        }
                        line.clear();
                    } else if line.len() < STDERR_LIMIT {
                        line.push(byte);
                    }
                }
                let keep = n.min(STDERR_LIMIT.saturating_sub(retained.len()));
                retained.extend_from_slice(&buf[..keep]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    retained
}

fn classify_failure(stderr: &[u8], stream_error: Option<&str>, status: &str) -> String {
    let text = String::from_utf8_lossy(stderr);
    let summary: String = text
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .take(1024)
        .collect();
    let lower = text.to_ascii_lowercase();
    if lower.contains("user canceled")
        || lower.contains("user cancelled")
        || lower.contains("(-128)")
    {
        return "已取消系统授权；原有数据保持不变".into();
    }
    if lower.contains("not authorized")
        || lower.contains("authorization denied")
        || lower.contains("authorization failed")
        || lower.contains("(-60005)")
    {
        return format!(
            "系统管理员授权未获通过：{}。请重新开始采集并完成系统认证。",
            summary.trim()
        );
    }
    let detail = if summary.trim().is_empty() {
        format!("进程状态：{status}")
    } else {
        summary.trim().to_string()
    };
    if let Some(error) = stream_error {
        format!(
            "原始采集流不完整：{error}；{detail}。已有报文仍可查看，原始录制不可作为完整文件保存。"
        )
    } else {
        format!("PKTAP 启动或过滤失败：{detail}。请检查接口、系统支持和 BPF 表达式。")
    }
}

fn frame_bytes(frame: &ObservedFrame) -> usize {
    let names = frame.attribution.as_ref().map_or(0, |a| {
        [&a.process, &a.effective_process]
            .into_iter()
            .filter_map(|p| p.as_ref().and_then(|p| p.name.as_ref()))
            .map(String::capacity)
            .sum::<usize>()
    });
    std::mem::size_of::<ObservedFrame>() + frame.observation.data.capacity() + names
}

fn enqueue_frame(
    frame: ObservedFrame,
    tx: &SyncSender<WorkerEvent>,
    drops: &AtomicU64,
    queued_bytes: &AtomicUsize,
) -> bool {
    let size = frame_bytes(&frame);
    if queued_bytes
        .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            n.checked_add(size).filter(|&v| v <= QUEUE_BYTES)
        })
        .is_err()
    {
        drops.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    match tx.try_send(WorkerEvent::Frame(frame, size)) {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            queued_bytes.fetch_sub(size, Ordering::AcqRel);
            drops.fetch_add(1, Ordering::Relaxed);
            true
        }
        Err(TrySendError::Disconnected(_)) => {
            queued_bytes.fetch_sub(size, Ordering::AcqRel);
            false
        }
    }
}

fn visit_stream<R: Read>(
    reader: R,
    mut visit: impl FnMut(ObservedFrame) -> Result<(), String>,
) -> Result<(), String> {
    let mut stream = PktapStream::new(reader);
    while let Some(frame) = stream.next_frame()? {
        visit(frame)?;
    }
    Ok(())
}

fn read_stream<R: Read>(
    reader: R,
    tx: SyncSender<WorkerEvent>,
    drops: Arc<AtomicU64>,
    queued_bytes: Arc<AtomicUsize>,
) {
    let result = visit_stream(reader, |frame| {
        if enqueue_frame(frame, &tx, &drops, &queued_bytes) {
            Ok(())
        } else {
            Err("capture receiver closed".into())
        }
    });
    let _ = tx.send(WorkerEvent::End(result));
}

fn read_capture_input<R: Read + Send + 'static>(
    input: R,
    output: File,
    tx: SyncSender<WorkerEvent>,
    drops: Arc<AtomicU64>,
    bytes: Arc<AtomicUsize>,
    paged: Option<(PagedFeed, PagedMailbox)>,
    stopped: &AtomicBool,
    report: &diagnostics::Report,
) {
    let Some((feed, progress)) = paged else {
        read_stream(Tee::new(input, output), tx, drops, bytes);
        return;
    };
    let result = stream_committed_pcapng(input, output, feed, stopped, report, |update| {
        progress.publish(update);
        Ok(())
    });
    let _ = tx.send(WorkerEvent::End(result));
    // The seal notification may have been handled before End was queued.
    let wake = progress.0.lock().unwrap().wake.clone();
    if let Some(wake) = wake {
        wake();
    }
}

fn batch_tail(base_frames: u64, batch: &[ObservedFrame]) -> Arc<[LiveTailRow]> {
    batch
        .iter()
        .enumerate()
        .skip(batch.len().saturating_sub(IPC_TAIL_BATCH_LIMIT))
        .filter_map(|(offset, frame)| {
            let packet_id = base_frames.checked_add(offset as u64 + 1)?;
            extract_live_tail_row(packet_id, &frame.observation)
        })
        .collect()
}

fn stream_committed_pcapng<R: Read + Send + 'static>(
    input: R,
    output: File,
    feed: PagedFeed,
    stopped: &AtomicBool,
    report: &diagnostics::Report,
    mut publish: impl FnMut(CommittedRecording) -> Result<(), String>,
) -> Result<(), String> {
    use protocol_analyzer_core::{FileStreamMetadata, Knowledge, MetadataOrigin, Quality};

    enum Event {
        Packet(ObservedFrame),
        End(Result<(), String>),
    }

    // Bind `recording` BEFORE `index` and keep it alive outside the work closure so
    // `index`, `decoder`, and `writer` always close their handles before `recording`
    // (which holds the Scratch lease) can drop on either success or error paths.
    let recording = feed.recording;
    let index = feed.index;
    let reader = index.decoder_handle().map_err(|e| e.to_string())?;
    let input_shutdown = (&input as &dyn std::any::Any)
        .downcast_ref::<UnixStream>()
        .and_then(|s| s.try_clone().ok());
    let (reader, writer) = spool::start(input, output, reader).map_err(|e| e.to_string())?;
    let (send, receive) = mpsc::sync_channel(512);
    let decoder = thread::spawn(move || {
        let result = visit_stream(
            std::io::BufReader::with_capacity(64 * 1024, reader),
            |frame| {
                send.send(Event::Packet(frame))
                    .map_err(|_| "active index receiver closed".to_owned())
            },
        );
        let _ = send.send(Event::End(result));
    });
    let mut batch = Vec::new();
    let mut buffered = 0;
    let mut first = true;
    let mut truncated = 0;
    let mut last_commit = Instant::now();
    let result = (|| {
        // Move `index` inside the closure so early `?` returns close SQLite before
        // we join the spool/decoder threads and drop `recording`.
        let mut index = index;
        let mut base_frames = 0;
        let mut commit = |index: &mut protocol_analyzer_paged_history::active::ActiveIndex,
                          batch: &mut Vec<ObservedFrame>| {
            let measured = ActiveRecording::measure(batch);
            recording.observe_batch(batch);
            let tail_rows = batch_tail(base_frames, batch);
            let prefix = index
                .commit(std::mem::take(batch))
                .map_err(|e| e.to_string())?;
            base_frames = prefix.frames();
            recording.account(measured);
            publish(CommittedRecording {
                recording: recording.clone(),
                window: ActiveWindow::new(prefix)?.with_tail_rows(tail_rows),
            })
        };
        let cadence = Duration::from_millis(100);
        loop {
            let remaining = if batch.is_empty() {
                cadence
            } else {
                cadence.saturating_sub(last_commit.elapsed())
            };
            let flush = match receive.recv_timeout(remaining) {
                Ok(Event::Packet(frame)) => {
                    let observation = &frame.observation;
                    truncated +=
                        u64::from(observation.data.len() < observation.original_len as usize);
                    buffered += frame_bytes(&frame);
                    batch.push(frame);
                    first
                        || batch.len() >= 2048
                        || buffered >= 1024 * 1024
                        || last_commit.elapsed() >= cadence
                }
                Ok(Event::End(status)) => {
                    status?;
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => !batch.is_empty(),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err("active capture decoder disconnected".into())
                }
            };
            if flush {
                commit(&mut index, &mut batch)?;
                first = false;
                buffered = 0;
                last_commit = Instant::now();
            }
        }
        if !batch.is_empty() {
            commit(&mut index, &mut batch)?;
        }
        // `finish` consumes `index` by value, closing the SQLite writer before
        // `recording` (which holds the Scratch lease) is published or dropped.
        let prefix = index
            .finish(&FileStreamMetadata {
                format: "pcapng",
                source: Some(recording.metadata.clone()),
                metadata_origin: Some(MetadataOrigin::LiveBackend),
                stop_reason: Some(if stopped.load(Ordering::Acquire) {
                    StopReason::UserStopped
                } else {
                    StopReason::Completed
                }),
                quality: Quality {
                    truncated,
                    dropped: report
                        .for_seal(Duration::from_millis(750))
                        .map_or(Knowledge::Unknown, Knowledge::Known),
                    application_dropped: Knowledge::Known(0),
                    filtered: Knowledge::Unknown,
                },
            })
            .map_err(|e| e.to_string())?;
        if prefix.frames() != 0 {
            publish(CommittedRecording {
                recording: recording.clone(),
                window: ActiveWindow::new(prefix)?,
            })?;
        }
        Ok(())
    })();
    drop(receive);
    if result.is_ok() {
        decoder
            .join()
            .map_err(|_| "capture decoder panicked".to_owned())?;
        writer.join().map_err(|_| "录制写入线程异常".to_owned())?;
    } else {
        writer.cancel();
        let shutdown_attempted = input_shutdown.is_some();
        if let Some(stream) = input_shutdown {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        let _ = decoder.join();
        if shutdown_attempted || writer.wait_done(Duration::from_millis(200)) {
            let _ = writer.join();
        }
    }
    drop(recording);
    result
}

fn paged_source(interface: &str) -> SourceId {
    static NEXT_SOURCE: AtomicU64 = AtomicU64::new(0);
    SourceId {
        host: String::new(),
        profile: crate::local_viewport::PROFILE,
        profile_id: String::new(),
        generation: None,
        started_ns: None,
        session: format!("pktap-{}", NEXT_SOURCE.fetch_add(1, Ordering::Relaxed)),
        interface: interface.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TAIL_FIXTURE: &[u8] = include_bytes!("../../../fixtures/coursework_attribution.pcapng");

    fn tail_feed() -> (PagedFeed, File) {
        let (recording, output) = test_recording();
        let feed = PagedFeed::prepare(
            recording,
            &output,
            paged_source("lo0"),
            SourceMetadata {
                backend: "Apple PKTAP / tcpdump".into(),
                interface: Some("lo0".into()),
                clock: None,
            },
        )
        .unwrap();
        (feed, output)
    }

    #[test]
    fn live_tail_stream_wakes_unlocked_and_preserves_pending_rows_on_seal() {
        let (feed, output) = tail_feed();
        let report = diagnostics::Report::default();
        report.finish(vec![]);
        let mailbox = PagedMailbox::default();
        let weak = Arc::downgrade(&mailbox.0);
        let wakes = Arc::new(AtomicUsize::new(0));
        let count = wakes.clone();
        let mut hook: Option<Wake> = Some(Arc::new(move || {
            let inner = weak.upgrade().unwrap();
            let progress = inner.try_lock().expect("wake must run outside the lock");
            assert!(progress.latest.is_some() || progress.sealed.is_some());
            count.fetch_add(1, Ordering::Relaxed);
        }));
        let mut updates = 0;
        stream_committed_pcapng(
            TAIL_FIXTURE,
            output,
            feed,
            &AtomicBool::new(false),
            &report,
            |update| {
                if !update.window.prefix.is_finished() {
                    let last = update.window.tail_rows.last().unwrap();
                    assert_eq!(last.packet_id, update.window.prefix.frames());
                }
                mailbox.publish(update);
                if let Some(hook) = hook.take() {
                    mailbox.set_wake(Some(hook));
                }
                updates += 1;
                Ok(())
            },
        )
        .unwrap();
        assert!(updates >= 3); // first packet, remaining packets, seal
        assert_eq!(wakes.load(Ordering::Relaxed), updates);
        let mut progress = mailbox.0.lock().unwrap();
        let sealed = progress.take(Some(&StopReason::Completed)).unwrap();
        assert!(sealed.window.prefix.is_finished());
        assert_eq!(sealed.window.prefix.frames(), 7);
        assert_eq!(sealed.window.tail_rows.len(), 7);
        let mut source = PktapStream::new(TAIL_FIXTURE);
        for (i, row) in sealed.window.tail_rows.iter().enumerate() {
            let frame = source.next_frame().unwrap().unwrap();
            assert_eq!(
                *row,
                extract_live_tail_row(i as u64 + 1, &frame.observation).unwrap()
            );
        }
        assert!(progress.take(None).is_none());
    }

    #[test]
    fn live_tail_mailbox_caps_coalesced_commits_and_does_not_replay_on_seal() {
        let (mut feed, mut output) = tail_feed();
        // Extend this fixture with copies of its final Enhanced Packet Block.
        let block_len = u32::from_le_bytes(TAIL_FIXTURE.last_chunk().copied().unwrap()) as usize;
        let block = &TAIL_FIXTURE[TAIL_FIXTURE.len() - block_len..];
        let mut bytes = TAIL_FIXTURE.to_vec();
        for _ in 0..400 {
            bytes.extend_from_slice(block);
        }
        output.write_all(&bytes).unwrap();
        let mut stream = protocol_analyzer_core::FileCaptureStream::new(bytes.as_slice()).unwrap();
        let mailbox = PagedMailbox::default();
        let mut base = 0;
        for size in [151, 128, 128] {
            let frames: Vec<_> = (0..size)
                .map(|_| stream.next_frame().unwrap().unwrap())
                .collect();
            let tail = batch_tail(base, &frames);
            assert_eq!(tail.len(), IPC_TAIL_BATCH_LIMIT);
            assert_eq!(tail[0].packet_id, base + size - 127);
            let prefix = feed.index.commit(frames).unwrap();
            base = prefix.frames();
            let window = ActiveWindow::new(prefix).unwrap().with_tail_rows(tail);
            for _ in 0..2 {
                mailbox.publish(CommittedRecording {
                    recording: feed.recording.clone(),
                    window: window.clone(),
                });
            }
        }
        assert!(stream.next_frame().unwrap().is_none());
        let sealed = feed.index.finish(&stream.metadata().unwrap()).unwrap();
        mailbox.publish(CommittedRecording {
            recording: feed.recording,
            window: ActiveWindow::new(sealed).unwrap(),
        });
        let mut progress = mailbox.0.lock().unwrap();
        let latest = progress.take(None).unwrap();
        assert_eq!(latest.window.tail_rows.len(), 256);
        assert!(latest
            .window
            .tail_rows
            .iter()
            .map(|r| r.packet_id)
            .eq(152..=407));
        let sealed = progress.take(Some(&StopReason::UserStopped)).unwrap();
        assert!(sealed.window.tail_rows.is_empty());
    }

    #[test]
    fn watchdog_passes_immediate_mode_and_preserves_literal_filter() {
        let watchdog = WATCHDOG.replace(
            "exec '/usr/sbin/tcpdump', @args or die 'exec'",
            "print join(qq(\\x1f), @args); exit 0",
        );
        assert_ne!(watchdog, WATCHDOG);
        for filter in ["", "udp port 54321 or host '$(not-a-command)'"] {
            let mut child = Command::new("/usr/bin/perl")
                .args(["-e", &watchdog, "--", "pktap,lo0", filter])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let mut output = String::new();
            child
                .stdout
                .take()
                .unwrap()
                .read_to_string(&mut output)
                .unwrap();
            assert!(child.wait().unwrap().success());
            let mut expected = vec![
                "-i",
                "pktap,lo0",
                "-B",
                "4096",
                "--immediate-mode",
                "-U",
                "-w",
                "-",
            ];
            if !filter.is_empty() {
                expected.extend(["--", filter]);
            }
            assert_eq!(output.split('\x1f').collect::<Vec<_>>(), expected);
        }
    }

    #[test]
    fn shell_arguments_are_literal_and_supervisor_compiles() {
        let hostile = "one ' $(printf bad) `printf bad` ; *";
        let command = format!("/usr/bin/printf %s {}", shell_quote(hostile));
        let output = Command::new("/bin/sh")
            .args(["-c", &command])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, hostile.as_bytes());
        let generated = privileged_command("/tmp/x", "pktap,lo0", hostile);
        assert!(generated.starts_with(
            "'/usr/bin/env' '-i' 'PATH=/usr/bin:/bin:/usr/sbin:/sbin' '/usr/bin/perl'"
        ));
        let clean = Command::new("/usr/bin/env")
            .args([
                "-i",
                "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
                "/usr/bin/perl",
                "-e",
                "print exists $ENV{PERL5OPT} ? 'bad' : 'clean'",
            ])
            .env("PERL5OPT", "-MDefinitelyMissingUserModule")
            .output()
            .unwrap();
        assert!(clean.status.success());
        assert_eq!(clean.stdout, b"clean");
        let code = format!("{SOCKET_SETUP}{WATCHDOG}");
        let output = Command::new("/usr/bin/perl")
            .args(["-c", "-e", &code])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    #[test]
    fn local_writer_handles_a_paused_reader_without_elevated_permissions() {
        // Use the production handshake, without launching the supervisor or
        // opening an interface. A deliberately stalled reader drains only
        // after the writer reports how much fit in this OS's sender buffer.
        let (dir, listener) = socket_listener().unwrap();
        let code = format!(
            "{SOCKET_SETUP}{}",
            r#"
            my $size = unpack('i', getsockopt(STDOUT, SOL_SOCKET, SO_SNDBUF));
            my $chunk = "x" x 204;
            my $n = 0;
            my $goal = $size < 1572864 ? int($size / 2) : 1572864;
            while ($n + 204 <= $goal) {
                syswrite(STDOUT, $chunk, 204) == 204 or die "short write";
                $n += 204;
            }
            print STDERR "$size $n\n";
        "#
        );
        let mut child = Command::new("/usr/bin/perl")
            .args(["-e", &code, "--"])
            .arg(dir.0.join("s"))
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let accept = |kind| loop {
            assert!(Instant::now() < deadline, "waiting for {kind}");
            match listener.accept() {
                Ok((mut socket, _)) => {
                    socket.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut tag = [0];
                    socket.read_exact(&mut tag).unwrap();
                    assert_eq!(tag, [kind]);
                    break socket;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(e) => panic!("{e}"),
            }
        };
        let mut data = accept(b'D');
        let mut diag = accept(b'E');
        data.write_all(b"G").unwrap();
        let mut receipt = String::new();
        diag.read_to_string(&mut receipt).unwrap();
        assert!(child.wait().unwrap().success());
        let (capacity, count) = receipt.trim().split_once(' ').unwrap();
        let capacity = capacity.parse::<usize>().unwrap();
        let mut payload = vec![];
        data.read_to_end(&mut payload).unwrap();
        eprintln!("unix sender capacity {capacity}, queued {count}");
        assert_eq!(payload.len(), count.parse::<usize>().unwrap());
        assert!(payload.len() >= (capacity / 2).min(1_572_864).saturating_sub(203));
        assert!(!payload.is_empty() && payload.iter().all(|b| *b == b'x'));
    }
    #[test]
    fn private_socket_is_short_and_non_root_peer_is_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, listener) = socket_listener().unwrap();
        assert_eq!(
            fs::metadata(&dir.0).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let path = dir.0.join("s");
        assert!(path.as_os_str().len() < 100);
        let _client = UnixStream::connect(&path).unwrap();
        let (server, _) = listener.accept().unwrap();
        unsafe extern "C" {
            fn geteuid() -> u32;
        }
        assert_eq!(root_peer(&server), unsafe { geteuid() } == 0);
        drop(listener);
        drop(dir);
        assert!(!path.exists());
    }
    #[test]
    fn accepted_nonblocking_socket_handles_delayed_marker_and_stream() {
        unsafe extern "C" {
            fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        }
        const F_GETFL: i32 = 3;
        const O_NONBLOCK: i32 = 4; // Darwin
        let (dir, listener) = socket_listener().unwrap();
        let mut client = UnixStream::connect(dir.0.join("s")).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let inherited = unsafe { fcntl(server.as_raw_fd(), F_GETFL) };
        assert_ne!(
            inherited & O_NONBLOCK,
            0,
            "Darwin accepted socket did not inherit O_NONBLOCK"
        );
        let writer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            client.write_all(b"D").unwrap();
            thread::sleep(Duration::from_millis(60));
            client.write_all(b"header").unwrap();
        });
        assert_eq!(read_marker(&mut server).unwrap(), b'D');
        let flags = unsafe { fcntl(server.as_raw_fd(), F_GETFL) };
        assert_eq!(flags & O_NONBLOCK, 0);
        assert_eq!(server.read_timeout().unwrap(), None);
        let mut payload = [0; 6];
        server.read_exact(&mut payload).unwrap();
        assert_eq!(&payload, b"header");
        writer.join().unwrap();
    }
    #[test]
    fn supervisor_handshake_requires_explicit_start() {
        for allow in [false, true] {
            let (dir, listener) = socket_listener().unwrap();
            listener.set_nonblocking(false).unwrap();
            let code = format!("{SOCKET_SETUP} exit 77;");
            let mut child = Command::new("/usr/bin/env")
                .args([
                    "-i",
                    "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
                    "/usr/bin/perl",
                    "-e",
                    &code,
                    "--",
                    dir.0.join("s").to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let (mut data, _) = listener.accept().unwrap();
            assert_eq!(read_marker(&mut data).unwrap(), b'D');
            let (mut diagnostic, _) = listener.accept().unwrap();
            assert_eq!(read_marker(&mut diagnostic).unwrap(), b'E');
            if allow {
                data.write_all(b"G").unwrap();
            } else {
                drop(data);
            }
            let status = child.wait().unwrap();
            assert_eq!(status.code() == Some(77), allow);
        }
    }
    #[test]
    fn watchdog_unblocks_inherited_signals_and_requires_graceful_exit() {
        use std::io::{BufRead, BufReader};
        let watchdog = WATCHDOG.replace(
            "exec '/usr/sbin/tcpdump', @args",
            "exec '/usr/bin/perl', '-e', $ARGV[0]",
        );
        let wrapper = "use POSIX; $SIG{INT}='IGNORE'; $SIG{TERM}='IGNORE'; my $s=POSIX::SigSet->new(POSIX::SIGINT,POSIX::SIGTERM); POSIX::sigprocmask(POSIX::SIG_BLOCK,$s)==0 or die 'block'; exec '/usr/bin/perl','-e',$ARGV[0],'--',$ARGV[1] or die 'exec';";
        for (standin, expected, short_timeout) in [
            ("$|=1; $SIG{TERM}=sub { print qq(clean\n); exit 0 }; print qq(ready\n); while (1) { sleep 1 }", 0, false),
            ("$|=1; $SIG{TERM}='IGNORE'; print qq(ready\n); while (1) { sleep 1 }", 124, true),
        ] {
            let code = if short_timeout { watchdog.replace("time()-$when>=5", "time()-$when>=1") } else { watchdog.clone() };
            let mut child = Command::new("/usr/bin/perl")
                .args(["-e", wrapper, "--", &code, standin])
                .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped())
                .spawn().unwrap();
            let mut out = BufReader::new(child.stdout.take().unwrap());
            let mut line = String::new();
            out.read_line(&mut line).unwrap();
            assert_eq!(line, "ready\n");
            child.stdin.take().unwrap().write_all(&[1]).unwrap();
            let status = child.wait().unwrap();
            let mut remaining = String::new();
            out.read_to_string(&mut remaining).unwrap();
            assert_eq!(status.code(), Some(expected));
            if expected == 0 { assert_eq!(remaining, "clean\n"); }
        }
    }
    struct Chunks<R>(R);
    impl<R: Read> Read for Chunks<R> {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            let n = b.len().min(7);
            self.0.read(&mut b[..n])
        }
    }
    #[test]
    #[ignore = "requires PA_REAL_PKTAP_CAPTURE containing the local real fixture"]
    fn real_fixture_chunked_tee_preserves_bytes_and_evidence() {
        let bytes =
            fs::read(std::env::var_os("PA_REAL_PKTAP_CAPTURE").expect("set PA_REAL_PKTAP_CAPTURE"))
                .unwrap();
        let (recording, file) = recording().unwrap();
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        read_stream(
            Tee::new(Chunks(&bytes[..]), file),
            tx,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        let mut frames = 0;
        let mut attributed = 0;
        loop {
            match rx.recv().unwrap() {
                WorkerEvent::Frame(f, _) => {
                    frames += 1;
                    if f.attribution.is_some() {
                        attributed += 1
                    }
                }
                WorkerEvent::End(result) => {
                    result.unwrap();
                    break;
                }
            }
        }
        assert_eq!(frames, 48);
        assert!(attributed >= 46);
        assert_eq!(fs::read(&recording.path).unwrap(), bytes);
        let path = recording.path.clone();
        drop(recording);
        assert!(!path.exists());
    }
    #[test]
    fn readiness_waits_for_tcpdump_listening_line() {
        let ready = AtomicBool::new(false);
        drain_diagnostics_with_ready(&b"Password: \ntcpdump: syntax error\n"[..], &ready);
        assert!(!ready.load(Ordering::Acquire));
        drain_diagnostics_with_ready(
            Chunks(&b"tcpdump: listening on pktap,lo0, link-type PKTAP\n"[..]),
            &ready,
        );
        assert!(ready.load(Ordering::Acquire));
    }
    #[test]
    fn stderr_is_bounded_and_failure_classes_preserve_stream_error() {
        let input = vec![b'x'; STDERR_LIMIT * 3];
        let mut reader = std::io::Cursor::new(&input);
        assert_eq!(drain_diagnostics(&mut reader).len(), STDERR_LIMIT);
        assert_eq!(reader.position() as usize, input.len());
        assert!(
            classify_failure(b"execution error: not authorized (-60005)", None, "exit 1")
                .contains("系统管理员授权")
        );
        assert!(
            classify_failure(b"execution error: User canceled. (-128)", None, "exit 1")
                .contains("取消系统授权")
        );
        assert!(classify_failure(b"tcpdump: syntax error", None, "exit 1").contains("过滤失败"));
        let error = classify_failure(
            b"tcpdump: read error",
            Some("truncated PCAPNG block"),
            "exit 1",
        );
        assert!(error.contains("不完整") && error.contains("truncated PCAPNG block"));
    }
    #[test]
    fn queue_drops_do_not_remove_frames_from_original_recording() {
        let input = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/coursework_attribution.pcapng"
        ));
        let (recording, file) = recording().unwrap();
        let mut stream = PktapStream::new(Tee::new(Chunks(&input[..]), file));
        let (tx, rx) = mpsc::sync_channel(1);
        let drops = AtomicU64::new(0);
        let queued_bytes = AtomicUsize::new(0);
        let mut frames = 0;
        while let Some(frame) = stream.next_frame().unwrap() {
            frames += 1;
            assert!(enqueue_frame(frame, &tx, &drops, &queued_bytes));
        }
        drop(stream);
        assert!(frames > 1);
        assert_eq!(drops.load(Ordering::Relaxed), frames - 1);
        assert!(matches!(rx.try_recv(), Ok(WorkerEvent::Frame(_, _))));
        assert_eq!(fs::read(&recording.path).unwrap(), input);
        let mut replay = PktapStream::new(&input[..]);
        let mut recovered = 0;
        while replay.next_frame().unwrap().is_some() {
            recovered += 1;
        }
        assert_eq!(recovered, frames);
    }
    #[test]
    fn managed_queue_drops_leave_authoritative_original_intact() {
        use crate::recording_staging::{
            ManagedCaptureKind, RecordingStorageConfig, RetentionPolicy,
        };
        let root =
            std::env::temp_dir().join(format!("pa-managed-pktap-test-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let config = RecordingStorageConfig {
            selected_parent: root.clone(),
            retention: RetentionPolicy::default(),
            automatic_retention: false,
        };
        let reservation = config.reserve(ManagedCaptureKind::Pktap).unwrap();
        let input = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/coursework_attribution.pcapng"
        ));
        let (recording, file) = managed_recording(&reservation).unwrap();
        let mut stream = PktapStream::new(Tee::new(Chunks(&input[..]), file));
        let (tx, rx) = mpsc::sync_channel(1);
        let drops = AtomicU64::new(0);
        let queued = AtomicUsize::new(0);
        let mut count = 0;
        while let Some(frame) = stream.next_frame().unwrap() {
            count += 1;
            assert!(enqueue_frame(frame, &tx, &drops, &queued));
        }
        drop(stream);
        assert_eq!(count, 7);
        assert_eq!(drops.load(Ordering::Relaxed), 6);
        let delivered = match rx.try_recv().unwrap() {
            WorkerEvent::Frame(frame, _) => frame,
            WorkerEvent::End(_) => panic!("unexpected end"),
        };
        let source = SourceMetadata {
            backend: "synthetic pktap".into(),
            interface: Some("fixture".into()),
            clock: None,
        };
        let mut session = crate::source::Session::new_live_managed(source, &reservation).unwrap();
        session.append_live_evidenced(vec![delivered]).unwrap();
        session.finish_live(
            protocol_analyzer_core::StopReason::UserStopped,
            protocol_analyzer_core::Knowledge::Unknown,
            protocol_analyzer_core::Knowledge::Known(6),
            protocol_analyzer_core::Knowledge::Unknown,
        );
        session
            .set_original_recording(File::open(&reservation.capture_pcapng).unwrap())
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match session.indexed_checkpoint_status() {
                crate::source::IndexedCheckpointStatus::Ready => break,
                crate::source::IndexedCheckpointStatus::Pending if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                status => panic!("checkpoint unavailable: {status:?}"),
            }
        }
        let capture_path = reservation.capture_pcapng.clone();
        let record_dir = reservation.directory.clone();
        assert_eq!(fs::read(&reservation.capture_pcapng).unwrap(), input);
        drop(recording);
        assert_eq!(fs::read(&reservation.capture_pcapng).unwrap(), input);
        let receipt = session
            .prepare_indexed_snapshot_save()
            .unwrap()
            .publish_managed(reservation, 100)
            .unwrap();
        assert!(receipt.authoritative_capture);
        assert_eq!(receipt.reconstructed_input_bytes, 0);
        assert_eq!(fs::read(capture_path).unwrap(), input);
        let index = crate::source::IndexedRecording::open(&record_dir).unwrap();
        assert_eq!(index.len(), 1);
        assert_eq!(
            index.managed_metadata().unwrap()["quality"]["application_dropped"].as_u64(),
            Some(6)
        );
        assert_eq!(
            index.managed_metadata().unwrap()["delivered_frames"].as_u64(),
            Some(1)
        );
        assert_eq!(
            index.managed_metadata().unwrap()["source"]["backend"].as_str(),
            Some("synthetic pktap")
        );
        assert_eq!(
            index.saved_capture(),
            Some(crate::source::SavedCapture::AuthoritativePcapng)
        );
        drop(index);
        drop(session);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn queue_full_gaps_preserve_arrival_order_and_complete_original() {
        let input = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/coursework_attribution.pcapng"
        ));
        let mut expected_stream = PktapStream::new(&input[..]);
        let mut expected = Vec::new();
        while let Some(frame) = expected_stream.next_frame().unwrap() {
            expected.push(frame);
        }
        assert_eq!(expected.len(), 7);

        let (recording, file) = recording().unwrap();
        let mut stream = PktapStream::new(Tee::new(Chunks(&input[..]), file));
        let (tx, rx) = mpsc::sync_channel(1);
        let drops = AtomicU64::new(0);
        let queued_bytes = AtomicUsize::new(0);
        let mut delivered = Vec::new();
        for index in 0..expected.len() {
            let frame = stream.next_frame().unwrap().expect("source frame");
            assert!(enqueue_frame(frame, &tx, &drops, &queued_bytes));
            // Each odd frame meets a full queue; draining immediately after it
            // permits the following even frame to be admitted.
            if index % 2 == 1 || index + 1 == expected.len() {
                match rx.try_recv().unwrap() {
                    WorkerEvent::Frame(frame, size) => {
                        queued_bytes.fetch_sub(size, Ordering::AcqRel);
                        delivered.push(frame);
                    }
                    WorkerEvent::End(_) => panic!("unexpected terminal event"),
                }
            }
        }
        assert!(stream.next_frame().unwrap().is_none());
        drop(stream);
        assert_eq!(drops.load(Ordering::Acquire), 3);
        assert_eq!(queued_bytes.load(Ordering::Acquire), 0);
        assert_eq!(delivered.len(), 4);
        for (actual, original_index) in delivered.iter().zip([0, 2, 4, 6]) {
            let wanted = &expected[original_index];
            assert_eq!(actual.observation.data, wanted.observation.data);
            assert_eq!(
                actual.observation.timestamp_ticks,
                wanted.observation.timestamp_ticks
            );
            assert_eq!(
                actual.observation.interface_id,
                wanted.observation.interface_id
            );
            assert_eq!(actual.direction, wanted.direction);
            assert_eq!(actual.attribution, wanted.attribution);
        }
        assert_eq!(fs::read(&recording.path).unwrap(), input);
    }
    #[test]
    fn truncated_stream_and_recording_limit_report_failure() {
        let bytes = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/coursework_attribution.pcapng"
        ));
        let (_recording, file) = recording().unwrap();
        let (tx, rx) = mpsc::sync_channel(QUEUE);
        read_stream(
            Tee::new(&bytes[..bytes.len() - 1], file),
            tx,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        loop {
            match rx.recv().unwrap() {
                WorkerEvent::Frame(_, _) => {}
                WorkerEvent::End(result) => {
                    assert!(result.is_err());
                    break;
                }
            }
        }
        let (_recording, file) = recording().unwrap();
        let mut tee = Tee::new(&bytes[..], file);
        tee.written = LIMIT;
        assert!(tee.read(&mut [0; 1]).is_err());
    }
    #[test]
    fn byte_budget_and_channel_backpressure_release_reservations() {
        let mut frame = PktapStream::new(
            &include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../fixtures/coursework_attribution.pcapng"
            ))[..],
        )
        .next_frame()
        .unwrap()
        .unwrap();
        let (tx, rx) = mpsc::sync_channel(1);
        let drops = AtomicU64::new(0);
        let bytes = AtomicUsize::new(0);
        assert!(enqueue_frame(frame.clone(), &tx, &drops, &bytes));
        let used = bytes.load(Ordering::Acquire);
        assert!(used > 0);
        assert!(enqueue_frame(frame.clone(), &tx, &drops, &bytes));
        assert_eq!(bytes.load(Ordering::Acquire), used);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        match rx.recv().unwrap() {
            WorkerEvent::Frame(_, size) => {
                bytes.fetch_sub(size, Ordering::AcqRel);
            }
            _ => panic!("expected frame"),
        }
        assert_eq!(bytes.load(Ordering::Acquire), 0);
        frame.observation.data = vec![0; QUEUE_BYTES];
        assert!(enqueue_frame(frame, &tx, &drops, &bytes));
        assert_eq!(drops.load(Ordering::Relaxed), 2);
        assert_eq!(bytes.load(Ordering::Acquire), 0);
    }
    #[test]
    fn requires_enumerated_interface_and_valid_optional_filter() {
        let interfaces = vec!["lo0".into(), "en0".into(), "awdl0".into()];
        assert!(validate("lo0", "tcp port 12345", &interfaces).is_ok());
        assert!(validate("lo1", "tcp", &interfaces).is_err());
        assert!(validate("awdl0", "tcp", &interfaces).is_err());
        assert!(validate("lo0", "", &interfaces).is_ok());
        assert!(validate("lo0", "-i en0", &interfaces).is_err());
        assert!(validate("lo0", "tcp\n-i en0", &interfaces).is_err());
    }

    #[test]
    fn reap_child_bounded_kills_and_reaps_stalled_child_without_zombie() {
        let mut child = Command::new("/bin/sleep").arg("30").spawn().unwrap();
        let pid = child.id() as libc::pid_t;
        let started = Instant::now();
        reap_child_bounded(&mut child, Duration::from_millis(30));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(matches!(child.try_wait(), Ok(Some(_))));
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    #[test]
    fn stream_committed_pcapng_error_path_unblocks_and_joins_threads_before_dropping_recording() {
        let (mut tx, rx) = UnixStream::pair().unwrap();
        let (feed, output) = tail_feed();
        let location = feed.recording.location().unwrap();
        let report = diagnostics::Report::default();
        report.finish(vec![]);

        // Keep `tx` open without EOF so writer & decoder would stay blocked unless error cleanup
        // cancels the spool and shuts down the UnixStream.
        tx.write_all(TAIL_FIXTURE).unwrap();

        let started = Instant::now();
        let err = stream_committed_pcapng(
            rx,
            output,
            feed,
            &AtomicBool::new(false),
            &report,
            |_update| Err("injected publish failure".to_owned()),
        )
        .unwrap_err();
        assert_eq!(err, "injected publish failure");
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(tx);
        // Once stream_committed_pcapng returned and dropped its recording lease, temp files are gone.
        assert!(!location.scratch.exists());
        assert!(!location.original.exists());
    }
}
