//! Each worker owns its own live session. No shell, global pktmon filters,
//! shared ETL files or machine-wide stop operation. The callback only copies
//! and enqueues observations. PID lookups run off the packet monitor thread.
use super::super::stream;
use super::*;
use std::sync::OnceLock;
mod api;

type CaptureResult<T> = Result<T, CaptureError>;

pub(super) fn list() -> CaptureResult<Vec<PktmonComponent>> {
    api::Session::open()?.list()
}

struct Sink {
    tx: SyncSender<Option<ObservedFrame>>,
    bytes: Arc<AtomicUsize>,
    progress: Arc<Progress>,
}

struct WakeGuard<'a>(&'a Progress);
impl<'a> WakeGuard<'a> {
    fn install(progress: &'a Progress, tx: SyncSender<Option<ObservedFrame>>) -> Self {
        progress.set_stop_wake(Some(tx));
        Self(progress)
    }
}
impl Drop for WakeGuard<'_> {
    fn drop(&mut self) {
        self.0.set_stop_wake(None);
    }
}

fn sinks() -> &'static Mutex<HashMap<usize, Arc<Sink>>> {
    static LIVE: OnceLock<Mutex<HashMap<usize, Arc<Sink>>>> = OnceLock::new();
    LIVE.get_or_init(|| Mutex::new(HashMap::new()))
}

struct Registration(usize);
impl Registration {
    fn subscribe(sink: Arc<Sink>) -> CaptureResult<Self> {
        // This is an opaque, never-dereferenced cookie, not a pointer into a
        // Session. Late callbacks after teardown cannot target a new capture.
        static NEXT: AtomicUsize = AtomicUsize::new(1);
        let id = NEXT
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                old.checked_add(1)
            })
            .map_err(|_| CaptureError::new(ErrorKind::Unavailable, "请重新打开分析器。"))?;
        sinks()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, sink);
        Ok(Self(id))
    }
    fn configuration(&self) -> api::Configuration {
        api::Configuration {
            context: self.0 as api::Handle,
            event: None,
            data: Some(on_data),
            multiplier: 8,
            truncation: stream::SNAP,
        }
    }
}
impl Drop for Registration {
    fn drop(&mut self) {
        sinks()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

unsafe extern "system" fn on_data(context: api::Handle, raw: *const api::Descriptor) {
    let Some(sink) = sinks()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&(context as usize))
        .cloned()
    else {
        return;
    };
    // SAFETY: Windows lends us its descriptor only for this callback. No
    // descriptor, packet or metadata reference escapes this function.
    let Some(desc) = (unsafe { raw.as_ref() }) else {
        return;
    };
    let missed = u64::from(desc.missed_read) + u64::from(desc.missed_write);
    sink.progress
        .stream_missed
        .fetch_add(missed, Ordering::Relaxed);
    let parsed = if desc.data.is_null() || desc.size > 1024 * 1024 {
        None
    } else {
        let input = unsafe { std::slice::from_raw_parts(desc.data, desc.size as usize) };
        stream::ethernet(
            input,
            desc.metadata_offset,
            desc.packet_offset,
            desc.packet_length,
        )
    };
    let Some(frame) = parsed else {
        sink.progress.rejected.fetch_add(1, Ordering::Relaxed);
        return;
    };
    sink.progress.decoded.fetch_add(1, Ordering::Relaxed);
    enqueue_stream(frame, &sink.tx, &sink.bytes, &sink.progress);
}

fn enqueue_stream(
    frame: ObservedFrame,
    tx: &SyncSender<Option<ObservedFrame>>,
    bytes: &AtomicUsize,
    progress: &Progress,
) {
    let weight = frame.observation.data.capacity();
    if !reserve_bytes(bytes, weight, QUEUE_BYTES) {
        progress.queue_dropped.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if tx.try_send(Some(frame)).is_err() {
        bytes.fetch_sub(weight, Ordering::AcqRel);
        progress.queue_dropped.fetch_add(1, Ordering::Relaxed);
    }
}

pub(super) fn submit(
    frame: ObservedFrame,
    tx: &SyncSender<ObservedFrame>,
    bytes: &AtomicUsize,
    progress: &Progress,
) -> bool {
    let weight = frame.observation.data.capacity();
    if !reserve_bytes(bytes, weight, QUEUE_BYTES) {
        progress.queue_dropped.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    match tx.try_send(frame) {
        Ok(()) => true,
        Err(e) => {
            bytes.fetch_sub(weight, Ordering::AcqRel);
            progress.queue_dropped.fetch_add(1, Ordering::Relaxed);
            matches!(e, TrySendError::Full(_))
        }
    }
}

pub(super) fn run(
    component: u32,
    attribution: bool,
    progress: &Arc<Progress>,
    to_ui: &SyncSender<ObservedFrame>,
    bytes: &AtomicUsize,
) -> Outcome {
    capture(component, attribution, progress, to_ui, bytes)
        .map_or_else(Outcome::Failed, |_| Outcome::UserStopped)
}
const LOCAL_IPS_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

fn capture(
    component: u32,
    attribution: bool,
    progress: &Arc<Progress>,
    to_ui: &SyncSender<ObservedFrame>,
    bytes: &AtomicUsize,
) -> CaptureResult<()> {
    let (tx, rx) = mpsc::sync_channel::<Option<ObservedFrame>>(QUEUE_CAPACITY);
    let incoming_bytes = Arc::new(AtomicUsize::new(0));
    let wake_guard = WakeGuard::install(progress, tx.clone());
    let registration = Registration::subscribe(Arc::new(Sink {
        tx,
        bytes: incoming_bytes.clone(),
        progress: progress.clone(),
    }))?;
    let mut resolver = attribution.then(WindowsProcessResolver::new);
    let mut local_ips = if attribution {
        list_local_ipv4_addrs()
    } else {
        Vec::new()
    };
    let mut last_local_ips_refresh = Instant::now();
    let mut session = api::Session::open()?;
    if progress.stop.load(Ordering::Acquire) {
        return Ok(());
    }
    let name = format!("ProtocolAnalyzer-{}-{}", std::process::id(), registration.0);
    session.start(&name, component, registration.configuration())?;
    {
        let mut state = progress.lock_state();
        if matches!(*state, State::Starting) {
            *state = State::Running
        }
    }
    let forward = |mut frame: ObservedFrame,
                   resolver: &mut Option<WindowsProcessResolver>,
                   local_ips: &[IpAddr]| {
        let payload = &frame.observation.data;
        incoming_bytes.fetch_sub(payload.capacity(), Ordering::AcqRel);
        if let Some(resolver) = resolver {
            (frame.attribution, frame.direction) =
                resolver.resolve_ethernet(payload, frame.direction, local_ips);
        }
        submit(frame, to_ui, bytes, progress)
    };
    let mut failure = None;
    while !progress.stop.load(Ordering::Acquire) {
        if resolver.is_some() && last_local_ips_refresh.elapsed() >= LOCAL_IPS_REFRESH_INTERVAL {
            local_ips = list_local_ipv4_addrs();
            last_local_ips_refresh = Instant::now();
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(Some(frame)) => {
                if !forward(frame, &mut resolver, &local_ips) {
                    break;
                }
            }
            Ok(None) => {
                // Immediate stop wakeup sentinel; loop condition re-checks `progress.stop`.
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                failure = Some(CaptureError::new(ErrorKind::Stream, "网卡的实时流已断开。"));
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if progress.rejected.load(Ordering::Relaxed) >= 32
            && progress.decoded.load(Ordering::Relaxed) == 0
        {
            failure = Some(CaptureError::new(
                ErrorKind::Stream,
                "网卡没有返回可识别的以太网帧。请改选 IPv4 网卡。",
            ));
            break;
        }
    }
    let stopped = session.stop();
    drop(session);
    drop(registration);
    drop(wake_guard);
    // Closing the stream and dropping the wake sender first lets `rx` terminate
    // cleanly without racing the last batch with Finished.
    for item in rx {
        let Some(frame) = item else {
            continue;
        };
        if !forward(frame, &mut resolver, &local_ips) {
            break;
        }
    }
    stopped?;
    if let Some(err) = failure {
        return Err(err);
    }
    if progress.rejected.load(Ordering::Relaxed) > 0
        && progress.decoded.load(Ordering::Relaxed) == 0
    {
        return Err(CaptureError::new(
            ErrorKind::Stream,
            "此接口没有返回可识别的以太网帧。",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn late_stream_callbacks_do_not_cross_registrations_and_losses_stay_separate() {
        let progress = Arc::new(Progress {
            stop: AtomicBool::new(false),
            state: Mutex::new(State::Starting),
            decoded: 0.into(),
            queue_dropped: 0.into(),
            stream_missed: 0.into(),
            rejected: 0.into(),
            stop_wake: Mutex::new(None),
            worker_done: Mutex::new(false),
            worker_done_cv: Condvar::new(),
        });
        let (tx, rx) = mpsc::sync_channel(1);
        let bytes = Arc::new(AtomicUsize::new(0));
        let sink = Arc::new(Sink {
            tx,
            progress: progress.clone(),
            bytes: bytes.clone(),
        });
        let first = Registration::subscribe(sink.clone()).unwrap();
        let args = first.configuration();
        let mut buffer = [0u8; 80];
        buffer[12] = 3;
        buffer[14] = 1;
        buffer[40..48].copy_from_slice(&116_444_736_000_010_000u64.to_le_bytes());
        buffer[48..].fill(0x19);
        let mut d = api::Descriptor {
            data: buffer.as_ptr(),
            size: 80,
            metadata_offset: 0,
            packet_offset: 48,
            packet_length: 32,
            missed_read: 2,
            missed_write: 3,
        };
        // SAFETY: all storage is local and borrowed only during the call.
        unsafe {
            on_data(args.context, &d);
            on_data(args.context, &d)
        }
        assert_eq!(bytes.load(Ordering::Relaxed), 32);
        assert_eq!(rx.recv().unwrap().unwrap().observation.data, [0x19; 32]);
        assert_eq!(progress.queue_dropped.load(Ordering::Relaxed), 1);
        assert_eq!(progress.stream_missed.load(Ordering::Relaxed), 10);
        d.packet_offset = u32::MAX;
        unsafe { on_data(args.context, &d) }
        assert_eq!(progress.rejected.load(Ordering::Relaxed), 1);
        drop(first);
        let second = Registration::subscribe(sink).unwrap();
        assert_ne!(args.context, second.configuration().context);
        d.packet_offset = 48;
        unsafe { on_data(args.context, &d) }
        assert!(rx.try_recv().is_err());
    }
}
