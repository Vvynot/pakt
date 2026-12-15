//! AF_PACKET must keep draining while durable writes and remote analysis
//! contend for the disk. Bound both frame slots and actual payload storage.
//! The receiver publishes its own terminal counts, independent of the writer.
use protocol_analyzer_core::{linux::PacketSocket, PacketDirection};
use std::{
    io,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, RecvTimeoutError},
        Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const MAX_BYTES: usize = 4 * 1024 * 1024;
// A 4k-slot queue held less than 1.6 s of small loopback traffic, even
// with most of the byte allowance unused. Allocate slots on demand.
const MAX_FRAMES: usize = 16_384;
#[derive(Default)]
struct Allowance {
    bytes: AtomicUsize,
    frames: AtomicUsize,
    peak: AtomicUsize,
}
impl Allowance {
    // The socket thread is the sole producer. Between checking the two
    // bounds and reserving them the writer can only *free* capacity.
    fn reserve(&self, len: usize) -> bool {
        if self.frames.load(Ordering::Acquire) >= MAX_FRAMES
            || self.bytes.load(Ordering::Acquire).saturating_add(len) > MAX_BYTES
        {
            return false;
        }
        self.bytes.fetch_add(len, Ordering::Relaxed);
        let depth = self.frames.fetch_add(1, Ordering::AcqRel) + 1;
        self.peak.fetch_max(depth, Ordering::Relaxed);
        true
    }
    fn release(&self, len: usize) {
        self.bytes.fetch_sub(len, Ordering::Release);
        self.frames.fetch_sub(1, Ordering::Release);
    }
}

pub struct Frame {
    pub timestamp: Duration,
    pub original_len: u32,
    pub direction: Option<PacketDirection>,
    pub data: Box<[u8]>,
}

struct End {
    kernel: Option<u32>,
    error: Option<io::Error>,
}
pub struct Counts {
    pub kernel: Option<u32>,
    pub queue: Option<u64>,
    pub pending: u64,
    pub peak_frames: u64,
    pub error: Option<io::Error>,
}

pub struct Ingress {
    cancel: Arc<AtomicBool>,
    queue: Arc<AtomicU64>,
    budget: Arc<Allowance>,
    rx: mpsc::Receiver<Frame>,
    worker: Option<JoinHandle<End>>,
}
impl Ingress {
    pub fn open(mut socket: PacketSocket, cancel: Arc<AtomicBool>) -> io::Result<Self> {
        // The sender is local to this closure; there is no send path without
        // a permit. No idle preallocation, and a blocked disk cannot hold the socket.
        let (tx, rx) = mpsc::channel();
        let budget = Arc::new(Allowance::default());
        let used = budget.clone();
        let stop = cancel.clone();
        let queue = Arc::new(AtomicU64::new(0));
        let lost = queue.clone();
        let worker = thread::Builder::new()
            .name("agent-receive".into())
            .spawn(move || {
                let error = loop {
                    if stop.load(Ordering::Acquire) {
                        break None;
                    }
                    let f = match socket.receive(Duration::from_millis(40)) {
                        Ok(None) => continue,
                        Ok(Some(f)) => f,
                        Err(error) => break Some(error),
                    };
                    let len = f.data.len();
                    if !used.reserve(len) {
                        lost.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let frame = Frame {
                        timestamp: f.timestamp,
                        original_len: f.original_len,
                        direction: f.direction,
                        data: f.data.into(),
                    };
                    if tx.send(frame).is_err() {
                        used.release(len);
                        break None;
                    }
                };
                End {
                    kernel: socket.dropped(),
                    error,
                }
            })?;
        Ok(Self {
            cancel,
            queue,
            budget,
            rx,
            worker: Some(worker),
        })
    }

    /// Disconnection only occurs after the input worker has closed its
    /// socket. Remaining accepted frames precede this signal in the FIFO.
    pub fn receive(&self, wait: Duration) -> Result<Option<Frame>, ()> {
        match self.rx.recv_timeout(wait) {
            Ok(f) => {
                self.budget.release(f.data.len());
                Ok(Some(f))
            }
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(()),
        }
    }
    pub fn peak_frames(&self) -> u64 {
        self.budget.peak.load(Ordering::Acquire) as u64
    }
    pub fn dropped(&self) -> u64 {
        self.queue.load(Ordering::Acquire)
    }
    pub fn finish(mut self) -> Counts {
        self.cancel.store(true, Ordering::Release);
        let result = self.worker.take().unwrap().join();
        let pending = self
            .rx
            .try_iter()
            .map(|f| {
                self.budget.release(f.data.len());
                1u64
            })
            .sum();
        let peak_frames = self.peak_frames();
        match result {
            Ok(end) => Counts {
                kernel: end.kernel,
                queue: Some(self.dropped()),
                pending,
                peak_frames,
                error: end.error,
            },
            Err(_) => Counts {
                kernel: None,
                queue: None,
                pending,
                peak_frames,
                error: Some(io::Error::other("receiver interrupted")),
            },
        }
    }
}
impl Drop for Ingress {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tiny_frame_surge_does_not_expand_byte_allowance() {
        let q = Allowance::default();
        for _ in 0..MAX_FRAMES {
            assert!(q.reserve(112));
        }
        assert!(!q.reserve(0));
        for _ in 0..MAX_FRAMES {
            q.release(112);
        }
        assert!(q.reserve(MAX_BYTES));
        assert!(!q.reserve(1));
        assert!(!q.reserve(usize::MAX));
        q.release(MAX_BYTES);
        assert_eq!(q.peak.load(Ordering::Relaxed), MAX_FRAMES);
        assert_eq!(q.bytes.load(Ordering::Relaxed), 0);
        assert_eq!(q.frames.load(Ordering::Relaxed), 0);
    }
}
