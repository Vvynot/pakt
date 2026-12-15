//! Separate the privileged stream's rate from indexing and fsync latency.
//! Data waits in the original file, not a second copy in a growing queue.
//! This byte watermark is private to the decoder. Only ActiveIndex::commit
//! may publish complete frames to workbench readers.
use std::{
    any::Any,
    fs::File,
    io::{self, BufWriter, Read, Write},
    os::unix::{fs::FileExt, io::AsRawFd, net::UnixStream},
    sync::{Arc, Condvar, Mutex},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const CHUNK: usize = 64 * 1024;
const COALESCE_BYTES: u64 = 16 * 1024;
const COALESCE_INTERVAL: Duration = Duration::from_millis(15);
const FLOOR: u64 = 192 * 1024 * 1024;

#[derive(Default)]
struct Status {
    end: u64,
    done: bool,
    error: Option<io::Error>,
    cancelled: bool,
}
type Shared = Arc<(Mutex<Status>, Condvar)>;
pub(super) struct Tail {
    input: File,
    pos: u64,
    shared: Shared,
}
pub(super) struct SpoolWriter {
    handle: JoinHandle<()>,
    shared: Shared,
}
impl SpoolWriter {
    pub(super) fn cancel(&self) {
        let mut state = self.shared.0.lock().unwrap_or_else(|e| e.into_inner());
        state.cancelled = true;
        self.shared.1.notify_all();
    }

    pub(super) fn wait_done(&self, timeout: Duration) -> bool {
        let (lock, wake) = &*self.shared;
        let state = lock.lock().unwrap_or_else(|e| e.into_inner());
        let (state, _) = wake
            .wait_timeout_while(state, timeout, |s| !s.done)
            .unwrap_or_else(|e| e.into_inner());
        state.done
    }

    pub(super) fn join(self) -> thread::Result<()> {
        self.handle.join()
    }
}
struct Writer(Shared);

fn has_reserve(fd: &File) -> io::Result<bool> {
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(fd.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let stat = unsafe { stat.assume_init() };
    Ok((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64) >= FLOOR)
}

impl Writer {
    fn publish(&self, file: &mut BufWriter<File>, pending_bytes: &mut u64) -> io::Result<bool> {
        if *pending_bytes == 0 {
            let state = self.0 .0.lock().unwrap_or_else(|e| e.into_inner());
            return Ok(!state.cancelled);
        }
        file.flush()?;
        let added = *pending_bytes;
        *pending_bytes = 0;
        let mut state = self.0 .0.lock().unwrap_or_else(|e| e.into_inner());
        if state.cancelled {
            return Ok(false);
        }
        state.end = state
            .end
            .checked_add(added)
            .ok_or_else(|| io::Error::other("录制过长"))?;
        self.0 .1.notify_one();
        Ok(true)
    }

    fn drain(&self, mut incoming: impl Read + 'static, file: File) -> io::Result<()> {
        let mut file = BufWriter::with_capacity(CHUNK, file);
        let mut buf = vec![0; CHUNK];
        let mut next = Instant::now();
        let mut unchecked = 0usize;
        let mut pending_bytes = 0u64;
        let mut first_publish = true;
        let mut last_publish = Instant::now();
        let mut timeout_armed = false;
        loop {
            let n = match incoming.read(&mut buf) {
                Ok(0) => {
                    self.publish(&mut file, &mut pending_bytes)?;
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e)
                    if timeout_armed
                        && matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                {
                    if pending_bytes > 0 {
                        if !self.publish(&mut file, &mut pending_bytes)? {
                            return Ok(());
                        }
                        last_publish = Instant::now();
                    } else {
                        if self.0 .0.lock().unwrap_or_else(|e| e.into_inner()).cancelled {
                            return Ok(());
                        }
                        if let Some(stream) = (&incoming as &dyn Any).downcast_ref::<UnixStream>() {
                            if stream.set_read_timeout(None).is_ok() {
                                timeout_armed = false;
                            }
                        } else {
                            timeout_armed = false;
                        }
                    }
                    continue;
                }
                Err(e) => {
                    let _ = self.publish(&mut file, &mut pending_bytes);
                    return Err(e);
                }
                Ok(n) => n,
            };
            let now = Instant::now();
            if now >= next || unchecked >= 16 * 1024 * 1024 {
                match has_reserve(file.get_ref()) {
                    Ok(true) => {
                        next = now + Duration::from_secs(1);
                        unchecked = 0;
                    }
                    Ok(false) => {
                        let _ = self.publish(&mut file, &mut pending_bytes);
                        return Err(io::Error::other("磁盘空间不足，录制已停止"));
                    }
                    Err(e) => {
                        let _ = self.publish(&mut file, &mut pending_bytes);
                        return Err(e);
                    }
                }
            }
            file.write_all(&buf[..n])?;
            unchecked += n;
            pending_bytes = pending_bytes
                .checked_add(n as u64)
                .ok_or_else(|| io::Error::other("录制过长"))?;
            let should_publish = first_publish
                || pending_bytes >= COALESCE_BYTES
                || now.saturating_duration_since(last_publish) >= COALESCE_INTERVAL;
            if should_publish {
                if !self.publish(&mut file, &mut pending_bytes)? {
                    return Ok(());
                }
                first_publish = false;
                last_publish = now;
            } else if !timeout_armed {
                if let Some(stream) = (&incoming as &dyn Any).downcast_ref::<UnixStream>() {
                    if stream.set_read_timeout(Some(COALESCE_INTERVAL)).is_ok() {
                        timeout_armed = true;
                    } else if !self.publish(&mut file, &mut pending_bytes)? {
                        return Ok(());
                    } else {
                        last_publish = now;
                    }
                } else if pending_bytes > 0 {
                    if !self.publish(&mut file, &mut pending_bytes)? {
                        return Ok(());
                    }
                    last_publish = now;
                }
            }
        }
    }
}
impl Drop for Writer {
    fn drop(&mut self) {
        let mut state = self.0 .0.lock().unwrap_or_else(|e| e.into_inner());
        if thread::panicking() {
            state.error = Some(io::Error::other("写入录制时发生异常"))
        }
        state.done = true;
        self.0 .1.notify_all();
    }
}
pub(super) fn start(
    input: impl Read + Send + 'static,
    output: File,
    reader: File,
) -> io::Result<(Tail, SpoolWriter)> {
    let shared = Shared::default();
    let writer = Writer(shared.clone());
    let handle = thread::Builder::new()
        .name("pa-raw-writer".into())
        .spawn(move || {
            if let Err(error) = writer.drain(input, output) {
                writer.0 .0.lock().unwrap_or_else(|e| e.into_inner()).error = Some(error);
            }
        })?;
    Ok((
        Tail {
            input: reader,
            pos: 0,
            shared: shared.clone(),
        },
        SpoolWriter { handle, shared },
    ))
}
impl Drop for Tail {
    fn drop(&mut self) {
        self.shared
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cancelled = true;
    }
}
impl Read for Tail {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let (lock, wake) = &*self.shared;
        let state = lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = wake
            .wait_while(state, |s| self.pos >= s.end && !s.done && !s.cancelled)
            .unwrap_or_else(|e| e.into_inner());
        if state.cancelled {
            return Ok(0);
        }
        if self.pos == state.end {
            return state.error.take().map_or(Ok(0), Err);
        }
        let n = (state.end - self.pos).min(buf.len() as u64) as usize;
        drop(state);
        let n = self.input.read_at(&mut buf[..n], self.pos)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "录制文件已缩短",
            ));
        }
        self.pos += n as u64;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_slow_consumer_gets_all_bytes_and_the_real_terminal_error() {
        struct Interrupted;
        impl Read for Interrupted {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("injected read failure"))
            }
        }
        let data = (0..(800 * 1024 + 13))
            .map(|i| (i % 253) as u8)
            .collect::<Vec<_>>();
        let (lease, out) = super::super::test_recording();
        let reader = File::open(&lease.path).unwrap();
        let (mut tail, write) = start(
            io::Cursor::new(data.clone()).chain(Interrupted),
            out,
            reader,
        )
        .unwrap();
        write.join().unwrap();
        assert_eq!(
            std::fs::metadata(&lease.path).unwrap().len(),
            data.len() as u64
        );
        let mut buf = Vec::new();
        assert_eq!(
            tail.read_to_end(&mut buf).unwrap_err().to_string(),
            "injected read failure"
        );
        assert_eq!(buf, data);
    }

    #[test]
    fn small_unix_stream_writes_coalesce_and_flush_within_timeout_without_eof() {
        let (mut tx, rx) = UnixStream::pair().unwrap();
        let (lease, out) = super::super::test_recording();
        let reader = File::open(&lease.path).unwrap();
        let (mut tail, write) = start(rx, out, reader).unwrap();

        let mut expected = Vec::new();
        let first = b"first-packet";
        tx.write_all(first).unwrap();
        expected.extend_from_slice(first);
        let mut got = vec![0u8; first.len()];
        tail.read_exact(&mut got).unwrap();
        assert_eq!(got.as_slice(), first.as_slice());

        // Smaller than COALESCE_BYTES and sent right after first publish:
        // must flush via the read timeout without needing EOF.
        let second = b"second-pkt";
        tx.write_all(second).unwrap();
        expected.extend_from_slice(second);
        let started = Instant::now();
        let mut got = vec![0u8; second.len()];
        tail.read_exact(&mut got).unwrap();
        assert_eq!(got.as_slice(), second.as_slice());
        assert!(started.elapsed() < Duration::from_secs(2));

        // Let the writer observe an idle timeout and disarm SO_RCVTIMEO, then send a burst
        // crossing COALESCE_BYTES plus a sub-threshold tail without closing the stream.
        thread::sleep(COALESCE_INTERVAL * 3);
        let chunk = [0x5Au8; 200];
        for _ in 0..200 {
            tx.write_all(&chunk).unwrap();
            expected.extend_from_slice(&chunk);
        }
        let trailing = b"trailing-17-bytes";
        tx.write_all(trailing).unwrap();
        expected.extend_from_slice(trailing);

        let mut burst_got = vec![0u8; 200 * chunk.len() + trailing.len()];
        tail.read_exact(&mut burst_got).unwrap();
        assert_eq!(burst_got.as_slice(), &expected[first.len() + second.len()..]);

        drop(tx);
        let mut eof = [0u8; 1];
        assert_eq!(tail.read(&mut eof).unwrap(), 0);
        write.join().unwrap();
        assert_eq!(std::fs::read(&lease.path).unwrap(), expected);
    }

    #[test]
    fn buffered_tail_bytes_are_flushed_before_read_error() {
        struct TwoChunksThenError {
            step: u8,
        }
        impl Read for TwoChunksThenError {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let chunk: &[u8] = match self.step {
                    0 => b"0123456789abcdef0123456789abcdef",
                    1 => b"buffered-tail-bytes",
                    _ => return Err(io::Error::other("mid-batch read failure")),
                };
                self.step += 1;
                let n = chunk.len().min(buf.len());
                buf[..n].copy_from_slice(&chunk[..n]);
                Ok(n)
            }
        }
        let (lease, out) = super::super::test_recording();
        let reader = File::open(&lease.path).unwrap();
        let (mut tail, write) = start(TwoChunksThenError { step: 0 }, out, reader).unwrap();
        write.join().unwrap();
        let expected = b"0123456789abcdef0123456789abcdefbuffered-tail-bytes";
        assert_eq!(
            std::fs::metadata(&lease.path).unwrap().len(),
            expected.len() as u64
        );
        let mut buf = Vec::new();
        assert_eq!(
            tail.read_to_end(&mut buf).unwrap_err().to_string(),
            "mid-batch read failure"
        );
        assert_eq!(buf.as_slice(), expected.as_slice());
    }

    #[test]
    fn small_non_unix_stream_writes_flush_promptly_without_eof() {
        use std::sync::mpsc;

        struct ChannelReader {
            rx: mpsc::Receiver<Vec<u8>>,
            current: Vec<u8>,
            offset: usize,
        }
        impl Read for ChannelReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                while self.offset >= self.current.len() {
                    match self.rx.recv() {
                        Ok(chunk) => {
                            self.current = chunk;
                            self.offset = 0;
                        }
                        Err(_) => return Ok(0),
                    }
                }
                let remaining = &self.current[self.offset..];
                let n = remaining.len().min(buf.len());
                buf[..n].copy_from_slice(&remaining[..n]);
                self.offset += n;
                Ok(n)
            }
        }

        let (tx, rx) = mpsc::channel();
        let (lease, out) = super::super::test_recording();
        let reader = File::open(&lease.path).unwrap();
        let (mut tail, write) = start(
            ChannelReader {
                rx,
                current: Vec::new(),
                offset: 0,
            },
            out,
            reader,
        )
        .unwrap();

        let (read_tx, read_rx) = mpsc::channel();
        let consumer = thread::spawn(move || {
            let mut first = vec![0u8; 11];
            tail.read_exact(&mut first).unwrap();
            let _ = read_tx.send(first);
            let mut second = vec![0u8; 18];
            tail.read_exact(&mut second).unwrap();
            let _ = read_tx.send(second);
            let mut eof = [0u8; 1];
            assert_eq!(tail.read(&mut eof).unwrap(), 0);
        });

        tx.send(b"first-chunk".to_vec()).unwrap();
        assert_eq!(
            read_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
            b"first-chunk"
        );

        // Immediately send a second write well below COALESCE_BYTES (16 KiB) without closing tx.
        tx.send(b"small-second-chunk".to_vec()).unwrap();
        assert_eq!(
            read_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("small non-UnixStream write must flush promptly without EOF"),
            b"small-second-chunk"
        );

        drop(tx);
        consumer.join().unwrap();
        write.join().unwrap();
        assert_eq!(
            std::fs::read(&lease.path).unwrap(),
            b"first-chunksmall-second-chunk"
        );
    }
}
