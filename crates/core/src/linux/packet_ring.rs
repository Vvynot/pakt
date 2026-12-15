//! Receive-only TPACKET_V3. One consumer; each call borrows at most one
//! ready block until the caller requests the next packet. No promiscuous mode.
//! Layout and ownership: Linux UAPI if_packet.h and networking/packet_mmap.
use super::native::SNAPLEN;
use std::{
    io,
    mem::{offset_of, size_of},
    os::fd::{AsRawFd, OwnedFd},
    ptr::NonNull,
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

const BLOCK: usize = 256 * 1024;
const BLOCKS: usize = 16;
pub(super) const MAPPED: usize = BLOCK * BLOCKS;
const STATUS: usize =
    offset_of!(libc::tpacket_block_desc, hdr) + offset_of!(libc::tpacket_hdr_v1, block_status);
const VERSION: u32 = libc::tpacket_versions::TPACKET_V3 as u32;

pub(super) struct Rx {
    base: NonNull<u8>,
    index: usize,
    cursor: Option<Cursor>,
}

// SAFETY: a unique mapping moves to the receive worker with its socket.
// No borrowed frame or slice outlives the exclusive borrow of the worker.
unsafe impl Send for Rx {}

impl Drop for Rx {
    fn drop(&mut self) {
        // SAFETY: same address and extent as the successful mmap in open.
        unsafe {
            libc::munmap(self.base.as_ptr().cast(), MAPPED);
        }
    }
}

pub(super) struct Packet<'a> {
    pub bytes: &'a [u8],
    pub wire_len: u32,
    pub timestamp: Duration,
    pub packet_type: u8,
    pub vlan: Option<(u16, u16)>,
}

impl Rx {
    /// The socket is still protocol-zero here. On failure the caller discards
    /// it before retrying with recvmsg on a new socket.
    pub(super) fn open(fd: &OwnedFd) -> io::Result<Self> {
        let req = libc::tpacket_req3 {
            tp_block_size: BLOCK as u32,
            tp_block_nr: BLOCKS as u32,
            // V3 packs variable-size records within each block. This is the
            // registration stride, not the snapshot length.
            tp_frame_size: 2048,
            tp_frame_nr: (MAPPED / 2048) as u32,
            tp_retire_blk_tov: 8,
            tp_sizeof_priv: 0,
            tp_feature_req_word: 0,
        };
        let raw = fd.as_raw_fd();
        // SAFETY: pointers reference initialized Linux UAPI values of the
        // indicated size. Only PACKET_RX_RING is installed.
        let addr = unsafe {
            if libc::setsockopt(
                raw,
                libc::SOL_PACKET,
                libc::PACKET_VERSION,
                (&VERSION as *const u32).cast(),
                size_of::<u32>() as _,
            ) < 0
                || libc::setsockopt(
                    raw,
                    libc::SOL_PACKET,
                    libc::PACKET_RX_RING,
                    (&req as *const libc::tpacket_req3).cast(),
                    size_of::<libc::tpacket_req3>() as _,
                ) < 0
            {
                return Err(io::Error::last_os_error());
            }
            libc::mmap(
                std::ptr::null_mut(),
                MAPPED,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                raw,
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(base) = NonNull::new(addr.cast::<u8>()) else {
            // SAFETY: successful mapping at address zero cannot be a Rust reference.
            unsafe {
                libc::munmap(addr, MAPPED);
            }
            return Err(io::Error::other("zero address for packet ring"));
        };
        Ok(Self {
            base,
            index: 0,
            cursor: None,
        })
    }
    fn current(&self) -> *mut u8 {
        // SAFETY: index is always in 0..BLOCKS, base is page aligned.
        unsafe { self.base.as_ptr().add(self.index * BLOCK) }
    }
    fn state(&self) -> &AtomicU32 {
        // SAFETY: block_status is an aligned u32; only this word is accessed
        // while the kernel owns the block. Never alias it in an active payload.
        unsafe { AtomicU32::from_ptr(self.current().add(STATUS).cast()) }
    }
    fn ready(&self) -> bool {
        self.state().load(Ordering::Acquire) & libc::TP_STATUS_USER != 0
    }
    pub(super) fn next(
        &mut self,
        fd: &OwnedFd,
        timeout: Duration,
    ) -> io::Result<Option<Packet<'_>>> {
        if self.cursor.as_ref().is_some_and(|c| c.remaining == 0) {
            // Release on the next exclusive borrow, not while the last frame is live.
            self.cursor = None;
            self.state().store(0, Ordering::Release);
            self.index = (self.index + 1) % BLOCKS;
        }
        if self.cursor.is_none() && !self.ready() && (!readable(fd, timeout)? || !self.ready()) {
            return Ok(None);
        }
        // SAFETY: TP_STATUS_USER transferred this block to the consumer. The
        // kernel must wait for TP_STATUS_KERNEL. The returned lifetime prevents
        // the next call (or munmap) until this packet is no longer borrowed.
        let block = unsafe { std::slice::from_raw_parts(self.current(), BLOCK) };
        if self.cursor.is_none() {
            self.cursor = Some(Cursor::new(block)?)
        }
        self.cursor.as_mut().unwrap().pop(block).map(Some)
    }
}

pub(super) fn readable(fd: &OwnedFd, wait: Duration) -> io::Result<bool> {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: exactly one valid pollfd, socket outlives the call.
    let n = unsafe { libc::poll(&mut p, 1, wait.as_millis().min(i32::MAX as u128) as i32) };
    if n < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::Interrupted {
            Ok(false)
        } else {
            Err(e)
        };
    }
    if n != 0 && p.revents & libc::POLLIN == 0 {
        return Err(io::Error::other("packet socket poll error"));
    }
    Ok(n > 0)
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid packet ring header or record length",
    )
}

struct Cursor {
    offset: usize,
    end: usize,
    remaining: usize,
}
impl Cursor {
    fn new(block: &[u8]) -> io::Result<Self> {
        // Only read scalar fields needed for range validation.
        let word = |pos: usize| -> io::Result<usize> {
            let b = block.get(pos..pos + 4).ok_or_else(invalid)?;
            Ok(u32::from_ne_bytes(b.try_into().unwrap()) as usize)
        };
        let hdr = offset_of!(libc::tpacket_block_desc, hdr);
        let offset = word(hdr + offset_of!(libc::tpacket_hdr_v1, offset_to_first_pkt))?;
        let end = word(hdr + offset_of!(libc::tpacket_hdr_v1, blk_len))?;
        let remaining = word(hdr + offset_of!(libc::tpacket_hdr_v1, num_pkts))?;
        if word(0)? != VERSION as usize
            || offset < size_of::<libc::tpacket_block_desc>()
            || end > block.len()
            || offset >= end
            || remaining == 0
            || remaining > (end - offset) / libc::TPACKET3_HDRLEN
        {
            return Err(invalid());
        }
        Ok(Self {
            offset,
            end,
            remaining,
        })
    }
    fn pop<'a>(&mut self, block: &'a [u8]) -> io::Result<Packet<'a>> {
        let record = block
            .get(self.offset..self.end)
            .filter(|v| v.len() >= libc::TPACKET3_HDRLEN && self.remaining != 0)
            .ok_or_else(invalid)?;
        // SAFETY: size checked above; tpacket3_hdr consists only of integers.
        // Block records can be aligned to 8 bytes instead of TPACKET_ALIGNMENT.
        let h = unsafe {
            record
                .as_ptr()
                .cast::<libc::tpacket3_hdr>()
                .read_unaligned()
        };
        let next = if self.remaining == 1 {
            record.len()
        } else {
            h.tp_next_offset as usize
        };
        let start = h.tp_mac as usize;
        let end = start
            .checked_add(h.tp_snaplen as usize)
            .ok_or_else(invalid)?;
        if next > record.len()
            || start < libc::TPACKET3_HDRLEN
            || end > next
            || h.tp_snaplen > h.tp_len
            || h.tp_nsec >= 1_000_000_000
        {
            return Err(invalid());
        }
        let addr = libc::TPACKET3_HDRLEN - size_of::<libc::sockaddr_ll>();
        let packet_type = record[addr + offset_of!(libc::sockaddr_ll, sll_pkttype)];
        self.remaining -= 1;
        self.offset += next;
        Ok(Packet {
            bytes: &record[start..end.min(start + SNAPLEN)],
            wire_len: h.tp_len,
            timestamp: Duration::new(h.tp_sec.into(), h.tp_nsec),
            packet_type,
            vlan: super::vlan_from_auxdata(
                h.tp_status,
                h.hv1.tp_vlan_tpid,
                h.hv1.tp_vlan_tci as u16,
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Two short frames, padded in the same way as the ABI on a 64-bit kernel.
    const FIRST: usize = 48;
    const STRIDE: usize = 104;
    fn put(buf: &mut [u8], at: usize, n: u32) {
        buf[at..at + 4].copy_from_slice(&n.to_ne_bytes())
    }
    fn sample() -> Vec<u8> {
        let mut b = vec![0u8; FIRST + STRIDE * 2];
        put(&mut b, 0, VERSION);
        put(&mut b, STATUS, libc::TP_STATUS_USER);
        put(&mut b, STATUS + 4, 2);
        put(&mut b, STATUS + 8, FIRST as u32);
        let len = b.len();
        put(&mut b, STATUS + 12, len as u32);
        for (i, chunk) in b[FIRST..].chunks_exact_mut(STRIDE).enumerate() {
            put(chunk, 0, if i == 0 { STRIDE as u32 } else { 0 });
            put(chunk, 4, 1_000);
            put(chunk, 8, i as u32 + 99);
            put(chunk, 12, 16);
            put(chunk, 16, 18);
            put(chunk, 20, libc::TP_STATUS_VLAN_VALID);
            chunk[24..26].copy_from_slice(&82u16.to_ne_bytes());
            put(chunk, 32, 55);
            chunk[48 + offset_of!(libc::sockaddr_ll, sll_pkttype)] = if i == 0 { 4 } else { 0 };
            chunk[82..98].fill(i as u8 + 5);
        }
        b
    }
    #[test]
    fn preserves_timestamps_direction_wire_size_and_vlan_across_unaligned_frames() {
        let bytes = sample();
        let mut cursor = Cursor::new(&bytes).unwrap();
        for i in 0..2u8 {
            let p = cursor.pop(&bytes).unwrap();
            assert_eq!(p.bytes, &[5 + i; 16]);
            assert_eq!(p.timestamp, Duration::new(1000, 99 + i as u32));
            assert_eq!(p.wire_len, 18);
            assert_eq!(p.vlan, Some((0x8100, 55)));
            assert_eq!(p.packet_type, if i == 0 { 4 } else { 0 });
        }
        assert!(cursor.pop(&bytes).is_err());
    }
    #[test]
    fn rejects_short_headers_bad_offsets_oversized_and_invalid_records() {
        let bytes = sample();
        for n in 0..bytes.len() {
            assert!(Cursor::new(&bytes[..n]).is_err())
        }
        for (idx, x) in [
            (0, 1),
            (STATUS + 8, 2),
            (STATUS + 12, 9999),
            (STATUS + 4, 0),
            (STATUS + 4, u32::MAX),
            (FIRST, 0),
            (FIRST, 24),
            (FIRST, u32::MAX),
            (FIRST + 24, 2),
            (FIRST + 8, 1_000_000_000),
            (FIRST + 12, 20),
            (FIRST + 12, u32::MAX),
            (FIRST + 16, 0),
        ] {
            let mut damaged = bytes.clone();
            put(&mut damaged, idx, x);
            assert!(
                Cursor::new(&damaged)
                    .and_then(|mut c| c.pop(&damaged))
                    .is_err(),
                "offset {idx} value {x}"
            );
        }
    }
}
