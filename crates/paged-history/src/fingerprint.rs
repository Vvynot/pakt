use crate::platform;
use std::fs::File;
use std::io::{self, Read, Write};

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Files up to 4 MiB are always hashed completely; larger files use a fast
/// head+middle+tail 768 KiB content sample unless full SHA-256 is requested.
const FULL_HASH_THRESHOLD: u64 = 4 * 1024 * 1024;
const SAMPLE_WINDOW: usize = 256 * 1024;

pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffered: usize,
    bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buffer: [0; 64],
            buffered: 0,
            bytes: 0,
        }
    }
}

impl Sha256 {
    pub fn update(&mut self, mut input: &[u8]) {
        self.bytes = self.bytes.wrapping_add(input.len() as u64);
        if self.buffered != 0 {
            let take = (64 - self.buffered).min(input.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&input[..take]);
            self.buffered += take;
            input = &input[take..];
            if self.buffered == 64 {
                let block = self.buffer;
                self.compress(&block);
                self.buffered = 0;
            }
        }
        while input.len() >= 64 {
            let block: &[u8; 64] = input[..64].try_into().expect("fixed block");
            self.compress(block);
            input = &input[64..];
        }
        if !input.is_empty() {
            self.buffer[..input.len()].copy_from_slice(input);
            self.buffered = input.len();
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let at = i * 4;
            *word = u32::from_be_bytes(block[at..at + 4].try_into().expect("word"));
        }
        for i in 16..64 {
            let x = w[i - 15];
            let y = w[i - 2];
            let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
            let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(choice)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }

    pub fn finish_hex(mut self) -> String {
        let bit_len = self.bytes.wrapping_mul(8);
        self.buffer[self.buffered] = 0x80;
        self.buffered += 1;
        if self.buffered > 56 {
            self.buffer[self.buffered..].fill(0);
            let block = self.buffer;
            self.compress(&block);
            self.buffer = [0; 64];
        } else {
            self.buffer[self.buffered..56].fill(0);
        }
        self.buffer[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buffer;
        self.compress(&block);
        let mut result = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write as _;
            write!(&mut result, "{word:08x}").expect("string write");
        }
        result
    }
}

impl Write for Sha256 {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn reader_hex(reader: &mut impl Read) -> io::Result<String> {
    let mut state = Sha256::default();
    let mut buffer = [0u8; 128 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        state.update(&buffer[..count]);
    }
    Ok(state.finish_hex())
}

/// Fast content fingerprint: full SHA-256 for files <= 4 MiB or when `full` is
/// requested; head + middle + tail 256 KiB slices + length for large files.
pub fn file_fingerprint_hex(file: &File, file_len: u64, full: bool) -> io::Result<String> {
    if full || file_len <= FULL_HASH_THRESHOLD {
        let mut state = Sha256::default();
        let mut buffer = vec![0u8; 128 * 1024];
        let mut offset = 0u64;
        while offset < file_len {
            let want = (file_len - offset).min(buffer.len() as u64) as usize;
            platform::read_exact_at(file, &mut buffer[..want], offset)?;
            state.update(&buffer[..want]);
            offset += want as u64;
        }
        return Ok(format!("full:{}", state.finish_hex()));
    }
    let mut state = Sha256::default();
    state.update(&file_len.to_be_bytes());
    let mut buffer = vec![0u8; SAMPLE_WINDOW];
    let mid = (file_len / 2).saturating_sub((SAMPLE_WINDOW / 2) as u64);
    let tail = file_len.saturating_sub(SAMPLE_WINDOW as u64);
    for offset in [0u64, mid, tail] {
        platform::read_exact_at(file, &mut buffer, offset)?;
        state.update(&buffer);
    }
    Ok(format!("sample:{}", state.finish_hex()))
}

#[cfg(test)]
mod tests {
    use super::Sha256;

    #[test]
    fn sha256_known_vectors_and_chunking() {
        let empty = Sha256::default();
        assert_eq!(
            empty.finish_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut abc = Sha256::default();
        abc.update(b"abc");
        assert_eq!(
            abc.finish_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let bytes = vec![0x5a; 1_000_003];
        let mut whole = Sha256::default();
        whole.update(&bytes);
        let expected = whole.finish_hex();
        let mut chunks = Sha256::default();
        for piece in bytes.chunks(137) {
            chunks.update(piece);
        }
        assert_eq!(chunks.finish_hex(), expected);
    }
}
