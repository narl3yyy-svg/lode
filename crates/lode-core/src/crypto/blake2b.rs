//! BLAKE2b (RFC 7693), unkeyed, with any output length up to 64 bytes, and
//! the variable-length hash H' that Argon2 builds on it (RFC 9106, 3.3).

#![allow(clippy::needless_range_loop)]

const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

#[derive(Clone)]
pub struct Blake2b {
    h: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total: u128,
    out_len: usize,
}

#[inline(always)]
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

impl Blake2b {
    /// A hasher producing `out_len` (1..=64) bytes.
    pub fn new(out_len: usize) -> Self {
        assert!((1..=64).contains(&out_len));
        let mut h = IV;
        h[0] ^= 0x0101_0000 ^ out_len as u64;
        Self { h, buf: [0; 128], buf_len: 0, total: 0, out_len }
    }

    fn compress(&mut self, block: &[u8; 128], last: bool) {
        let mut m = [0u64; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u64::from_le_bytes(block[8 * i..8 * i + 8].try_into().unwrap());
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= self.total as u64;
        v[13] ^= (self.total >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        for r in 0..12 {
            let s = &SIGMA[r % 10];
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    pub fn update(&mut self, mut data: &[u8]) -> &mut Self {
        while !data.is_empty() {
            // The last block must be compressed with the final flag, so a
            // full buffer is only compressed once more data arrives.
            if self.buf_len == 128 {
                self.total += 128;
                let b = self.buf;
                self.compress(&b, false);
                self.buf_len = 0;
            }
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
        }
        self
    }

    pub fn finalize_into(mut self, out: &mut [u8]) {
        assert_eq!(out.len(), self.out_len);
        self.total += self.buf_len as u128;
        let mut b = self.buf;
        b[self.buf_len..].fill(0);
        self.compress(&b, true);
        let mut full = [0u8; 64];
        for (i, w) in self.h.iter().enumerate() {
            full[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
        }
        out.copy_from_slice(&full[..self.out_len]);
    }
}

pub fn blake2b(out: &mut [u8], data: &[u8]) {
    let mut h = Blake2b::new(out.len());
    h.update(data);
    h.finalize_into(out);
}

/// Argon2's variable-length hash H'(input) of `out.len()` bytes.
pub fn blake2b_long(out: &mut [u8], parts: &[&[u8]]) {
    let len = (out.len() as u32).to_le_bytes();
    if out.len() <= 64 {
        let mut h = Blake2b::new(out.len());
        h.update(&len);
        for p in parts {
            h.update(p);
        }
        h.finalize_into(out);
        return;
    }
    let mut v = [0u8; 64];
    let mut h = Blake2b::new(64);
    h.update(&len);
    for p in parts {
        h.update(p);
    }
    h.finalize_into(&mut v);
    out[..32].copy_from_slice(&v[..32]);
    let mut pos = 32;
    while out.len() - pos > 64 {
        let prev = v;
        blake2b(&mut v, &prev);
        out[pos..pos + 32].copy_from_slice(&v[..32]);
        pos += 32;
    }
    let rest = out.len() - pos;
    let prev = v;
    blake2b(&mut out[pos..], &prev);
    let _ = rest;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn rfc7693_abc() {
        let mut out = [0u8; 64];
        blake2b(&mut out, b"abc");
        assert_eq!(
            hex(&out),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        let mut out = [0u8; 64];
        blake2b(&mut out, b"");
        assert_eq!(
            hex(&out),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419\
             d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );
    }

    #[test]
    fn block_boundaries() {
        let data: Vec<u8> = (0..300u32).map(|i| i as u8).collect();
        for n in [127, 128, 129, 256, 300] {
            let mut a = [0u8; 32];
            blake2b(&mut a, &data[..n]);
            let mut h = Blake2b::new(32);
            for c in data[..n].chunks(7) {
                h.update(c);
            }
            let mut b = [0u8; 32];
            h.finalize_into(&mut b);
            assert_eq!(a, b, "{n}");
        }
    }
}
