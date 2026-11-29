//! ChaCha20 and Poly1305 (RFC 8439), XChaCha20-Poly1305
//! (draft-irtf-cfrg-xchacha), and the original 64-bit-nonce ChaCha20 used by
//! OpenSSH's `chacha20-poly1305@openssh.com`.

#![allow(clippy::needless_range_loop)]

use crate::zeroize::Zeroize;

const SIGMA: [u32; 4] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

#[inline(always)]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn rounds(s: &mut [u32; 16]) {
    for _ in 0..10 {
        qr(s, 0, 4, 8, 12);
        qr(s, 1, 5, 9, 13);
        qr(s, 2, 6, 10, 14);
        qr(s, 3, 7, 11, 15);
        qr(s, 0, 5, 10, 15);
        qr(s, 1, 6, 11, 12);
        qr(s, 2, 7, 8, 13);
        qr(s, 3, 4, 9, 14);
    }
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// A ChaCha20 key stream. Words 12..16 of the state are the block counter
/// and nonce; their split depends on the variant.
#[derive(Clone)]
pub struct ChaCha20 {
    state: [u32; 16],
    /// Counter words: 1 (IETF, 32-bit counter) or 2 (original, 64-bit).
    counter_words: usize,
}

impl Drop for ChaCha20 {
    fn drop(&mut self) {
        for w in self.state.iter_mut() {
            // SAFETY: valid exclusive reference.
            unsafe { std::ptr::write_volatile(w, 0) };
        }
    }
}

impl ChaCha20 {
    fn key_state(key: &[u8; 32]) -> [u32; 16] {
        let mut s = [0u32; 16];
        s[..4].copy_from_slice(&SIGMA);
        for i in 0..8 {
            s[4 + i] = le32(&key[4 * i..]);
        }
        s
    }

    /// RFC 8439: 96-bit nonce, 32-bit block counter.
    pub fn ietf(key: &[u8; 32], nonce: &[u8; 12], counter: u32) -> Self {
        let mut state = Self::key_state(key);
        state[12] = counter;
        state[13] = le32(&nonce[0..]);
        state[14] = le32(&nonce[4..]);
        state[15] = le32(&nonce[8..]);
        Self { state, counter_words: 1 }
    }

    /// The original ChaCha20: 64-bit nonce, 64-bit block counter.
    pub fn original(key: &[u8; 32], nonce: &[u8; 8], counter: u64) -> Self {
        let mut state = Self::key_state(key);
        state[12] = counter as u32;
        state[13] = (counter >> 32) as u32;
        state[14] = le32(&nonce[0..]);
        state[15] = le32(&nonce[4..]);
        Self { state, counter_words: 2 }
    }

    fn block(&mut self) -> [u8; 64] {
        let mut x = self.state;
        rounds(&mut x);
        let mut out = [0u8; 64];
        for i in 0..16 {
            out[4 * i..4 * i + 4].copy_from_slice(&x[i].wrapping_add(self.state[i]).to_le_bytes());
        }
        x.zeroize_words();
        self.state[12] = self.state[12].wrapping_add(1);
        if self.counter_words == 2 && self.state[12] == 0 {
            self.state[13] = self.state[13].wrapping_add(1);
        }
        out
    }

    /// XOR the key stream into `data`, starting at the current block.
    pub fn apply(&mut self, data: &mut [u8]) {
        for chunk in data.chunks_mut(64) {
            let mut ks = self.block();
            for (d, k) in chunk.iter_mut().zip(ks.iter()) {
                *d ^= k;
            }
            ks.zeroize();
        }
    }
}

trait ZeroWords {
    fn zeroize_words(&mut self);
}

impl ZeroWords for [u32; 16] {
    fn zeroize_words(&mut self) {
        for w in self.iter_mut() {
            // SAFETY: valid exclusive reference.
            unsafe { std::ptr::write_volatile(w, 0) };
        }
    }
}

/// HChaCha20: a 256-bit subkey from a key and a 128-bit nonce.
pub fn hchacha20(key: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut s = ChaCha20::key_state(key);
    for i in 0..4 {
        s[12 + i] = le32(&nonce[4 * i..]);
    }
    rounds(&mut s);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[4 * i..4 * i + 4].copy_from_slice(&s[i].to_le_bytes());
        out[16 + 4 * i..16 + 4 * i + 4].copy_from_slice(&s[12 + i].to_le_bytes());
    }
    s.zeroize_words();
    out
}

// ---------------------------------------------------------------------------
// Poly1305 (64-bit limbs: 44 + 44 + 42 bits)

pub struct Poly1305 {
    r: [u64; 3],
    h: [u64; 3],
    pad: [u64; 2],
    buf: [u8; 16],
    buf_len: usize,
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        self.r = [0; 3];
        self.pad = [0; 2];
        std::hint::black_box(&self.r);
    }
}

impl Poly1305 {
    pub fn new(key: &[u8; 32]) -> Self {
        let t0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
        let t1 = u64::from_le_bytes(key[8..16].try_into().unwrap());
        // Clamp r.
        let r0 = t0 & 0xffc0fffffff;
        let r1 = ((t0 >> 44) | (t1 << 20)) & 0xfffffc0ffff;
        let r2 = (t1 >> 24) & 0x00ffffffc0f;
        let pad =
            [u64::from_le_bytes(key[16..24].try_into().unwrap()), u64::from_le_bytes(key[24..32].try_into().unwrap())];
        Self { r: [r0, r1, r2], h: [0; 3], pad, buf: [0; 16], buf_len: 0 }
    }

    fn blocks(&mut self, m: &[u8], hibit: u64) {
        let [r0, r1, r2] = self.r;
        let s1 = r1 * (5 << 2);
        let s2 = r2 * (5 << 2);
        let [mut h0, mut h1, mut h2] = self.h;
        for b in m.chunks_exact(16) {
            let t0 = u64::from_le_bytes(b[0..8].try_into().unwrap());
            let t1 = u64::from_le_bytes(b[8..16].try_into().unwrap());
            h0 += t0 & 0xfffffffffff;
            h1 += ((t0 >> 44) | (t1 << 20)) & 0xfffffffffff;
            h2 += ((t1 >> 24) & 0x3ffffffffff) | hibit;

            let d0 = h0 as u128 * r0 as u128 + h1 as u128 * s2 as u128 + h2 as u128 * s1 as u128;
            let mut d1 = h0 as u128 * r1 as u128 + h1 as u128 * r0 as u128 + h2 as u128 * s2 as u128;
            let mut d2 = h0 as u128 * r2 as u128 + h1 as u128 * r1 as u128 + h2 as u128 * r0 as u128;

            let mut c = (d0 >> 44) as u64;
            h0 = d0 as u64 & 0xfffffffffff;
            d1 += c as u128;
            c = (d1 >> 44) as u64;
            h1 = d1 as u64 & 0xfffffffffff;
            d2 += c as u128;
            c = (d2 >> 42) as u64;
            h2 = d2 as u64 & 0x3ffffffffff;
            h0 += c * 5;
            c = h0 >> 44;
            h0 &= 0xfffffffffff;
            h1 += c;
        }
        self.h = [h0, h1, h2];
    }

    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len < 16 {
                return;
            }
            let b = self.buf;
            self.blocks(&b, 1 << 40);
            self.buf_len = 0;
        }
        let full = data.len() / 16 * 16;
        self.blocks(&data[..full], 1 << 40);
        let rest = &data[full..];
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buf_len = rest.len();
    }

    /// Feed zeros up to the next multiple of 16 bytes (AEAD padding).
    fn pad16(&mut self) {
        if self.buf_len > 0 {
            self.update(&[0u8; 16][..16 - self.buf_len]);
        }
    }

    pub fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let mut b = [0u8; 16];
            b[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            b[self.buf_len] = 1;
            self.blocks(&b, 0);
        }
        let [mut h0, mut h1, mut h2] = self.h;
        // Fully carry h.
        let mut c = h1 >> 44;
        h1 &= 0xfffffffffff;
        h2 += c;
        c = h2 >> 42;
        h2 &= 0x3ffffffffff;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= 0xfffffffffff;
        h1 += c;
        c = h1 >> 44;
        h1 &= 0xfffffffffff;
        h2 += c;
        c = h2 >> 42;
        h2 &= 0x3ffffffffff;
        h0 += c * 5;
        c = h0 >> 44;
        h0 &= 0xfffffffffff;
        h1 += c;
        // g = h + -p
        let mut g0 = h0.wrapping_add(5);
        c = g0 >> 44;
        g0 &= 0xfffffffffff;
        let mut g1 = h1.wrapping_add(c);
        c = g1 >> 44;
        g1 &= 0xfffffffffff;
        let g2 = h2.wrapping_add(c).wrapping_sub(1 << 42);
        // Select h if h < p, else g (constant time).
        let mask = (g2 >> 63).wrapping_sub(1);
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        // h = h + pad
        let t0 = self.pad[0];
        let t1 = self.pad[1];
        h0 += t0 & 0xfffffffffff;
        c = h0 >> 44;
        h0 &= 0xfffffffffff;
        h1 += (((t0 >> 44) | (t1 << 20)) & 0xfffffffffff) + c;
        c = h1 >> 44;
        h1 &= 0xfffffffffff;
        h2 += ((t1 >> 24) & 0x3ffffffffff) + c;
        h2 &= 0x3ffffffffff;
        let lo = h0 | (h1 << 44);
        let hi = (h1 >> 20) | (h2 << 24);
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&lo.to_le_bytes());
        out[8..].copy_from_slice(&hi.to_le_bytes());
        out
    }
}

pub fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut p = Poly1305::new(key);
    p.update(msg);
    p.finalize()
}

/// Constant-time comparison.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    std::hint::black_box(d) == 0
}

// ---------------------------------------------------------------------------
// AEAD

fn aead_tag(otk: &[u8; 32], aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut p = Poly1305::new(otk);
    p.update(aad);
    p.pad16();
    p.update(ct);
    p.pad16();
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    p.update(&lens);
    p.finalize()
}

/// ChaCha20 with the subkey and nonce of XChaCha20.
fn xchacha(key: &[u8; 32], nonce: &[u8; 24]) -> ChaCha20 {
    let mut sub = hchacha20(key, nonce[..16].try_into().unwrap());
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&nonce[16..]);
    let c = ChaCha20::ietf(&sub, &n, 0);
    sub.zeroize();
    c
}

fn one_time_key(c: &mut ChaCha20) -> [u8; 32] {
    let mut block = c.block(); // counter 0
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block[..32]);
    block.zeroize();
    otk
}

/// XChaCha20-Poly1305: encrypt `buf` in place and return the tag.
pub fn xchacha20poly1305_seal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
    let mut c = xchacha(key, nonce);
    let mut otk = one_time_key(&mut c);
    c.apply(buf); // from counter 1
    let tag = aead_tag(&otk, aad, buf);
    otk.zeroize();
    tag
}

/// XChaCha20-Poly1305: check the tag, then decrypt `buf` in place. On a
/// wrong tag nothing is decrypted.
pub fn xchacha20poly1305_open(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buf: &mut [u8], tag: &[u8; 16]) -> bool {
    let mut c = xchacha(key, nonce);
    let mut otk = one_time_key(&mut c);
    let ok = ct_eq(&aead_tag(&otk, aad, buf), tag);
    otk.zeroize();
    if ok {
        c.apply(buf);
    }
    ok
}

/// ChaCha20-Poly1305 (RFC 8439) with a 96-bit nonce, for the test vectors.
#[cfg(test)]
fn chacha20poly1305_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], buf: &mut [u8]) -> [u8; 16] {
    let mut c = ChaCha20::ietf(key, nonce, 0);
    let otk = one_time_key(&mut c);
    c.apply(buf);
    aead_tag(&otk, aad, buf)
}

/// `chacha20-poly1305@openssh.com` decryption of a block of data with no
/// length header (as used for private key files): `key` is the 64 bytes
/// derived from the passphrase; the first half is the main key.
pub fn openssh_chacha_open(key: &[u8; 64], seq: u64, buf: &mut [u8], tag: &[u8; 16]) -> bool {
    let main: [u8; 32] = key[..32].try_into().unwrap();
    let nonce = seq.to_be_bytes();
    let mut c = ChaCha20::original(&main, &nonce, 0);
    let mut otk = one_time_key(&mut c);
    let ok = ct_eq(&poly1305(&otk, buf), tag);
    otk.zeroize();
    if ok {
        ChaCha20::original(&main, &nonce, 1).apply(buf);
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn rfc8439_poly1305() {
        // Section 2.5.2.
        let key: [u8; 32] =
            unhex("85:d6:be:78:57:55:6d:33:7f:44:52:fe:42:d5:06:a8:01:03:80:8a:fb:0d:b2:fd:4a:bf:f6:af:41:49:f5:1b")
                .try_into()
                .unwrap();
        let tag = poly1305(&key, b"Cryptographic Forum Research Group");
        assert_eq!(tag.to_vec(), unhex("a8:06:1d:c1:30:51:36:c6:c2:2b:8b:af:0c:01:27:a9"));
    }

    #[test]
    fn rfc8439_aead() {
        // Section 2.8.2.
        let key: [u8; 32] =
            unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").try_into().unwrap();
        let nonce: [u8; 12] = unhex("070000004041424344454647").try_into().unwrap();
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let mut msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
        let tag = chacha20poly1305_seal(&key, &nonce, &aad, &mut msg);
        assert_eq!(&msg[..16], &unhex("d31a8d34648e60db7b86afbc53ef7ec2")[..]);
        assert_eq!(tag.to_vec(), unhex("1ae10b594f09e26a7e902ecbd0600691"));
    }

    #[test]
    fn xchacha_draft_vector() {
        // draft-irtf-cfrg-xchacha-03, section 2.2.1 (HChaCha20).
        let key: [u8; 32] =
            unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f").try_into().unwrap();
        let nonce: [u8; 16] = unhex("000000090000004a0000000031415927").try_into().unwrap();
        assert_eq!(
            hchacha20(&key, &nonce).to_vec(),
            unhex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
        );
        // Appendix A.3.1 (XChaCha20-Poly1305).
        let key: [u8; 32] =
            unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").try_into().unwrap();
        let nonce: [u8; 24] = unhex("404142434445464748494a4b4c4d4e4f5051525354555657").try_into().unwrap();
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let mut msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".to_vec();
        let orig = msg.clone();
        let tag = xchacha20poly1305_seal(&key, &nonce, &aad, &mut msg);
        assert_eq!(&msg[..16], &unhex("bd6d179d3e83d43b9576579493c0e939")[..]);
        assert_eq!(tag.to_vec(), unhex("c0875924c1c7987947deafd8780acf49"));
        assert!(xchacha20poly1305_open(&key, &nonce, &aad, &mut msg, &tag));
        assert_eq!(msg, orig);
        let mut bad = tag;
        bad[0] ^= 1;
        let mut again = msg.clone();
        xchacha20poly1305_seal(&key, &nonce, &aad, &mut again);
        assert!(!xchacha20poly1305_open(&key, &nonce, &aad, &mut again, &bad));
    }
}
