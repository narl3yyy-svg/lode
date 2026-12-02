//! `bcrypt_pbkdf`, the key derivation OpenSSH uses for passphrase-protected
//! private keys (from OpenBSD's libutil), built on Blowfish.

#![allow(clippy::needless_range_loop)]

use super::blowfish_tables::{P, S};
use super::sha2::sha512;
use crate::zeroize::Zeroize;

struct Blowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

impl Drop for Blowfish {
    fn drop(&mut self) {
        crate::zeroize::wipe(&mut self.p);
        for s in self.s.iter_mut() {
            crate::zeroize::wipe(s);
        }
    }
}

/// Read 4 bytes big-endian from `data`, wrapping around at its end.
fn stream_word(data: &[u8], pos: &mut usize) -> u32 {
    let mut w = 0u32;
    for _ in 0..4 {
        w = (w << 8) | data[*pos] as u32;
        *pos = (*pos + 1) % data.len();
    }
    w
}

impl Blowfish {
    fn new() -> Self {
        Self { p: P, s: S }
    }

    #[inline(always)]
    fn f(&self, x: u32) -> u32 {
        let a = self.s[0][(x >> 24) as usize];
        let b = self.s[1][((x >> 16) & 0xff) as usize];
        let c = self.s[2][((x >> 8) & 0xff) as usize];
        let d = self.s[3][(x & 0xff) as usize];
        (a.wrapping_add(b) ^ c).wrapping_add(d)
    }

    fn encipher(&self, l: &mut u32, r: &mut u32) {
        let mut xl = *l ^ self.p[0];
        let mut xr = *r;
        for i in (1..=16).step_by(2) {
            xr ^= self.f(xl) ^ self.p[i];
            xl ^= self.f(xr) ^ self.p[i + 1];
        }
        *l = xr ^ self.p[17];
        *r = xl;
    }

    /// The expensive key schedule of bcrypt, with a salt.
    fn expand_state(&mut self, data: &[u8], key: &[u8]) {
        let mut j = 0;
        for i in 0..18 {
            self.p[i] ^= stream_word(key, &mut j);
        }
        let (mut l, mut r) = (0u32, 0u32);
        let mut j = 0;
        for i in (0..18).step_by(2) {
            l ^= stream_word(data, &mut j);
            r ^= stream_word(data, &mut j);
            self.encipher(&mut l, &mut r);
            self.p[i] = l;
            self.p[i + 1] = r;
        }
        for b in 0..4 {
            for k in (0..256).step_by(2) {
                l ^= stream_word(data, &mut j);
                r ^= stream_word(data, &mut j);
                self.encipher(&mut l, &mut r);
                self.s[b][k] = l;
                self.s[b][k + 1] = r;
            }
        }
    }

    /// The key schedule without a salt.
    fn expand0_state(&mut self, key: &[u8]) {
        let mut j = 0;
        for i in 0..18 {
            self.p[i] ^= stream_word(key, &mut j);
        }
        let (mut l, mut r) = (0u32, 0u32);
        for i in (0..18).step_by(2) {
            self.encipher(&mut l, &mut r);
            self.p[i] = l;
            self.p[i + 1] = r;
        }
        for b in 0..4 {
            for k in (0..256).step_by(2) {
                self.encipher(&mut l, &mut r);
                self.s[b][k] = l;
                self.s[b][k + 1] = r;
            }
        }
    }
}

fn bcrypt_hash(sha2pass: &[u8; 64], sha2salt: &[u8; 64]) -> [u8; 32] {
    let mut bf = Blowfish::new();
    bf.expand_state(sha2salt, sha2pass);
    for _ in 0..64 {
        bf.expand0_state(sha2salt);
        bf.expand0_state(sha2pass);
    }
    let text = b"OxychromaticBlowfishSwatDynamite";
    let mut cdata = [0u32; 8];
    let mut j = 0;
    for w in cdata.iter_mut() {
        *w = stream_word(text, &mut j);
    }
    for _ in 0..64 {
        for i in (0..8).step_by(2) {
            let (mut l, mut r) = (cdata[i], cdata[i + 1]);
            bf.encipher(&mut l, &mut r);
            cdata[i] = l;
            cdata[i + 1] = r;
        }
    }
    let mut out = [0u8; 32];
    for (i, w) in cdata.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Derive `key.len()` bytes from a passphrase and salt with `rounds` rounds.
pub fn bcrypt_pbkdf(pass: &[u8], salt: &[u8], rounds: u32, key: &mut [u8]) -> bool {
    if rounds < 1 || key.is_empty() || key.len() > 32 * 32 || salt.len() > 1 << 20 {
        return false;
    }
    let stride = key.len().div_ceil(32);
    let amt = key.len().div_ceil(stride);
    let mut sha2pass = sha512(pass);
    let mut remaining = key.len();
    let mut count = 1u32;
    while remaining > 0 {
        let mut countsalt = salt.to_vec();
        countsalt.extend_from_slice(&count.to_be_bytes());
        let sha2salt = sha512(&countsalt);
        let mut tmp = bcrypt_hash(&sha2pass, &sha2salt);
        let mut out = tmp;
        for _ in 1..rounds {
            let sha2salt = sha512(&tmp);
            tmp = bcrypt_hash(&sha2pass, &sha2salt);
            for (o, t) in out.iter_mut().zip(tmp.iter()) {
                *o ^= t;
            }
        }
        let take = amt.min(remaining);
        let mut written = 0;
        for i in 0..take {
            let dest = i * stride + (count as usize - 1);
            if dest >= key.len() {
                break;
            }
            key[dest] = out[i];
            written += 1;
        }
        remaining -= written;
        out.zeroize();
        tmp.zeroize();
        count += 1;
    }
    sha2pass.zeroize();
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    #[cfg_attr(miri, ignore = "minutes under Miri; no unsafe code, and fuzzed against bcrypt-pbkdf")]
    fn known_answers() {
        // From the test suite of the bcrypt-pbkdf crate / OpenBSD.
        let mut out = [0u8; 32];
        assert!(bcrypt_pbkdf(b"password", b"salt", 4, &mut out));
        assert_eq!(hex(&out), "5bbf0cc293587f1c3635555c27796598d47e579071bf427e9d8fbe842aba34d9");
        let mut out = [0u8; 16];
        assert!(bcrypt_pbkdf(b"password", b"\x00", 4, &mut out));
        assert_eq!(hex(&out), "c12b566235eee04c212598970a579a67");
    }
}
