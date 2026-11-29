//! AES (FIPS-197) with the modes OpenSSH uses to protect private key files:
//! CTR, CBC (decryption) and GCM (NIST SP 800-38D). Only used to read a key
//! file once, so it favours clarity over speed.

#![allow(clippy::needless_range_loop)]

const fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 }
}

const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    p
}

/// The S-box: multiplicative inverse in GF(2^8) followed by the affine map.
const SBOX: [u8; 256] = {
    let mut s = [0u8; 256];
    let mut x = 0usize;
    while x < 256 {
        // Inverse by search (x^254 would also do); 0 maps to 0.
        let mut inv = 0u8;
        if x != 0 {
            let mut y = 1usize;
            while y < 256 {
                if gmul(x as u8, y as u8) == 1 {
                    inv = y as u8;
                }
                y += 1;
            }
        }
        let b = inv;
        s[x] = b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63;
        x += 1;
    }
    s
};

const INV_SBOX: [u8; 256] = {
    let mut s = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        s[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    s
};

pub struct Aes {
    round_keys: Vec<[u8; 16]>,
}

impl Drop for Aes {
    fn drop(&mut self) {
        for rk in self.round_keys.iter_mut() {
            for b in rk.iter_mut() {
                // SAFETY: valid exclusive reference.
                unsafe { std::ptr::write_volatile(b, 0) };
            }
        }
    }
}

impl Aes {
    /// A 16-, 24- or 32-byte key.
    pub fn new(key: &[u8]) -> Self {
        let nk = key.len() / 4;
        assert!(matches!(nk, 4 | 6 | 8) && key.len() % 4 == 0);
        let rounds = nk + 6;
        let total = 4 * (rounds + 1);
        let mut w: Vec<[u8; 4]> = key.chunks(4).map(|c| [c[0], c[1], c[2], c[3]]).collect();
        let mut rcon = 1u8;
        for i in nk..total {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t = [SBOX[t[1] as usize] ^ rcon, SBOX[t[2] as usize], SBOX[t[3] as usize], SBOX[t[0] as usize]];
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                t = t.map(|b| SBOX[b as usize]);
            }
            let p = w[i - nk];
            w.push([p[0] ^ t[0], p[1] ^ t[1], p[2] ^ t[2], p[3] ^ t[3]]);
        }
        let round_keys = w.chunks(4).map(|c| std::array::from_fn(|i| c[i / 4][i % 4])).collect();
        for x in w.iter_mut() {
            *x = [0; 4];
        }
        Self { round_keys }
    }

    pub fn encrypt_block(&self, b: &mut [u8; 16]) {
        let n = self.round_keys.len() - 1;
        xor(b, &self.round_keys[0]);
        for r in 1..=n {
            for x in b.iter_mut() {
                *x = SBOX[*x as usize];
            }
            shift_rows(b);
            if r != n {
                mix_columns(b);
            }
            xor(b, &self.round_keys[r]);
        }
    }

    pub fn decrypt_block(&self, b: &mut [u8; 16]) {
        let n = self.round_keys.len() - 1;
        xor(b, &self.round_keys[n]);
        for r in (0..n).rev() {
            inv_shift_rows(b);
            for x in b.iter_mut() {
                *x = INV_SBOX[*x as usize];
            }
            xor(b, &self.round_keys[r]);
            if r != 0 {
                inv_mix_columns(b);
            }
        }
    }

    /// CTR mode with a 128-bit big-endian counter block.
    pub fn ctr(&self, iv: &[u8; 16], data: &mut [u8]) {
        let mut ctr = *iv;
        for chunk in data.chunks_mut(16) {
            let mut ks = ctr;
            self.encrypt_block(&mut ks);
            for (d, k) in chunk.iter_mut().zip(ks.iter()) {
                *d ^= k;
            }
            for i in (0..16).rev() {
                ctr[i] = ctr[i].wrapping_add(1);
                if ctr[i] != 0 {
                    break;
                }
            }
        }
    }

    /// CBC decryption; `data` must be a multiple of 16 bytes.
    pub fn cbc_decrypt(&self, iv: &[u8; 16], data: &mut [u8]) -> bool {
        if data.len() % 16 != 0 {
            return false;
        }
        let mut prev = *iv;
        for chunk in data.chunks_mut(16) {
            let c: [u8; 16] = chunk.try_into().unwrap();
            let mut p = c;
            self.decrypt_block(&mut p);
            xor(&mut p, &prev);
            chunk.copy_from_slice(&p);
            prev = c;
        }
        true
    }

    /// GCM decryption with a 96-bit IV and no associated data: checks the
    /// tag first and decrypts only if it matches.
    pub fn gcm_open(&self, iv: &[u8; 12], data: &mut [u8], tag: &[u8; 16]) -> bool {
        let mut h = [0u8; 16];
        self.encrypt_block(&mut h);
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(iv);
        j0[15] = 1;
        let mut s = ghash(&h, data);
        let mut ek = j0;
        self.encrypt_block(&mut ek);
        xor(&mut s, &ek);
        if !super::chacha::ct_eq(&s, tag) {
            return false;
        }
        let mut ctr = j0;
        ctr[15] = 2;
        for chunk in data.chunks_mut(16) {
            let mut ks = ctr;
            self.encrypt_block(&mut ks);
            for (d, k) in chunk.iter_mut().zip(ks.iter()) {
                *d ^= k;
            }
            let c = u32::from_be_bytes(ctr[12..].try_into().unwrap()).wrapping_add(1);
            ctr[12..].copy_from_slice(&c.to_be_bytes());
        }
        true
    }

    #[cfg(test)]
    fn gcm_seal(&self, iv: &[u8; 12], data: &mut [u8]) -> [u8; 16] {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(iv);
        j0[15] = 1;
        let mut ctr = j0;
        ctr[15] = 2;
        for chunk in data.chunks_mut(16) {
            let mut ks = ctr;
            self.encrypt_block(&mut ks);
            for (d, k) in chunk.iter_mut().zip(ks.iter()) {
                *d ^= k;
            }
            let c = u32::from_be_bytes(ctr[12..].try_into().unwrap()).wrapping_add(1);
            ctr[12..].copy_from_slice(&c.to_be_bytes());
        }
        let mut h = [0u8; 16];
        self.encrypt_block(&mut h);
        let mut s = ghash(&h, data);
        let mut ek = j0;
        self.encrypt_block(&mut ek);
        xor(&mut s, &ek);
        s
    }
}

fn xor(a: &mut [u8; 16], b: &[u8; 16]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

fn shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    for c in 0..4 {
        for r in 0..4 {
            s[4 * c + r] = t[4 * ((c + r) % 4) + r];
        }
    }
}

fn inv_shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    for c in 0..4 {
        for r in 0..4 {
            s[4 * ((c + r) % 4) + r] = t[4 * c + r];
        }
    }
}

fn mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
        s[4 * c] = gmul(a[0], 2) ^ gmul(a[1], 3) ^ a[2] ^ a[3];
        s[4 * c + 1] = a[0] ^ gmul(a[1], 2) ^ gmul(a[2], 3) ^ a[3];
        s[4 * c + 2] = a[0] ^ a[1] ^ gmul(a[2], 2) ^ gmul(a[3], 3);
        s[4 * c + 3] = gmul(a[0], 3) ^ a[1] ^ a[2] ^ gmul(a[3], 2);
    }
}

fn inv_mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let a = [s[4 * c], s[4 * c + 1], s[4 * c + 2], s[4 * c + 3]];
        s[4 * c] = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9);
        s[4 * c + 1] = gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13);
        s[4 * c + 2] = gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11);
        s[4 * c + 3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14);
    }
}

/// GHASH over the ciphertext with no associated data.
fn ghash(h: &[u8; 16], c: &[u8]) -> [u8; 16] {
    let hv = u128::from_be_bytes(*h);
    let mul = |x: u128| -> u128 {
        // Multiplication in GF(2^128) with GCM's bit order.
        let mut z = 0u128;
        let mut v = hv;
        for i in 0..128 {
            if (x >> (127 - i)) & 1 == 1 {
                z ^= v;
            }
            let lsb = v & 1;
            v >>= 1;
            if lsb == 1 {
                v ^= 0xe1 << 120;
            }
        }
        z
    };
    let mut y = 0u128;
    for chunk in c.chunks(16) {
        let mut b = [0u8; 16];
        b[..chunk.len()].copy_from_slice(chunk);
        y = mul(y ^ u128::from_be_bytes(b));
    }
    let lens = (c.len() as u128) * 8; // len(A) = 0 in the high half
    y = mul(y ^ lens);
    y.to_be_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn fips197_vectors() {
        // Appendix C.
        let pt: [u8; 16] = unhex("00112233445566778899aabbccddeeff").try_into().unwrap();
        for (key, ct) in [
            ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
            ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
            ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089"),
        ] {
            let aes = Aes::new(&unhex(key));
            let mut b = pt;
            aes.encrypt_block(&mut b);
            assert_eq!(b.to_vec(), unhex(ct));
            aes.decrypt_block(&mut b);
            assert_eq!(b, pt);
        }
    }

    #[test]
    fn gcm_nist_vector() {
        // GCM spec test case 3 (AES-128, 96-bit IV, no AAD).
        let aes = Aes::new(&unhex("feffe9928665731c6d6a8f9467308308"));
        let iv: [u8; 12] = unhex("cafebabefacedbaddecaf888").try_into().unwrap();
        let pt = unhex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        );
        let mut c = pt.clone();
        let tag = aes.gcm_seal(&iv, &mut c);
        assert_eq!(
            c,
            unhex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985")
        );
        assert_eq!(tag.to_vec(), unhex("4d5c2af327cd64a62cf35abd2ba6fab4"));
        assert!(aes.gcm_open(&iv, &mut c, &tag));
        assert_eq!(c, pt);
    }
}
