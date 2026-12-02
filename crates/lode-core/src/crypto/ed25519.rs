//! Ed25519 signatures (RFC 8032), for signing an archive's root hash with
//! an SSH key (see [`crate::sshsig`]).
//!
//! Signing is constant time in the secret scalar and the nonce: the scalar
//! multiplication always doubles and adds and picks the result with a mask,
//! and the arithmetic modulo the group order is a fixed bit-by-bit long
//! division with masked subtraction. Verification handles public data only.
//! `tests/ctgrind.rs` checks the signer on the compiled code.
//!
//! Verification follows RFC 8032 section 5.1.7 with the cofactorless check
//! `[S]B = R + [k]A`, compared on the encoding of R as OpenSSH does, and
//! rejects a non-canonical S (S >= L), which would make signatures malleable.

use super::sha2::Sha512;
use super::x25519::{decompress, edwards_d, Fe};
use crate::zeroize::Zeroizing;

/// A point in extended coordinates (X : Y : Z : T), x = X/Z, y = Y/Z,
/// xy = T/Z, on -x^2 + y^2 = 1 + d x^2 y^2.
#[derive(Clone, Copy)]
struct Ext {
    x: Fe,
    y: Fe,
    z: Fe,
    t: Fe,
}

impl Ext {
    const IDENTITY: Ext = Ext { x: Fe::ZERO, y: Fe::ONE, z: Fe::ONE, t: Fe::ZERO };

    /// "add-2008-hwcd-3": complete for a = -1 and non-square d.
    fn add(&self, o: &Ext, d2: &Fe) -> Ext {
        let a = self.y.sub(self.x).mul(o.y.sub(o.x));
        let b = self.y.add(self.x).mul(o.y.add(o.x));
        let c = self.t.mul(*d2).mul(o.t);
        let d = self.z.add(self.z).mul(o.z);
        let (e, f, g, h) = (b.sub(a), d.sub(c), d.add(c), b.add(a));
        Ext { x: e.mul(f), y: g.mul(h), z: f.mul(g), t: e.mul(h) }
    }

    /// "dbl-2008-hwcd" with a = -1.
    fn double(&self) -> Ext {
        let a = self.x.square();
        let b = self.y.square();
        let c = self.z.square().add(self.z.square());
        let d = a.neg();
        let e = self.x.add(self.y).square().sub(a).sub(b);
        let g = d.add(b);
        let f = g.sub(c);
        let h = d.sub(b);
        Ext { x: e.mul(f), y: g.mul(h), z: f.mul(g), t: e.mul(h) }
    }

    fn neg(&self) -> Ext {
        Ext { x: self.x.neg(), y: self.y, z: self.z, t: self.t.neg() }
    }

    /// Swap `self` and `o` when `bit` is 1, in constant time.
    fn cswap(&mut self, o: &mut Ext, bit: u64) {
        Fe::cswap(&mut self.x, &mut o.x, bit);
        Fe::cswap(&mut self.y, &mut o.y, bit);
        Fe::cswap(&mut self.z, &mut o.z, bit);
        Fe::cswap(&mut self.t, &mut o.t, bit);
    }

    fn encode(&self) -> [u8; 32] {
        let zi = self.z.invert();
        let (x, y) = (self.x.mul(zi), self.y.mul(zi));
        let mut out = y.to_bytes();
        out[31] |= (x.is_negative() as u8) << 7;
        out
    }

    fn decode(bytes: &[u8; 32]) -> Option<Ext> {
        let p = decompress(bytes)?;
        Some(Ext { x: p.x, y: p.y, z: p.z, t: p.x.mul(p.y) })
    }
}

/// The base point: y = 4/5, x positive.
fn base() -> Ext {
    const B: [u8; 32] = [
        0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    ];
    Ext::decode(&B).expect("the base point decodes")
}

fn d2() -> Fe {
    let d = edwards_d();
    d.add(d)
}

/// [k]P for a secret 256-bit little-endian k: always double, always add,
/// keep the sum or not by a masked swap.
fn mul_ct(k: &[u8; 32], p: &Ext) -> Ext {
    let d2 = d2();
    let mut q = Ext::IDENTITY;
    for i in (0..256).rev() {
        q = q.double();
        let mut sum = q.add(p, &d2);
        let bit = ((k[i / 8] >> (i % 8)) & 1) as u64;
        q.cswap(&mut sum, bit);
    }
    q
}

/// [k]P for a public k (verification only).
fn mul_vartime(k: &[u8; 32], p: &Ext) -> Ext {
    let d2 = d2();
    let mut q = Ext::IDENTITY;
    for i in (0..256).rev() {
        q = q.double();
        if (k[i / 8] >> (i % 8)) & 1 == 1 {
            q = q.add(p, &d2);
        }
    }
    q
}

// ---------------------------------------------------------------------------
// Scalars modulo L = 2^252 + 27742317777372353535851937790883648493

const L: [u64; 4] = [0x5812_631a_5cf5_d3ed, 0x14de_f9de_a2f7_9cd6, 0, 0x1000_0000_0000_0000];

/// `wide` (512 bits, little-endian) modulo L, by long division one bit at a
/// time with a masked subtraction: the same steps whatever the value.
fn reduce(wide: &[u8; 64]) -> [u8; 32] {
    let mut r = [0u64; 4];
    for i in (0..512).rev() {
        // r = 2r + bit (r < L < 2^253, so this fits in 256 bits).
        let bit = u64::from((wide[i / 8] >> (i % 8)) & 1);
        let mut carry = bit;
        for limb in r.iter_mut() {
            let next = *limb >> 63;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        // r -= L if r >= L.
        let mut t = [0u64; 4];
        let mut borrow = 0u64;
        for j in 0..4 {
            let (d1, b1) = r[j].overflowing_sub(L[j]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            t[j] = d2;
            borrow = u64::from(b1 | b2);
        }
        let keep = super::ct::mask64(borrow); // all ones: r < L, keep r
        for j in 0..4 {
            r[j] = (r[j] & keep) | (t[j] & !keep);
        }
    }
    let mut out = [0u8; 32];
    for (j, limb) in r.iter().enumerate() {
        out[8 * j..8 * j + 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

/// (a * b + c) mod L.
fn mul_add(a: &[u8; 32], b: &[u8; 32], c: &[u8; 32]) -> [u8; 32] {
    let limbs = |x: &[u8; 32]| -> [u64; 4] {
        std::array::from_fn(|i| u64::from_le_bytes(x[8 * i..8 * i + 8].try_into().unwrap()))
    };
    let (a, b, c) = (limbs(a), limbs(b), limbs(c));
    let mut w = [0u64; 8];
    for i in 0..4 {
        let mut carry = 0u128;
        for j in 0..4 {
            let v = u128::from(a[i]) * u128::from(b[j]) + u128::from(w[i + j]) + carry;
            w[i + j] = v as u64;
            carry = v >> 64;
        }
        w[i + 4] = carry as u64;
    }
    let mut carry = 0u128;
    for (i, limb) in w.iter_mut().enumerate() {
        let v = u128::from(*limb) + u128::from(if i < 4 { c[i] } else { 0 }) + carry;
        *limb = v as u64;
        carry = v >> 64;
    }
    let mut wide = Zeroizing::new([0u8; 64]);
    for (i, limb) in w.iter().enumerate() {
        wide[8 * i..8 * i + 8].copy_from_slice(&limb.to_le_bytes());
    }
    crate::zeroize::wipe(&mut w);
    reduce(&wide)
}

/// Whether a 32-byte little-endian scalar is below L.
fn canonical(s: &[u8; 32]) -> bool {
    for i in (0..4).rev() {
        let limb = u64::from_le_bytes(s[8 * i..8 * i + 8].try_into().unwrap());
        if limb != L[i] {
            return limb < L[i];
        }
    }
    false
}

fn sha512(parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    Zeroizing::new(h.finalize())
}

// ---------------------------------------------------------------------------

/// The public key of a 32-byte Ed25519 seed (RFC 8032 5.1.5).
pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    let h = sha2_of(seed);
    let a = clamp(&h);
    mul_ct(&a, &base()).encode()
}

fn sha2_of(seed: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    sha512(&[seed])
}

fn clamp(h: &[u8; 64]) -> Zeroizing<[u8; 32]> {
    let mut a = Zeroizing::new([0u8; 32]);
    a.copy_from_slice(&h[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    a
}

/// Sign `msg` with the key whose seed is `seed` (RFC 8032 5.1.6).
pub fn sign(seed: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    let h = sha2_of(seed);
    let a = clamp(&h);
    let b = base();
    let pk = mul_ct(&a, &b).encode();
    let r = Zeroizing::new(reduce(&sha512(&[&h[32..], msg])));
    let big_r = mul_ct(&r, &b).encode();
    let k = reduce(&sha512(&[&big_r, &pk, msg]));
    let s = mul_add(&k, &a, &r);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&big_r);
    sig[32..].copy_from_slice(&s);
    sig
}

/// Check a signature (RFC 8032 5.1.7, cofactorless, S must be canonical).
pub fn verify(public: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let Some(a) = Ext::decode(public) else { return false };
    let big_r: [u8; 32] = sig[..32].try_into().unwrap();
    let s: [u8; 32] = sig[32..].try_into().unwrap();
    if !canonical(&s) {
        return false;
    }
    let k = reduce(&sha512(&[&big_r, public, msg]));
    let d2 = d2();
    let check = mul_vartime(&s, &base()).add(&mul_vartime(&k, &a.neg()), &d2);
    check.encode() == big_r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        crate::crypto::ct::hex_decode(s.as_bytes()).unwrap()
    }

    #[test]
    fn rfc8032_vectors() {
        // RFC 8032 section 7.1, tests 1, 2, 3 and "SHA(abc)".
        let cases = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
            (
                "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
                "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
            ),
        ];
        for (sk, pk, msg, sig) in cases {
            let seed: [u8; 32] = unhex(sk).try_into().unwrap();
            let pk: [u8; 32] = unhex(pk).try_into().unwrap();
            let msg = unhex(msg);
            let sig: [u8; 64] = unhex(sig).try_into().unwrap();
            assert_eq!(public_key(&seed), pk);
            assert_eq!(sign(&seed, &msg), sig);
            assert!(verify(&pk, &msg, &sig));
            let mut bad = sig;
            bad[5] ^= 1;
            assert!(!verify(&pk, &msg, &bad));
            assert!(!verify(&pk, b"other", &sig));
        }
    }

    #[test]
    fn scalars() {
        let l: [u8; 32] = std::array::from_fn(|i| (L[i / 8] >> (8 * (i % 8))) as u8);
        assert!(!canonical(&l));
        let mut below = l;
        below[0] -= 1;
        assert!(canonical(&below));
        // L mod L = 0, (L - 1) * 1 + 1 = 0, 2^512 - 1 reduces below L.
        let mut wide = [0u8; 64];
        wide[..32].copy_from_slice(&l);
        assert_eq!(reduce(&wide), [0; 32]);
        let one = {
            let mut o = [0u8; 32];
            o[0] = 1;
            o
        };
        assert_eq!(mul_add(&below, &one, &one), [0; 32]);
        assert!(canonical(&reduce(&[0xFF; 64])));
    }
}
