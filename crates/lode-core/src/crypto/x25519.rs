//! X25519 (RFC 7748) and the conversion of Ed25519 public keys to X25519,
//! over the field GF(2^255 - 19) with five 51-bit limbs. Constant time:
//! no branches or memory accesses depend on secret values.

#![allow(clippy::needless_range_loop)]

const MASK: u64 = (1 << 51) - 1;

#[derive(Clone, Copy, Debug)]
pub(super) struct Fe([u64; 5]);

impl Fe {
    pub(super) const ZERO: Fe = Fe([0; 5]);
    pub(super) const ONE: Fe = Fe([1, 0, 0, 0, 0]);

    pub(super) fn from_bytes(b: &[u8; 32]) -> Fe {
        let load = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
        // The top bit is ignored (RFC 7748).
        Fe([
            load(0) & MASK,
            (load(6) >> 3) & MASK,
            (load(12) >> 6) & MASK,
            (load(19) >> 1) & MASK,
            (load(24) >> 12) & MASK,
        ])
    }

    /// Fully reduced little-endian encoding.
    pub(super) fn to_bytes(self) -> [u8; 32] {
        let mut t = self.carry().carry().0;
        // Subtract p if t >= p: compute t + 19, see whether it overflows 2^255.
        let mut q = (t[0] + 19) >> 51;
        q = (t[1] + q) >> 51;
        q = (t[2] + q) >> 51;
        q = (t[3] + q) >> 51;
        q = (t[4] + q) >> 51;
        t[0] += 19 * q;
        t[1] += t[0] >> 51;
        t[0] &= MASK;
        t[2] += t[1] >> 51;
        t[1] &= MASK;
        t[3] += t[2] >> 51;
        t[2] &= MASK;
        t[4] += t[3] >> 51;
        t[3] &= MASK;
        t[4] &= MASK;
        let mut out = [0u8; 32];
        let words = [
            t[0] | (t[1] << 51),
            (t[1] >> 13) | (t[2] << 38),
            (t[2] >> 26) | (t[3] << 25),
            (t[3] >> 39) | (t[4] << 12),
        ];
        for (i, w) in words.iter().enumerate() {
            out[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    fn carry(self) -> Fe {
        let mut t = self.0;
        t[1] += t[0] >> 51;
        t[0] &= MASK;
        t[2] += t[1] >> 51;
        t[1] &= MASK;
        t[3] += t[2] >> 51;
        t[2] &= MASK;
        t[4] += t[3] >> 51;
        t[3] &= MASK;
        t[0] += 19 * (t[4] >> 51);
        t[4] &= MASK;
        Fe(t)
    }

    pub(super) fn add(self, o: Fe) -> Fe {
        Fe(std::array::from_fn(|i| self.0[i] + o.0[i])).carry()
    }

    pub(super) fn sub(self, o: Fe) -> Fe {
        // Add 2p first so nothing underflows.
        const TWO_P: [u64; 5] = [0xFFFFFFFFFFFDA, 0xFFFFFFFFFFFFE, 0xFFFFFFFFFFFFE, 0xFFFFFFFFFFFFE, 0xFFFFFFFFFFFFE];
        Fe(std::array::from_fn(|i| self.0[i] + TWO_P[i] - o.0[i])).carry()
    }

    pub(super) fn neg(self) -> Fe {
        Fe::ZERO.sub(self)
    }

    pub(super) fn mul(self, o: Fe) -> Fe {
        let a = self.0;
        let b = o.0;
        let m = |x: u64, y: u64| x as u128 * y as u128;
        let b1 = b[1] * 19;
        let b2 = b[2] * 19;
        let b3 = b[3] * 19;
        let b4 = b[4] * 19;
        let c0 = m(a[0], b[0]) + m(a[1], b4) + m(a[2], b3) + m(a[3], b2) + m(a[4], b1);
        let mut c1 = m(a[0], b[1]) + m(a[1], b[0]) + m(a[2], b4) + m(a[3], b3) + m(a[4], b2);
        let mut c2 = m(a[0], b[2]) + m(a[1], b[1]) + m(a[2], b[0]) + m(a[3], b4) + m(a[4], b3);
        let mut c3 = m(a[0], b[3]) + m(a[1], b[2]) + m(a[2], b[1]) + m(a[3], b[0]) + m(a[4], b4);
        let mut c4 = m(a[0], b[4]) + m(a[1], b[3]) + m(a[2], b[2]) + m(a[3], b[1]) + m(a[4], b[0]);
        c1 += c0 >> 51;
        c2 += c1 >> 51;
        c3 += c2 >> 51;
        c4 += c3 >> 51;
        let carry = (c4 >> 51) as u64;
        let mut r = [c0 as u64 & MASK, c1 as u64 & MASK, c2 as u64 & MASK, c3 as u64 & MASK, c4 as u64 & MASK];
        r[0] += carry * 19;
        r[1] += r[0] >> 51;
        r[0] &= MASK;
        Fe(r)
    }

    pub(super) fn square(self) -> Fe {
        self.mul(self)
    }

    pub(super) fn mul_small(self, k: u64) -> Fe {
        let mut c = [0u128; 5];
        for i in 0..5 {
            c[i] = self.0[i] as u128 * k as u128;
        }
        for i in 0..4 {
            c[i + 1] += c[i] >> 51;
            c[i] &= MASK as u128;
        }
        let carry = (c[4] >> 51) as u64;
        c[4] &= MASK as u128;
        let mut r: [u64; 5] = std::array::from_fn(|i| c[i] as u64);
        r[0] += carry * 19;
        Fe(r).carry()
    }

    fn pow2k(self, k: u32) -> Fe {
        let mut x = self;
        for _ in 0..k {
            x = x.square();
        }
        x
    }

    /// self^(2^250 - 1) and self^11, the shared start of inversion and
    /// square roots.
    fn pow22501(self) -> (Fe, Fe) {
        let t0 = self.square(); // 2
        let t1 = t0.pow2k(2).mul(self); // 9
        let t0 = t0.mul(t1); // 11
        let t2 = t0.square().mul(t1); // 2^5 - 1
        let t3 = t2.pow2k(5).mul(t2); // 2^10 - 1
        let t4 = t3.pow2k(10).mul(t3); // 2^20 - 1
        let t5 = t4.pow2k(20).mul(t4); // 2^40 - 1
        let t6 = t5.pow2k(10).mul(t3); // 2^50 - 1
        let t7 = t6.pow2k(50).mul(t6); // 2^100 - 1
        let t8 = t7.pow2k(100).mul(t7); // 2^200 - 1
        let t9 = t8.pow2k(50).mul(t6); // 2^250 - 1
        (t9, t0)
    }

    /// Inverse (0 maps to 0): self^(p - 2).
    pub(super) fn invert(self) -> Fe {
        let (t, x11) = self.pow22501();
        t.pow2k(5).mul(x11)
    }

    /// self^((p - 5) / 8) = self^(2^252 - 3).
    fn pow_p58(self) -> Fe {
        let (t, _) = self.pow22501();
        t.pow2k(2).mul(self)
    }

    pub(super) fn is_zero(self) -> bool {
        let b = self.to_bytes();
        b.iter().fold(0u8, |a, x| a | x) == 0
    }

    pub(super) fn equals(self, o: Fe) -> bool {
        self.sub(o).is_zero()
    }

    pub(super) fn is_negative(self) -> bool {
        self.to_bytes()[0] & 1 == 1
    }

    /// Swap `a` and `b` when `swap` is 1, in constant time.
    pub(super) fn cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
        // black_box keeps the optimizer from turning the mask into a branch.
        let mask = super::ct::mask64(swap);
        for i in 0..5 {
            let t = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= t;
            b.0[i] ^= t;
        }
    }
}

/// X25519(k, u) (RFC 7748, section 5).
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    let x1 = Fe::from_bytes(u);
    let mut x2 = Fe::ONE;
    let mut z2 = Fe::ZERO;
    let mut x3 = x1;
    let mut z3 = Fe::ONE;
    let mut swap = 0u64;
    for t in (0..255).rev() {
        let bit = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= bit;
        Fe::cswap(&mut x2, &mut x3, swap);
        Fe::cswap(&mut z2, &mut z3, swap);
        swap = bit;
        let a = x2.add(z2);
        let aa = a.square();
        let b = x2.sub(z2);
        let bb = b.square();
        let e = aa.sub(bb);
        let c = x3.add(z3);
        let d = x3.sub(z3);
        let da = d.mul(a);
        let cb = c.mul(b);
        x3 = da.add(cb).square();
        z3 = x1.mul(da.sub(cb).square());
        x2 = aa.mul(bb);
        z2 = e.mul(aa.add(e.mul_small(121665)));
    }
    Fe::cswap(&mut x2, &mut x3, swap);
    Fe::cswap(&mut z2, &mut z3, swap);
    crate::zeroize::wipe(&mut k);
    x2.mul(z2.invert()).to_bytes()
}

/// The X25519 public key of a secret scalar.
pub fn x25519_base(scalar: &[u8; 32]) -> [u8; 32] {
    let mut nine = [0u8; 32];
    nine[0] = 9;
    x25519(scalar, &nine)
}

// ---------------------------------------------------------------------------
// Edwards points (only what the Ed25519 -> X25519 conversion needs)

/// d = -121665 / 121666
pub(super) fn edwards_d() -> Fe {
    Fe::ZERO.sub(Fe::ONE.mul_small(121665)).mul(Fe::ONE.mul_small(121666).invert())
}

/// sqrt(-1)
fn sqrt_m1() -> Fe {
    // 2^((p - 1) / 4)
    let two = Fe::ONE.add(Fe::ONE);
    let (t, _) = two.pow22501(); // 2^(2^250 - 1)
                                 // (p - 1) / 4 = 2^253 - 5 = (2^250 - 1) * 8 + 3
    t.pow2k(3).mul(two.square().mul(two))
}

/// Extended coordinates (X : Y : Z : T) on -x^2 + y^2 = 1 + d x^2 y^2.
#[derive(Clone, Copy)]
pub(super) struct Point {
    pub(super) x: Fe,
    pub(super) y: Fe,
    pub(super) z: Fe,
}

impl Point {
    /// Doubling ("dbl-2008-hwcd" with a = -1).
    fn double(self) -> Point {
        let a = self.x.square();
        let b = self.y.square();
        let c = self.z.square().mul_small(2);
        let d = a.neg();
        let e = self.x.add(self.y).square().sub(a).sub(b);
        let g = d.add(b);
        let f = g.sub(c);
        let h = d.sub(b);
        Point { x: e.mul(f), y: g.mul(h), z: f.mul(g) }
    }

    fn is_identity(self) -> bool {
        self.x.is_zero() && self.y.equals(self.z)
    }
}

/// Decompress an Ed25519 public key; `None` if it is not a curve point.
pub(super) fn decompress(bytes: &[u8; 32]) -> Option<Point> {
    let y = Fe::from_bytes(bytes);
    let sign = bytes[31] >> 7;
    let yy = y.square();
    let u = yy.sub(Fe::ONE);
    let v = yy.mul(edwards_d()).add(Fe::ONE);
    // x = u v^3 (u v^7)^((p - 5) / 8)
    let v3 = v.square().mul(v);
    let v7 = v3.square().mul(v);
    let mut x = u.mul(v3).mul(u.mul(v7).pow_p58());
    let vxx = v.mul(x.square());
    if vxx.equals(u) {
        // x is a square root
    } else if vxx.equals(u.neg()) {
        x = x.mul(sqrt_m1());
    } else {
        return None;
    }
    if x.is_negative() != (sign == 1) {
        x = x.neg();
    }
    Some(Point { x, y, z: Fe::ONE })
}

/// The X25519 (Montgomery u) form of an Ed25519 public key:
/// u = (1 + y) / (1 - y). Rejects invalid points and points of small order.
pub fn ed25519_to_x25519(ed: &[u8; 32]) -> Option<[u8; 32]> {
    let p = decompress(ed)?;
    if p.double().double().double().is_identity() {
        return None;
    }
    let y = p.y;
    let u = Fe::ONE.add(y).mul(Fe::ONE.sub(y).invert());
    Some(u.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> [u8; 32] {
        let v: Vec<u8> = (0..64).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect();
        v.try_into().unwrap()
    }

    #[test]
    fn rfc7748_vectors() {
        // Section 5.2.
        let k = unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u = unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        assert_eq!(x25519(&k, &u), unhex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"));
        // Section 6.1 (Diffie-Hellman).
        let a = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let b = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let pa = x25519_base(&a);
        let pb = x25519_base(&b);
        assert_eq!(pa, unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
        assert_eq!(pb, unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
        let shared = unhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        assert_eq!(x25519(&a, &pb), shared);
        assert_eq!(x25519(&b, &pa), shared);
    }

    #[test]
    fn rfc7748_iterated() {
        // Section 5.2, after 1 and 1000 iterations (only 1 under Miri).
        let mut k = [0u8; 32];
        k[0] = 9;
        let mut u = k;
        for i in 1..=1000 {
            let r = x25519(&k, &u);
            u = k;
            k = r;
            if i == 1 {
                assert_eq!(k, unhex("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"));
                if cfg!(miri) {
                    return;
                }
            }
        }
        assert_eq!(k, unhex("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"));
    }

    #[test]
    fn ed25519_conversion() {
        // The Ed25519 base point maps to the X25519 base point u = 9.
        let base = unhex("5866666666666666666666666666666666666666666666666666666666666666");
        let mut nine = [0u8; 32];
        nine[0] = 9;
        assert_eq!(ed25519_to_x25519(&base), Some(nine));
        // The identity and other small-order points are refused.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(ed25519_to_x25519(&identity), None);
        let order4 = [0u8; 32]; // y = 0
        assert_eq!(ed25519_to_x25519(&order4), None);
        // y = 2 is not on the curve.
        let mut two = [0u8; 32];
        two[0] = 2;
        assert_eq!(ed25519_to_x25519(&two), None);
    }
}
