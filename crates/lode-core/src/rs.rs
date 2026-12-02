//! Reed–Solomon erasure coding over GF(2^16), as used by the recovery
//! section of `.lode` files.
//!
//! This is the "Leopard" construction (Lin, Chung and Han's additive FFT in a
//! Cantor basis, as in Christopher Taylor's leopard-RS), producing exactly
//! the same recovery shards as `reed-solomon-simd` 3.x, which Lode 0.1–0.4
//! used, so recovery data written by those releases can still repair
//! archives. `docs/FORMAT.md` (section 8) describes the code precisely.
//!
//! Shards are byte strings whose length is a multiple of 64. Every 64-byte
//! block holds 32 field elements: the low bytes of elements 0..32 first,
//! then their high bytes.
//!
//! With `k` original and `m` recovery shards, the "high rate" variant is used
//! when `k` rounded up to a power of two exceeds `m` rounded up (or they are
//! equal and `k <= m`); otherwise the "low rate" variant. Both rates define
//! the same code only for a single chunk, so the choice is part of the format.

#![allow(clippy::needless_range_loop)]

use std::collections::BTreeMap;
use std::sync::OnceLock;

use crate::error::{Error, Result};

const GF_BITS: usize = 16;
const GF_ORDER: usize = 1 << GF_BITS;
const GF_MODULUS: u16 = (GF_ORDER - 1) as u16;
const GF_POLYNOMIAL: usize = 0x1002D;
const CANTOR_BASIS: [u16; GF_BITS] = [
    0x0001, 0xACCA, 0x3C0E, 0x163E, 0xC582, 0xED2E, 0x914C, 0x4012, 0x6C98, 0x10D8, 0x6A72, 0xB900, 0xFDB8, 0xFB34,
    0xFF38, 0x991E,
];

struct Tables {
    skew: Vec<u16>,
    log_walsh: Vec<u16>,
    /// mul16[log_m][nibble position][nibble] = (nibble << 4*position) * m.
    mul16: Vec<[[u16; 16]; 4]>,
}

fn add_mod(x: u16, y: u16) -> u16 {
    let sum = x as u32 + y as u32;
    (sum + (sum >> GF_BITS)) as u16
}

fn sub_mod(x: u16, y: u16) -> u16 {
    let dif = (x as u32).wrapping_sub(y as u32);
    dif.wrapping_add(dif >> GF_BITS) as u16
}

/// Fast Walsh–Hadamard transform modulo 2^16 - 1, over the first
/// `truncated` entries.
fn fwht(data: &mut [u16], truncated: usize) {
    let mut dist = 1;
    let mut dist4 = 4;
    while dist4 <= GF_ORDER {
        for r in (0..truncated).step_by(dist4) {
            for i0 in r..r + dist {
                let (i1, i2, i3) = (i0 + dist, i0 + 2 * dist, i0 + 3 * dist);
                let (s0, d0) = (add_mod(data[i0], data[i1]), sub_mod(data[i0], data[i1]));
                let (s1, d1) = (add_mod(data[i2], data[i3]), sub_mod(data[i2], data[i3]));
                data[i0] = add_mod(s0, s1);
                data[i1] = add_mod(d0, d1);
                data[i2] = sub_mod(s0, s1);
                data[i3] = sub_mod(d0, d1);
            }
        }
        dist = dist4;
        dist4 <<= 2;
    }
}

fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        // exp/log in the Cantor basis.
        let mut exp = vec![0u16; GF_ORDER];
        let mut log = vec![0u16; GF_ORDER];
        let mut state = 1usize;
        for i in 0..GF_MODULUS {
            exp[state] = i;
            state <<= 1;
            if state >= GF_ORDER {
                state ^= GF_POLYNOMIAL;
            }
        }
        exp[0] = GF_MODULUS;
        log[0] = 0;
        for (i, &basis) in CANTOR_BASIS.iter().enumerate() {
            let width = 1usize << i;
            for j in 0..width {
                log[j + width] = log[j] ^ basis;
            }
        }
        for v in log.iter_mut() {
            *v = exp[*v as usize];
        }
        for i in 0..GF_ORDER {
            exp[log[i] as usize] = i as u16;
        }
        exp[GF_MODULUS as usize] = exp[0];

        let mul = |x: u16, log_m: u16| if x == 0 { 0 } else { exp[add_mod(log[x as usize], log_m) as usize] };

        // FFT skew factors.
        let mut skew = vec![0u16; GF_MODULUS as usize];
        let mut temp = [0u16; GF_BITS - 1];
        for (i, t) in temp.iter_mut().enumerate() {
            *t = 1 << (i + 1);
        }
        for m in 0..GF_BITS - 1 {
            let step = 1usize << (m + 1);
            skew[(1 << m) - 1] = 0;
            for i in m..GF_BITS - 1 {
                let s = 1usize << (i + 1);
                let mut j = (1usize << m) - 1;
                while j < s {
                    skew[j + s] = skew[j] ^ temp[i];
                    j += step;
                }
            }
            temp[m] = GF_MODULUS - log[mul(temp[m], log[(temp[m] ^ 1) as usize]) as usize];
            for i in m + 1..GF_BITS - 1 {
                let sum = add_mod(log[(temp[i] ^ 1) as usize], temp[m]);
                temp[i] = mul(temp[i], sum);
            }
        }
        for v in skew.iter_mut() {
            *v = log[*v as usize];
        }

        let mut log_walsh = log.clone();
        log_walsh[0] = 0;
        fwht(&mut log_walsh, GF_ORDER);

        let mut mul16 = vec![[[0u16; 16]; 4]; GF_ORDER];
        for (log_m, lut) in mul16.iter_mut().enumerate() {
            for i in 0..16 {
                for (n, row) in lut.iter_mut().enumerate() {
                    row[i] = mul((i << (4 * n)) as u16, log_m as u16);
                }
            }
        }
        Tables { skew, log_walsh, mul16 }
    })
}

/// The working set: `count` shards of `len` bytes each, contiguous.
struct Work {
    data: Vec<u8>,
    len: usize,
}

impl Work {
    fn new(count: usize, len: usize) -> Self {
        Self { data: vec![0; count * len], len }
    }

    fn shard(&self, i: usize) -> &[u8] {
        &self.data[i * self.len..(i + 1) * self.len]
    }

    fn shard_mut(&mut self, i: usize) -> &mut [u8] {
        &mut self.data[i * self.len..(i + 1) * self.len]
    }

    /// Two different shards, `a < b`.
    fn pair(&mut self, a: usize, b: usize) -> (&mut [u8], &mut [u8]) {
        debug_assert!(a < b);
        let (lo, hi) = self.data.split_at_mut(b * self.len);
        (&mut lo[a * self.len..(a + 1) * self.len], &mut hi[..self.len])
    }

    fn zero(&mut self, from: usize, to: usize) {
        self.data[from * self.len..to * self.len].fill(0);
    }

    /// shards[x..x+count] ^= shards[y..y+count] (non-overlapping, x < y).
    fn xor_within(&mut self, x: usize, y: usize, count: usize) {
        let (lo, hi) = self.data.split_at_mut(y * self.len);
        xor(&mut lo[x * self.len..(x + count) * self.len], &hi[..count * self.len]);
    }
}

fn xor(a: &mut [u8], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= y;
    }
}

/// x[i] = x[i] * m, element-wise (m given by its logarithm).
fn mul_in_place(x: &mut [u8], log_m: u16) {
    let lut = &tables().mul16[log_m as usize];
    for block in x.chunks_exact_mut(64) {
        for i in 0..32 {
            let (lo, hi) = (block[i], block[i + 32]);
            let p = lut[0][(lo & 15) as usize]
                ^ lut[1][(lo >> 4) as usize]
                ^ lut[2][(hi & 15) as usize]
                ^ lut[3][(hi >> 4) as usize];
            block[i] = p as u8;
            block[i + 32] = (p >> 8) as u8;
        }
    }
}

/// x[i] ^= y[i] * m.
fn mul_add(x: &mut [u8], y: &[u8], log_m: u16) {
    let lut = &tables().mul16[log_m as usize];
    for (xb, yb) in x.chunks_exact_mut(64).zip(y.chunks_exact(64)) {
        for i in 0..32 {
            let (lo, hi) = (yb[i], yb[i + 32]);
            let p = lut[0][(lo & 15) as usize]
                ^ lut[1][(lo >> 4) as usize]
                ^ lut[2][(hi & 15) as usize]
                ^ lut[3][(hi >> 4) as usize];
            xb[i] ^= p as u8;
            xb[i + 32] ^= (p >> 8) as u8;
        }
    }
}

fn fft(w: &mut Work, pos: usize, size: usize, truncated: usize, skew_delta: usize) {
    let skew = &tables().skew;
    let mut dist = size / 2;
    while dist > 0 {
        let mut r = 0;
        while r < truncated {
            let log_m = skew[r + dist + skew_delta - 1];
            for i in r..r + dist {
                let (a, b) = w.pair(pos + i, pos + i + dist);
                if log_m != GF_MODULUS {
                    mul_add(a, b, log_m);
                }
                xor(b, a);
            }
            r += dist * 2;
        }
        dist /= 2;
    }
}

fn ifft(w: &mut Work, pos: usize, size: usize, truncated: usize, skew_delta: usize) {
    let skew = &tables().skew;
    let mut dist = 1;
    while dist < size {
        let mut r = 0;
        while r < truncated {
            let log_m = skew[r + dist + skew_delta - 1];
            for i in r..r + dist {
                let (a, b) = w.pair(pos + i, pos + i + dist);
                xor(b, a);
                if log_m != GF_MODULUS {
                    mul_add(a, b, log_m);
                }
            }
            r += dist * 2;
        }
        dist *= 2;
    }
}

fn formal_derivative(w: &mut Work, count: usize) {
    for i in 1..count {
        let width = 1usize << i.trailing_zeros();
        w.xor_within(i - width, i, width);
    }
}

/// Evaluate the error locator polynomial for an erasure pattern.
fn eval_poly(erasures: &mut [u16], truncated: usize) {
    let lw = &tables().log_walsh;
    fwht(erasures, truncated);
    for (e, &f) in erasures.iter_mut().zip(lw.iter()) {
        let p = *e as u32 * f as u32;
        *e = add_mod(p as u16, (p >> GF_BITS) as u16);
    }
    fwht(erasures, GF_ORDER);
}

fn use_high_rate(original: usize, recovery: usize) -> Result<bool> {
    let bad = || Err(Error::InvalidArgument(format!("unsupported shard counts {original}/{recovery}")));
    if original == 0 || recovery == 0 || original > GF_ORDER || recovery > GF_ORDER {
        return bad();
    }
    let (op, rp) = (original.next_power_of_two(), recovery.next_power_of_two());
    if op.min(rp) + original.max(recovery) > GF_ORDER {
        return bad();
    }
    Ok(match op.cmp(&rp) {
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Equal => original <= recovery,
    })
}

fn check_shards<'a>(shards: impl Iterator<Item = &'a [u8]>) -> Result<usize> {
    let mut len = None;
    for s in shards {
        if s.is_empty() || s.len() % 64 != 0 || len.is_some_and(|l| l != s.len()) {
            return Err(Error::InvalidArgument("shards must be equal multiples of 64 bytes".into()));
        }
        len = Some(s.len());
    }
    len.ok_or_else(|| Error::InvalidArgument("no shards".into()))
}

/// Compute `recovery_count` recovery shards for `originals`.
pub fn encode(original_count: usize, recovery_count: usize, originals: &[&[u8]]) -> Result<Vec<Vec<u8>>> {
    if originals.len() != original_count {
        return Err(Error::InvalidArgument("wrong number of original shards".into()));
    }
    let len = check_shards(originals.iter().copied())?;
    let high = use_high_rate(original_count, recovery_count)?;
    let mut w;
    if high {
        let chunk = recovery_count.next_power_of_two();
        w = Work::new(original_count.next_multiple_of(chunk), len);
        for (i, s) in originals.iter().enumerate() {
            w.shard_mut(i).copy_from_slice(s);
        }
        let first = original_count.min(chunk);
        w.zero(first, chunk);
        ifft(&mut w, 0, chunk, first, chunk);
        if original_count > chunk {
            let mut start = chunk;
            while start + chunk <= original_count {
                ifft(&mut w, start, chunk, chunk, start + chunk);
                w.xor_within(0, start, chunk);
                start += chunk;
            }
            let last = original_count % chunk;
            if last > 0 {
                let total = w.data.len() / len;
                w.zero(start + last, total);
                ifft(&mut w, start, chunk, last, start + chunk);
                w.xor_within(0, start, chunk);
            }
        }
        fft(&mut w, 0, chunk, recovery_count, 0);
    } else {
        let chunk = original_count.next_power_of_two();
        w = Work::new(recovery_count.next_multiple_of(chunk), len);
        for (i, s) in originals.iter().enumerate() {
            w.shard_mut(i).copy_from_slice(s);
        }
        w.zero(original_count, chunk);
        ifft(&mut w, 0, chunk, original_count, 0);
        let mut start = chunk;
        while start < recovery_count {
            w.data.copy_within(0..chunk * len, start * len);
            start += chunk;
        }
        let mut start = 0;
        while start + chunk <= recovery_count {
            fft(&mut w, start, chunk, chunk, start + chunk);
            start += chunk;
        }
        let last = recovery_count % chunk;
        if last > 0 {
            fft(&mut w, start, chunk, last, start + chunk);
        }
    }
    Ok((0..recovery_count).map(|i| w.shard(i).to_vec()).collect())
}

/// Restore the missing originals from the shards that survived (given by
/// index). Returns the restored shards by original index.
pub fn decode<'a>(
    original_count: usize,
    recovery_count: usize,
    originals: impl IntoIterator<Item = (usize, &'a [u8])>,
    recovery: impl IntoIterator<Item = (usize, &'a [u8])>,
) -> Result<BTreeMap<usize, Vec<u8>>> {
    let originals: Vec<(usize, &[u8])> = originals.into_iter().collect();
    let recovery: Vec<(usize, &[u8])> = recovery.into_iter().collect();
    if originals.len() == original_count {
        return Ok(BTreeMap::new());
    }
    if originals.len() + recovery.len() < original_count {
        return Err(Error::InvalidArgument("not enough shards to restore the data".into()));
    }
    let len = check_shards(originals.iter().chain(recovery.iter()).map(|(_, s)| *s))?;
    let high = use_high_rate(original_count, recovery_count)?;
    let (orig_base, rec_base, work_count) = if high {
        let chunk = recovery_count.next_power_of_two();
        (chunk, 0, (chunk + original_count).next_power_of_two())
    } else {
        let chunk = original_count.next_power_of_two();
        (0, chunk, (chunk + recovery_count).next_power_of_two())
    };
    let mut w = Work::new(work_count, len);
    let mut received = vec![false; work_count];
    for &(i, s) in &originals {
        if i >= original_count || received[orig_base + i] {
            return Err(Error::InvalidArgument("bad original shard index".into()));
        }
        w.shard_mut(orig_base + i).copy_from_slice(s);
        received[orig_base + i] = true;
    }
    for &(i, s) in &recovery {
        if i >= recovery_count || received[rec_base + i] {
            return Err(Error::InvalidArgument("bad recovery shard index".into()));
        }
        w.shard_mut(rec_base + i).copy_from_slice(s);
        received[rec_base + i] = true;
    }

    let mut erasures = vec![0u16; GF_ORDER];
    let (end, first_count, gap_end) = if high {
        let chunk = recovery_count.next_power_of_two();
        (chunk + original_count, recovery_count, chunk)
    } else {
        let chunk = original_count.next_power_of_two();
        (chunk + recovery_count, original_count, chunk)
    };
    for i in (0..first_count).chain(gap_end..end) {
        if !received[i] {
            erasures[i] = 1;
        }
    }
    if high {
        erasures[first_count..gap_end].fill(1);
        eval_poly(&mut erasures, end);
    } else {
        erasures[end..].fill(1);
        eval_poly(&mut erasures, GF_ORDER);
    }
    for i in (0..first_count).chain(gap_end..end) {
        if received[i] {
            mul_in_place(w.shard_mut(i), erasures[i]);
        } else {
            w.shard_mut(i).fill(0);
        }
    }
    w.zero(first_count, gap_end);
    w.zero(end, work_count);
    ifft(&mut w, 0, work_count, end, 0);
    formal_derivative(&mut w, work_count);
    fft(&mut w, 0, work_count, end, 0);
    let mut out = BTreeMap::new();
    for i in 0..original_count {
        let pos = orig_base + i;
        if !received[pos] {
            mul_in_place(w.shard_mut(pos), GF_MODULUS - erasures[pos]);
            out.insert(i, w.shard(pos).to_vec());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shards(count: usize, len: usize, seed: u64) -> Vec<Vec<u8>> {
        let mut r = crate::testrand::Rng::new(seed);
        (0..count).map(|_| (0..len).map(|_| r.u64() as u8).collect()).collect()
    }

    #[test]
    fn rate_choice() {
        assert!(use_high_rate(0, 1).is_err());
        assert!(use_high_rate(3, 3).unwrap());
        assert!(use_high_rate(3, 4).unwrap());
        assert!(!use_high_rate(3, 5).unwrap());
        assert!(!use_high_rate(4, 3).unwrap());
        assert!(use_high_rate(5, 3).unwrap());
        assert!(!use_high_rate(4096, 61440).unwrap());
        assert!(use_high_rate(4096, 61441).is_err());
        assert!(use_high_rate(61440, 4096).unwrap());
    }

    #[test]
    fn restores_any_lost_shards() {
        let shapes: &[(usize, usize)] = if cfg!(miri) {
            &[(1, 1), (3, 2), (4, 9), (17, 17)]
        } else {
            &[(1, 1), (3, 2), (5, 3), (10, 4), (4, 9), (60, 2), (9, 1), (17, 17), (2, 30), (100, 7)]
        };
        for &(k, m) in shapes {
            let orig = shards(k, 128, (k * 1000 + m) as u64);
            let refs: Vec<&[u8]> = orig.iter().map(|s| s.as_slice()).collect();
            let rec = encode(k, m, &refs).unwrap();
            let mut r = crate::testrand::Rng::new(k as u64);
            for _ in 0..if cfg!(miri) { 2 } else { 10 } {
                // Lose up to m shards in total.
                let lost = (r.below(m as u64) + 1) as usize;
                let mut gone = std::collections::BTreeSet::new();
                while gone.len() < lost.min(k) {
                    gone.insert(r.below(k as u64) as usize);
                }
                let rec_keep = gone.len(); // the fewest that still suffice
                let o = orig.iter().enumerate().filter(|(i, _)| !gone.contains(i)).map(|(i, s)| (i, s.as_slice()));
                let rc = rec.iter().enumerate().take(rec_keep).map(|(i, s)| (i, s.as_slice()));
                let out = decode(k, m, o, rc).unwrap();
                assert_eq!(out.len(), gone.len());
                for (i, s) in out {
                    assert_eq!(s, orig[i], "k={k} m={m} shard {i}");
                }
            }
        }
    }
}
