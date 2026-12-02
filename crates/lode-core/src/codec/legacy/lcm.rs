//! LCM — the Lode Context Mixing compressor.
//!
//! Lode 0.1–0.5 used it in their "smallest" mode for text-like data, where it
//! beats LZ compressors by a wide margin. It is symmetric: decompression costs
//! the same as compression (roughly 1–3 MB/s per core). Lode no longer writes
//! LCM blocks, but every release reads them. The compressor is compiled only
//! for tests and with the `lcm-encoder` feature (fuzzing, benchmarks), so the
//! decoder stays tested against it while the library cannot write LCM.
//!
//! # How it works
//!
//! Data is coded one bit at a time, most significant bit first. For every bit
//! a set of models each predict the probability that the bit is `1`:
//!
//! * ten hashed **context models**: orders 0, 1, 2, 3, 4 and 6, the current
//!   word, the current word plus the previous word, a *column* model (byte
//!   above in the previous line + column; strong on tables, source code and
//!   logs) and a *sparse* model that skips the two most recent bytes (strong on
//!   binary structures and machine code);
//! * a **match model** that finds the most recent occurrence of the last six
//!   bytes and predicts the bit that followed it, with confidence growing with
//!   the match length.
//!
//! Each context model is a table of 32-bit slots addressed by a hash of
//! (context, partial byte). Every slot holds **two estimators**: a fast one
//! (fixed rate 1/4) that tracks recent behaviour, and a slow, precise one whose
//! rate falls as 1/(n+1.5) down to 1/32. Both feed the mixer, which learns per
//! context which one to trust. Slots are grouped into 16-entry nibble buckets
//! so that each nibble touches one cache line per model.
//!
//! The 22 resulting predictions are combined in the logistic domain by **two
//! gated linear mixers** trained online by gradient descent on coding cost: one
//! selects its weights by match state and partial byte, the other by previous
//! byte and bit position. Their outputs are averaged in the logistic domain and
//! refined by two **SSE/APM** stages (order-0 and order-1 context). Finally a
//! 32-bit carry-less **binary arithmetic coder** turns probabilities into bits.
//!
//! Everything is integer arithmetic, so output is bit-identical on every
//! platform. Corrupt input cannot cause out-of-bounds access: every table index
//! is masked, and the caller verifies the decoded data against chunk hashes.

use crate::error::{Error, Result};

const NCTX: usize = 10;
const NIN: usize = 2 * NCTX + 2; // two estimators per context + match + bias
const MINLEN: usize = 6;
const MAX_TB: u32 = 22;
const MIN_TB: u32 = 12;

/// Choose table size (log2 entries per model) for an input of `len` bytes.
#[cfg(any(test, feature = "lcm-encoder"))]
pub fn table_bits_for(len: usize) -> u32 {
    let lg = usize::BITS - len.max(1).leading_zeros(); // ceil-ish log2
    lg.saturating_sub(3).clamp(MIN_TB, MAX_TB)
}

/// Largest table parameter a decoder accepts (bounds memory use).
pub fn valid_table_bits(tb: u32) -> bool {
    (MIN_TB..=MAX_TB).contains(&tb)
}

// ---------------------------------------------------------------------------
// Logistic helpers

const SQUASH_T: [i32; 33] = [
    1, 2, 3, 6, 10, 16, 27, 45, 73, 120, 194, 310, 488, 747, 1101, 1546, 2047, 2549, 2994, 3348, 3607, 3785, 3901,
    3975, 4024, 4050, 4068, 4079, 4085, 4089, 4092, 4093, 4094,
];

/// 1/(1+e^-x) scaled: x in (-2047..2047)/256 → p in 0..4095.
#[inline]
fn squash(d: i32) -> i32 {
    if d > 2047 {
        return 4095;
    }
    if d < -2047 {
        return 0;
    }
    let w = d & 127;
    let i = ((d >> 7) + 16) as usize;
    (SQUASH_T[i] * (128 - w) + SQUASH_T[i + 1] * w + 64) >> 7
}

struct Tables {
    stretch: Vec<i16>,
    dt: Vec<i32>,
}

fn tables() -> &'static Tables {
    use std::sync::OnceLock;
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let mut stretch = vec![0i16; 4096];
        let mut pi = 0usize;
        for x in -2047..=2047 {
            let v = squash(x) as usize;
            for s in stretch.iter_mut().take(v + 1).skip(pi) {
                *s = x as i16;
            }
            pi = pi.max(v + 1);
        }
        for s in stretch.iter_mut().skip(pi) {
            *s = 2047;
        }
        let dt = (0..1024).map(|n| (2 * 65536) / (2 * n + 3)).collect();
        Tables { stretch, dt }
    })
}

#[inline]
fn h32(a: u32, b: u32) -> u32 {
    let x = a.wrapping_mul(0x9E37_79B1) ^ b.wrapping_add(0x7F4A_7C15).wrapping_mul(0x85EB_CA77);
    let x = (x ^ (x >> 15)).wrapping_mul(0xC2B2_AE3D);
    x ^ (x >> 13)
}

/// Adaptive probability counter: high 22 bits probability of a 1, low 10 bits
/// observation count (adaptation rate ~ 1/(n+1.5), floored by `limit`).
#[inline]
fn counter_update(e: &mut u32, y: u32, limit: u32, dt: &[i32]) {
    let n = *e & 1023;
    let p = (*e >> 10) as i32;
    let target = if y != 0 { (1 << 22) - 1 } else { 0 };
    let np = p + (((i64::from(target - p)) * i64::from(dt[n as usize])) >> 16) as i32;
    let nn = if n < limit { n + 1 } else { n };
    *e = ((np as u32) << 10) | nn;
}

const COUNTER_INIT: u32 = 1 << 31;

/// Dual-rate slot used by the context models, packed in 32 bits:
/// bits 31..20 fast estimator (12-bit probability, rate 1/4),
/// bits 19..5 slow estimator (15-bit probability, rate 1/(n+1.5)),
/// bits 4..0 observation count n (saturating at `limit`).
const DUAL_INIT: u32 = (2048 << 20) | (16384 << 5);

#[inline]
fn dual_update(e: &mut u32, y: u32, limit: u32, dt: &[i32]) {
    let n = *e & 31;
    let ps = ((*e >> 5) & 0x7fff) as i32;
    let pf = (*e >> 20) as i32;
    let ts = if y != 0 { 32767 } else { 0 };
    let tf = if y != 0 { 4095 } else { 0 };
    let ps = ps + ((i64::from(ts - ps) * i64::from(dt[n as usize])) >> 16) as i32;
    let pf = pf + ((tf - pf) >> 2);
    let n = if n < limit { n + 1 } else { n };
    *e = ((pf as u32) << 20) | ((ps as u32) << 5) | n;
}

// ---------------------------------------------------------------------------
// APM / SSE

struct Apm {
    t: Vec<u16>,
    idx: usize,
    rate: u32,
}

impl Apm {
    fn new(contexts: usize, rate: u32) -> Self {
        let mut t = Vec::with_capacity(contexts * 33);
        for _ in 0..contexts {
            for j in 0..33 {
                t.push((squash((j - 16) * 128) * 16) as u16);
            }
        }
        Self { t, idx: 0, rate }
    }

    #[inline]
    fn pp(&mut self, pr: i32, cx: usize, st: &[i16]) -> i32 {
        let s = i32::from(st[pr as usize]) + 2048; // 1..4095
        let lo = (s >> 7) as usize;
        let w = s & 127;
        let base = cx * 33 + lo;
        self.idx = base + ((w >> 6) as usize);
        (i32::from(self.t[base]) * (128 - w) + i32::from(self.t[base + 1]) * w) >> 11
    }

    #[inline]
    fn update(&mut self, y: u32) {
        let g = if y != 0 { 65535 } else { 0 };
        let v = i32::from(self.t[self.idx]);
        self.t[self.idx] = (v + ((g - v) >> self.rate)) as u16;
    }
}

// ---------------------------------------------------------------------------
// The model

struct Model {
    tabs: [Vec<u32>; NCTX],
    masks: [usize; NCTX],
    hashes: [u32; NCTX],
    base: [usize; NCTX],
    idx: [usize; NCTX],
    st: [i32; NIN],
    weights: Vec<i32>,
    wsel: usize,
    weights2: Vec<i32>,
    wsel2: usize,
    pr_mix1: i32,
    pr_mix2: i32,
    sm_match: Vec<u32>,
    m_ctx: usize,
    apm1: Apm,
    apm2: Apm,
    c0: u32,
    bpos: u32,
    c4: u32,
    c8: u32,
    hist: Vec<u8>,
    word: u32,
    word_prev: u32,
    line_start: usize,
    prev_line_start: usize,
    mtab: Vec<u32>,
    mmask: usize,
    mptr: usize,
    mlen: u32,
    mbyte: u32,
    m_ok: bool,
    pr_mix: i32,
    pr: i32,
    t: &'static Tables,
}

/// Count limit of the slow estimators (adaptation floor ≈ 1/32).
const LIMIT: u32 = 31;
const CAPS: [u32; NCTX] = [17, MAX_TB, MAX_TB, MAX_TB, MAX_TB, MAX_TB, MAX_TB, MAX_TB, 12, 20];
/// Mixer learning rate as a right shift: Δw = (stretch · error) >> MIX_SHIFT.
const MIX_SHIFT: i32 = 13;

impl Model {
    fn new(tb: u32, cap_hint: usize) -> Self {
        let tabs: [Vec<u32>; NCTX] = std::array::from_fn(|i| vec![DUAL_INIT; 1usize << CAPS[i].min(tb)]);
        let masks = std::array::from_fn(|i| (1usize << CAPS[i].min(tb)) - 1);
        let mbits = tb.clamp(MIN_TB, MAX_TB);
        let mut m = Self {
            tabs,
            masks,
            hashes: [0; NCTX],
            base: [0; NCTX],
            idx: [0; NCTX],
            st: [0; NIN],
            weights: vec![1 << 13; 4 * 256 * NIN],
            wsel: 0,
            weights2: vec![1 << 13; 256 * 8 * NIN],
            wsel2: 0,
            pr_mix1: 2048,
            pr_mix2: 2048,
            sm_match: vec![COUNTER_INIT; 64],
            m_ctx: 0,
            apm1: Apm::new(256, 7),
            apm2: Apm::new(65536, 7),
            c0: 1,
            bpos: 0,
            c4: 0,
            c8: 0,
            hist: Vec::with_capacity(cap_hint),
            word: 0,
            word_prev: 0,
            line_start: 0,
            prev_line_start: 0,
            mtab: vec![0u32; 1usize << mbits],
            mmask: (1usize << mbits) - 1,
            mptr: 0,
            mlen: 0,
            mbyte: 0,
            m_ok: false,
            pr_mix: 2048,
            pr: 2048,
            t: tables(),
        };
        m.compute_hashes();
        m.set_buckets();
        m
    }

    fn compute_hashes(&mut self) {
        let c4 = self.c4;
        let col = (self.hist.len() - self.line_start).min(255) as u32;
        let above_pos = self.prev_line_start + col as usize;
        let above = if above_pos < self.line_start { u32::from(self.hist[above_pos]) } else { 0 };
        self.hashes = [
            h32(1, c4 & 0xff),
            h32(2, c4 & 0xffff),
            h32(3, c4 & 0x00ff_ffff),
            h32(4, c4),
            h32(h32(6, c4), self.c8 & 0xffff),
            h32(7, self.word),
            h32(h32(8, self.word), self.word_prev),
            h32(9, (above << 8) | col),
            0,
            h32(10, c4 & 0xffff_0000),
        ];
    }

    #[inline]
    fn set_buckets(&mut self) {
        let salt = if self.bpos == 0 { 0 } else { self.c0 };
        for i in 0..NCTX {
            self.base[i] = ((h32(self.hashes[i], salt) as usize) << 4) & self.masks[i];
        }
    }

    #[inline]
    fn predict(&mut self) -> u32 {
        let st = &self.t.stretch;
        let j = if self.bpos < 4 {
            self.c0 as usize
        } else {
            let b = self.bpos - 4;
            ((1u32 << b) | (self.c0 & ((1 << b) - 1))) as usize
        };
        for i in 0..NCTX {
            let ix = self.base[i] | j;
            self.idx[i] = ix;
            let e = self.tabs[i][ix];
            self.st[2 * i] = i32::from(st[((e >> 8) & 0xfff) as usize]);
            self.st[2 * i + 1] = i32::from(st[(e >> 20) as usize]);
        }
        if self.mlen > 0 && self.m_ok {
            let expected = (self.mbyte >> (7 - self.bpos)) & 1;
            self.m_ctx = (self.mlen.min(15) as usize) * 2 + expected as usize;
            self.st[2 * NCTX] = i32::from(st[(self.sm_match[self.m_ctx] >> 20) as usize]);
        } else {
            self.m_ctx = usize::MAX;
            self.st[2 * NCTX] = 0;
        }
        self.st[2 * NCTX + 1] = 256;

        let mlb = match self.mlen {
            0 => 0,
            1..=15 => 1,
            16..=31 => 2,
            _ => 3,
        };
        let mlb = if self.m_ok { mlb } else { 0 };
        self.wsel = (mlb * 256 + self.c0 as usize) * NIN;
        self.wsel2 = (((self.c4 & 0xff) as usize) * 8 + self.bpos as usize) * NIN;
        let w = &self.weights[self.wsel..self.wsel + NIN];
        let w2 = &self.weights2[self.wsel2..self.wsel2 + NIN];
        let (mut dot, mut dot2) = (0i64, 0i64);
        for k in 0..NIN {
            dot += i64::from(self.st[k]) * i64::from(w[k]);
            dot2 += i64::from(self.st[k]) * i64::from(w2[k]);
        }
        let d1 = (dot >> 16).clamp(-2047, 2047) as i32;
        let d2 = (dot2 >> 16).clamp(-2047, 2047) as i32;
        self.pr_mix1 = squash(d1).clamp(1, 4095);
        self.pr_mix2 = squash(d2).clamp(1, 4095);
        self.pr_mix = squash((d1 + d2) >> 1).clamp(1, 4095);

        let c1 = (self.c4 & 0xff) as usize;
        let p1 = self.apm1.pp(self.pr_mix, self.c0 as usize, st);
        let p2 = self.apm2.pp(self.pr_mix, self.c0 as usize | (c1 << 8), st);
        self.pr = ((3 * p1 + 5 * p2 + 4) >> 3).clamp(1, 4095);
        self.pr as u32
    }

    #[inline]
    fn update(&mut self, y: u32) {
        let dt = &self.t.dt;
        for i in 0..NCTX {
            dual_update(&mut self.tabs[i][self.idx[i]], y, LIMIT, dt);
        }
        if self.m_ctx != usize::MAX {
            counter_update(&mut self.sm_match[self.m_ctx], y, 1023, dt);
        }
        let err = ((y as i32) << 12) - self.pr_mix1;
        let w = &mut self.weights[self.wsel..self.wsel + NIN];
        for k in 0..NIN {
            w[k] = (w[k] + ((self.st[k] * err) >> MIX_SHIFT)).clamp(-(1 << 22), 1 << 22);
        }
        let err = ((y as i32) << 12) - self.pr_mix2;
        let w = &mut self.weights2[self.wsel2..self.wsel2 + NIN];
        for k in 0..NIN {
            w[k] = (w[k] + ((self.st[k] * err) >> MIX_SHIFT)).clamp(-(1 << 22), 1 << 22);
        }
        self.apm1.update(y);
        self.apm2.update(y);

        self.c0 = (self.c0 << 1) | y;
        self.bpos += 1;
        if self.m_ok && self.mlen > 0 && (self.mbyte >> (8 - self.bpos)) != self.c0 {
            self.m_ok = false;
        }
        if self.bpos == 8 {
            let byte = (self.c0 & 0xff) as u8;
            self.byte_update(byte);
            self.c0 = 1;
            self.bpos = 0;
            self.compute_hashes();
            self.set_buckets();
        } else if self.bpos == 4 {
            self.set_buckets();
        }
    }

    fn byte_update(&mut self, byte: u8) {
        self.hist.push(byte);
        let p = self.hist.len();
        self.c8 = (self.c8 << 8) | (self.c4 >> 24);
        self.c4 = (self.c4 << 8) | u32::from(byte);

        if byte.is_ascii_alphanumeric() || byte >= 0x80 {
            let b = u32::from(byte.to_ascii_lowercase());
            self.word = h32(self.word ^ b, 0x5bd1_e995);
        } else if self.word != 0 {
            self.word_prev = self.word;
            self.word = 0;
        }
        if byte == b'\n' {
            self.prev_line_start = self.line_start;
            self.line_start = p;
        }

        // Match model.
        if self.mlen > 0 && self.mptr < p - 1 && self.hist[self.mptr] == byte {
            self.mlen = (self.mlen + 1).min(65535);
            self.mptr += 1;
        } else {
            self.mlen = 0;
        }
        if p >= MINLEN {
            let mut h: u32 = 0;
            for &b in &self.hist[p - MINLEN..p] {
                h = h32(h, u32::from(b));
            }
            let slot = h as usize & self.mmask;
            if self.mlen == 0 {
                let cand = self.mtab[slot] as usize;
                if cand > 0 && cand < p {
                    let mut l = 0usize;
                    while l < 64 && l < cand && self.hist[cand - 1 - l] == self.hist[p - 1 - l] {
                        l += 1;
                    }
                    if l >= MINLEN {
                        self.mlen = l as u32;
                        self.mptr = cand;
                    }
                }
            }
            self.mtab[slot] = p as u32;
        }
        if self.mlen > 0 && self.mptr < p {
            self.mbyte = u32::from(self.hist[self.mptr]) | 256;
            self.m_ok = true;
        } else {
            self.mlen = 0;
            self.m_ok = false;
        }
    }
}

// ---------------------------------------------------------------------------
// Arithmetic coder

#[cfg(any(test, feature = "lcm-encoder"))]
struct Encoder {
    x1: u32,
    x2: u32,
    out: Vec<u8>,
}

#[cfg(any(test, feature = "lcm-encoder"))]
impl Encoder {
    #[inline]
    fn encode(&mut self, y: u32, p: u32) {
        let range = self.x2 - self.x1;
        let xmid = self.x1 + ((u64::from(range) * u64::from(p)) >> 12) as u32;
        if y != 0 {
            self.x2 = xmid;
        } else {
            self.x1 = xmid + 1;
        }
        while (self.x1 ^ self.x2) & 0xff00_0000 == 0 {
            self.out.push((self.x2 >> 24) as u8);
            self.x1 <<= 8;
            self.x2 = (self.x2 << 8) | 255;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.out.extend_from_slice(&self.x1.to_be_bytes());
        self.out
    }
}

struct Decoder<'a> {
    x1: u32,
    x2: u32,
    x: u32,
    input: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn new(input: &'a [u8]) -> Self {
        let mut d = Self { x1: 0, x2: u32::MAX, x: 0, input, pos: 0 };
        for _ in 0..4 {
            d.x = (d.x << 8) | u32::from(d.next());
        }
        d
    }

    #[inline]
    fn next(&mut self) -> u8 {
        let b = self.input.get(self.pos).copied().unwrap_or(0);
        self.pos += 1;
        b
    }

    #[inline]
    fn decode(&mut self, p: u32) -> u32 {
        let range = self.x2 - self.x1;
        let xmid = self.x1 + ((u64::from(range) * u64::from(p)) >> 12) as u32;
        let y = u32::from(self.x <= xmid);
        if y != 0 {
            self.x2 = xmid;
        } else {
            self.x1 = xmid + 1;
        }
        while (self.x1 ^ self.x2) & 0xff00_0000 == 0 {
            self.x1 <<= 8;
            self.x2 = (self.x2 << 8) | 255;
            self.x = (self.x << 8) | u32::from(self.next());
        }
        y
    }
}

#[cfg(any(test, feature = "lcm-encoder"))]
/// Compress `data` with table parameter `tb` (see [`table_bits_for`]).
pub fn compress(data: &[u8], tb: u32) -> Vec<u8> {
    let tb = tb.clamp(MIN_TB, MAX_TB);
    let mut model = Model::new(tb, data.len());
    let mut enc = Encoder { x1: 0, x2: u32::MAX, out: Vec::with_capacity(data.len() / 3 + 16) };
    for &byte in data {
        for i in (0..8).rev() {
            let y = u32::from((byte >> i) & 1);
            let p = model.predict();
            enc.encode(y, p);
            model.update(y);
        }
    }
    enc.finish()
}

/// Decompress exactly `raw_len` bytes.
pub fn decompress(comp: &[u8], raw_len: usize, tb: u32) -> Result<Vec<u8>> {
    if !valid_table_bits(tb) {
        return Err(Error::corrupt(format!("invalid LCM table size {tb}")));
    }
    let mut model = Model::new(tb, raw_len);
    let mut dec = Decoder::new(comp);
    let mut out = Vec::with_capacity(raw_len);
    for _ in 0..raw_len {
        let mut c = 0u32;
        for _ in 0..8 {
            let p = model.predict();
            let y = dec.decode(p);
            model.update(y);
            c = (c << 1) | y;
        }
        out.push(c as u8);
        if dec.pos > comp.len() + 8 {
            return Err(Error::corrupt("LCM stream ended early"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(data: &[u8]) {
        let tb = table_bits_for(data.len());
        let c = compress(data, tb);
        let d = decompress(&c, data.len(), tb).unwrap();
        assert_eq!(d, data);
    }

    #[test]
    fn empty_and_tiny() {
        roundtrip(b"");
        roundtrip(b"a");
        roundtrip(&[0u8; 1000]);
        roundtrip(&[255u8; 1000]);
    }

    #[test]
    fn text_compresses_well() {
        let mut text = Vec::new();
        for i in 0..4000 {
            text.extend_from_slice(
                format!("line {i}: the quick brown fox jumps over the lazy dog {}\n", i % 17).as_bytes(),
            );
        }
        let c = compress(&text, table_bits_for(text.len()));
        assert!(c.len() * 10 < text.len(), "{} -> {}", text.len(), c.len());
        roundtrip(&text);
    }

    #[test]
    fn squash_stretch_consistent() {
        let t = tables();
        for (p, &s) in t.stretch.iter().enumerate().take(4095).skip(1) {
            let s = i32::from(s);
            assert!((squash(s) - p as i32).abs() <= 40, "p={p} s={s} sq={}", squash(s));
        }
    }

    #[test]
    fn corrupt_input_does_not_panic() {
        let data: Vec<u8> = (0..20000u32).map(|i| (i * 7 % 251) as u8).collect();
        let tb = table_bits_for(data.len());
        let mut c = compress(&data, tb);
        for i in (0..c.len()).step_by(97) {
            c[i] ^= 0x55;
        }
        let _ = decompress(&c, data.len(), tb);
        let _ = decompress(&c[..c.len() / 2], data.len(), tb);
        assert!(decompress(&c, 10, 40).is_err());
    }

    #[test]
    fn roundtrip_random() {
        let mut r = crate::testrand::Rng::new(1);
        for _ in 0..64 {
            roundtrip(&r.bytes(3000, 256));
        }
    }

    #[test]
    fn roundtrip_lowentropy() {
        let mut r = crate::testrand::Rng::new(2);
        for _ in 0..64 {
            roundtrip(&r.bytes(6000, 4));
        }
    }
}
