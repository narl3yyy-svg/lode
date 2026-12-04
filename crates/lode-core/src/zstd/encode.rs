//! Zstandard compression, Lode's own encoder.
//!
//! It writes standard frames (RFC 8878) that any zstd decoder reads. Matches
//! are found with hash tables (fast levels), hash chains (middle levels) or a
//! binary tree (level 12 and up), with lazy evaluation and repeat offsets
//! from level 3 on; literals are Huffman coded
//! and sequences FSE coded with tables chosen per block by estimated cost.

use super::fse::{LL_DEFAULT, ML_DEFAULT, OF_DEFAULT};
use super::{BLOCK_MAX, LL_BASE, LL_BITS, MAGIC, ML_BASE, ML_BITS};

/// Compression settings.
#[derive(Debug, Clone, Copy)]
pub struct Params {
    /// 1 (fastest) to 22 (smallest).
    pub level: i32,
}

impl Params {
    pub fn level(level: i32) -> Self {
        Self { level: level.clamp(1, 22) }
    }
}

// ---------------------------------------------------------------------------
// Bit writer (least significant bit first)

struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    n: u32,
}

impl BitWriter {
    fn new() -> Self {
        Self { out: Vec::new(), acc: 0, n: 0 }
    }

    #[inline(always)]
    fn put(&mut self, value: u64, bits: u32) {
        debug_assert!(bits <= 32);
        if bits == 0 {
            return;
        }
        self.acc |= (value & ((1u64 << bits) - 1)) << self.n;
        self.n += bits;
        if self.n >= 32 {
            self.out.extend_from_slice(&(self.acc as u32).to_le_bytes());
            self.acc >>= 32;
            self.n -= 32;
        }
    }

    /// Add the end marker (a 1 bit) and pad to a byte, as backward-read
    /// streams require.
    fn finish_marked(mut self) -> Vec<u8> {
        self.put(1, 1);
        self.finish()
    }

    fn finish(mut self) -> Vec<u8> {
        while self.n > 0 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.n = self.n.saturating_sub(8);
        }
        self.out
    }
}

fn highbit(x: u32) -> u32 {
    31 - x.leading_zeros()
}

// ---------------------------------------------------------------------------
// FSE encoding

/// Normalize `counts` (total `total`) to a table of size 2^log.
fn normalize(counts: &[u32], total: u32, log: u32) -> Vec<i16> {
    let size = 1i64 << log;
    let mut norm: Vec<i16> = vec![0; counts.len()];
    let mut sum = 0i64;
    for (s, &c) in counts.iter().enumerate() {
        if c == 0 {
            continue;
        }
        let p = ((c as u64 * size as u64 + total as u64 / 2) / total as u64).max(1) as i64;
        norm[s] = p as i16;
        sum += p;
    }
    // Fix rounding: adjust the most frequent symbols.
    while sum != size {
        let (best, _) = norm
            .iter()
            .enumerate()
            .filter(|(_, &n)| if sum > size { n > 1 } else { n > 0 })
            .max_by_key(|(s, &n)| (n, counts[*s]))
            .expect("normalization");
        if sum > size {
            norm[best] -= 1;
            sum -= 1;
        } else {
            norm[best] += 1;
            sum += 1;
        }
    }
    norm
}

/// Accuracy log for a distribution (FSE_optimalTableLog).
fn table_log(total: u32, max_symbol: usize, max_log: u32) -> u32 {
    let max_bits_src = highbit(total.max(2) - 1).saturating_sub(2);
    let min_bits = (highbit(total.max(1)) + 1).min(highbit(max_symbol.max(1) as u32) + 2);
    max_log.min(max_bits_src).max(min_bits).clamp(5, max_log.max(5))
}

/// Write a table description (inverse of `fse::read_ncount`).
fn write_ncount(norm: &[i16], log: u32, w: &mut BitWriter) {
    w.put((log - 5) as u64, 4);
    let mut remaining = (1i32 << log) + 1;
    let mut threshold = 1i32 << log;
    let mut nb_bits = log + 1;
    let mut s = 0usize;
    let mut previous0 = false;
    while remaining > 1 && s < norm.len() {
        if previous0 {
            let start = s;
            while s < norm.len() && norm[s] == 0 {
                s += 1;
            }
            let mut run = s - start;
            while run >= 3 {
                w.put(3, 2);
                run -= 3;
            }
            w.put(run as u64, 2);
            if s == norm.len() {
                break;
            }
        }
        let mut count = norm[s] as i32;
        s += 1;
        let max = (2 * threshold - 1) - remaining;
        remaining -= count.abs();
        count += 1;
        if count >= threshold {
            count += max;
        }
        let bits = if count < max { nb_bits - 1 } else { nb_bits };
        w.put(count as u64, bits);
        previous0 = count == 1;
        while remaining < threshold {
            nb_bits -= 1;
            threshold >>= 1;
        }
    }
}

#[derive(Clone)]
struct FseEncoder {
    log: u32,
    state_table: Vec<u16>,
    /// Per symbol: (delta_nb_bits, delta_find_state).
    tt: Vec<(u32, i32)>,
}

impl FseEncoder {
    fn new(norm: &[i16], log: u32) -> Self {
        let size = 1usize << log;
        let mut symbols = vec![0u8; size];
        let mut high = size - 1;
        let mut cumul = vec![0usize; norm.len() + 1];
        for (s, &c) in norm.iter().enumerate() {
            if c == -1 {
                symbols[high] = s as u8;
                high = high.wrapping_sub(1);
                cumul[s + 1] = cumul[s] + 1;
            } else {
                cumul[s + 1] = cumul[s] + c.max(0) as usize;
            }
        }
        let step = (size >> 1) + (size >> 3) + 3;
        let mask = size - 1;
        let mut pos = 0usize;
        for (s, &c) in norm.iter().enumerate() {
            for _ in 0..c.max(0) {
                symbols[pos] = s as u8;
                loop {
                    pos = (pos + step) & mask;
                    if high == usize::MAX || pos <= high {
                        break;
                    }
                }
            }
        }
        let mut state_table = vec![0u16; size];
        let mut next = cumul.clone();
        for (u, &s) in symbols.iter().enumerate() {
            state_table[next[s as usize]] = (size + u) as u16;
            next[s as usize] += 1;
        }
        let mut tt = vec![(0u32, 0i32); norm.len()];
        let mut total = 0i32;
        for (s, &c) in norm.iter().enumerate() {
            match c {
                0 => tt[s] = (((log + 1) << 16) - size as u32, 0),
                -1 | 1 => {
                    tt[s] = ((log << 16) - size as u32, total - 1);
                    total += 1;
                }
                _ => {
                    let c = c as u32;
                    let max_bits_out = log - highbit(c - 1);
                    let min_state_plus = c << max_bits_out;
                    tt[s] = ((max_bits_out << 16).wrapping_sub(min_state_plus), total - c as i32);
                    total += c as i32;
                }
            }
        }
        Self { log, state_table, tt }
    }

    fn init(&self, symbol: u8) -> u32 {
        let (dnb, dfs) = self.tt[symbol as usize];
        let nb = (dnb + (1 << 15)) >> 16;
        let value = (nb << 16).wrapping_sub(dnb);
        self.state_table[((value >> nb) as i32 + dfs) as usize] as u32
    }

    #[inline(always)]
    fn encode(&self, state: &mut u32, symbol: u8, w: &mut BitWriter) {
        let (dnb, dfs) = self.tt[symbol as usize];
        let nb = (*state + dnb) >> 16;
        w.put(*state as u64, nb);
        *state = self.state_table[((*state >> nb) as i32 + dfs) as usize] as u32;
    }

    fn flush(&self, state: u32, w: &mut BitWriter) {
        w.put(state as u64, self.log);
    }
}

/// Estimated cost in bits of coding `counts` with a distribution.
fn cost_bits(counts: &[u32], norm: &[i16], log: u32) -> Option<f64> {
    let size = (1u32 << log) as f64;
    let mut bits = 0.0;
    for (s, &c) in counts.iter().enumerate() {
        if c == 0 {
            continue;
        }
        let n = *norm.get(s)?;
        if n == 0 {
            return None;
        }
        let p = if n == -1 { 1.0 } else { n as f64 };
        bits += c as f64 * (size / p).log2();
    }
    Some(bits)
}

// ---------------------------------------------------------------------------
// Huffman encoding of literals

const HUF_MAX_BITS: u32 = 11;

/// Optimal code lengths limited to `max` bits (package-merge).
fn limited_lengths(counts: &[u32; 256], max: u32) -> [u8; 256] {
    let mut leaves: Vec<(u64, u16)> =
        counts.iter().enumerate().filter(|(_, &c)| c > 0).map(|(s, &c)| (c as u64, s as u16)).collect();
    let mut lengths = [0u8; 256];
    if leaves.len() == 1 {
        lengths[leaves[0].1 as usize] = 1;
        return lengths;
    }
    leaves.sort();
    let n = leaves.len();
    // Each item: (weight, symbols it contains).
    let base: Vec<(u64, Vec<u16>)> = leaves.iter().map(|&(w, s)| (w, vec![s])).collect();
    let mut list = base.clone();
    for _ in 1..max {
        let mut packages: Vec<(u64, Vec<u16>)> = list
            .chunks_exact(2)
            .map(|p| {
                let mut syms = p[0].1.clone();
                syms.extend_from_slice(&p[1].1);
                (p[0].0 + p[1].0, syms)
            })
            .collect();
        let mut merged = Vec::with_capacity(base.len() + packages.len());
        let (mut i, mut j) = (0, 0);
        while i < base.len() || j < packages.len() {
            if j >= packages.len() || (i < base.len() && base[i].0 <= packages[j].0) {
                merged.push(base[i].clone());
                i += 1;
            } else {
                merged.push(std::mem::take(&mut packages[j]));
                j += 1;
            }
        }
        list = merged;
    }
    for item in list.iter().take(2 * n - 2) {
        for &s in &item.1 {
            lengths[s as usize] += 1;
        }
    }
    lengths
}

struct HufEncoder {
    max_bits: u32,
    /// (code, length) per symbol.
    codes: [(u16, u8); 256],
    weights: Vec<u8>,
}

impl HufEncoder {
    fn new(counts: &[u32; 256]) -> Option<Self> {
        if counts.iter().filter(|&&c| c > 0).count() < 2 {
            return None;
        }
        let lengths = limited_lengths(counts, HUF_MAX_BITS);
        let max_bits = *lengths.iter().max().unwrap() as u32;
        let last = (0..256).rev().find(|&s| lengths[s] > 0).unwrap();
        let weights: Vec<u8> =
            (0..=last).map(|s| if lengths[s] == 0 { 0 } else { (max_bits + 1 - lengths[s] as u32) as u8 }).collect();
        // Assign codes exactly as the decoder lays out its table: by weight
        // ascending, then symbol ascending.
        let mut count = [0u32; 16];
        for &w in &weights {
            count[w as usize] += 1;
        }
        let mut start = [0u32; 16];
        let mut cur = 0u32;
        for w in 1..=max_bits as usize {
            start[w] = cur;
            cur += count[w] << (w - 1);
        }
        let mut codes = [(0u16, 0u8); 256];
        for (s, &w) in weights.iter().enumerate() {
            if w == 0 {
                continue;
            }
            let shift = w as u32 - 1;
            codes[s] = ((start[w as usize] >> shift) as u16, (max_bits + 1 - w as u32) as u8);
            start[w as usize] += 1 << shift;
        }
        Some(Self { max_bits, codes, weights })
    }

    /// The tree description (header byte plus weights), if expressible.
    fn description(&self) -> Option<Vec<u8>> {
        let listed = &self.weights[..self.weights.len() - 1];
        let mut best: Option<Vec<u8>> = None;
        if listed.len() <= 128 {
            let mut d = vec![(127 + listed.len()) as u8];
            for pair in listed.chunks(2) {
                d.push(pair[0] << 4 | pair.get(1).copied().unwrap_or(0));
            }
            best = Some(d);
        }
        if listed.len() >= 2 {
            if let Some(f) = fse_weights(listed) {
                if f.len() < 128 && best.as_ref().is_none_or(|b| f.len() + 1 < b.len()) {
                    let mut d = vec![f.len() as u8];
                    d.extend_from_slice(&f);
                    best = Some(d);
                }
            }
        }
        best
    }

    fn cost_bits(&self, counts: &[u32; 256]) -> u64 {
        counts.iter().zip(self.codes.iter()).map(|(&c, &(_, l))| c as u64 * l as u64).sum()
    }

    fn encode_stream(&self, data: &[u8]) -> Vec<u8> {
        let mut w = BitWriter::new();
        for &b in data.iter().rev() {
            let (code, len) = self.codes[b as usize];
            w.put(code as u64, len as u32);
        }
        w.finish_marked()
    }
}

/// FSE-compress Huffman weights (two interleaved states).
fn fse_weights(weights: &[u8]) -> Option<Vec<u8>> {
    let mut counts = [0u32; 13];
    for &w in weights {
        counts[w as usize] += 1;
    }
    let max_sym = (0..13).rev().find(|&s| counts[s] > 0)?;
    let log = table_log(weights.len() as u32, max_sym, 6).min(6);
    let norm = normalize(&counts[..=max_sym], weights.len() as u32, log);
    let enc = FseEncoder::new(&norm, log);
    let mut header = BitWriter::new();
    write_ncount(&norm, log, &mut header);
    let mut out = header.finish();
    let mut w = BitWriter::new();
    let n = weights.len();
    let mut i = n;
    let (mut s1, mut s2);
    if n % 2 == 1 {
        i -= 1;
        s1 = enc.init(weights[i]);
        i -= 1;
        s2 = enc.init(weights[i]);
        i -= 1;
        enc.encode(&mut s1, weights[i], &mut w);
    } else {
        i -= 1;
        s2 = enc.init(weights[i]);
        i -= 1;
        s1 = enc.init(weights[i]);
    }
    while i > 0 {
        i -= 1;
        enc.encode(&mut s2, weights[i], &mut w);
        i -= 1;
        enc.encode(&mut s1, weights[i], &mut w);
    }
    enc.flush(s2, &mut w);
    enc.flush(s1, &mut w);
    out.extend_from_slice(&w.finish_marked());
    Some(out)
}

// ---------------------------------------------------------------------------
// Block encoding

#[derive(Clone, Copy, Debug)]
struct Seq {
    lit_len: u32,
    match_len: u32,
    /// Offset value as stored: 1..=3 repeat codes, otherwise offset + 3.
    of_value: u32,
}

fn ll_code(ll: u32) -> u8 {
    if ll < 16 {
        return ll as u8;
    }
    let mut c = 35;
    while LL_BASE[c] > ll {
        c -= 1;
    }
    c as u8
}

fn ml_code(ml: u32) -> u8 {
    if ml < 35 {
        return (ml - 3) as u8;
    }
    let mut c = 52;
    while ML_BASE[c] > ml {
        c -= 1;
    }
    c as u8
}

/// Previous tables of the frame, for the "repeat" modes.
#[derive(Default)]
struct Repeat {
    ll: Option<(Vec<i16>, u32)>,
    of: Option<(Vec<i16>, u32)>,
    ml: Option<(Vec<i16>, u32)>,
}

/// Choose and write one sequence-symbol table; returns (mode, encoder).
fn choose_table(
    counts: &[u32],
    total: u32,
    default: &[i16],
    default_log: u32,
    max_log: u32,
    prev: &mut Option<(Vec<i16>, u32)>,
    header: &mut Vec<u8>,
) -> (u8, FseEncoder) {
    let max_sym = (0..counts.len()).rev().find(|&s| counts[s] > 0).unwrap_or(0);
    let distinct = counts.iter().filter(|&&c| c > 0).count();
    if distinct == 1 && total > 2 {
        header.push(max_sym as u8);
        // The decoder now repeats an RLE table, which reads no bits; never
        // offer "repeat" after it.
        *prev = None;
        // An RLE table reads no bits: emulate with a log-0 encoder.
        return (1, FseEncoder { log: 0, state_table: vec![1], tt: vec![(0, 0); max_sym + 1] });
    }
    let mut best_mode = 0u8;
    let mut best_cost = cost_bits(counts, default, default_log).unwrap_or(f64::INFINITY);
    let mut best = (default.to_vec(), default_log);
    if let Some((n, l)) = prev.as_ref() {
        if let Some(c) = cost_bits(counts, n, *l) {
            if c < best_cost {
                best_cost = c;
                best_mode = 3;
                best = (n.clone(), *l);
            }
        }
    }
    let log = table_log(total, max_sym, max_log);
    let norm = normalize(&counts[..=max_sym], total, log);
    let mut w = BitWriter::new();
    write_ncount(&norm, log, &mut w);
    let desc = w.finish();
    if let Some(c) = cost_bits(counts, &norm, log) {
        if c + desc.len() as f64 * 8.0 < best_cost {
            best_mode = 2;
            best = (norm, log);
        }
    }
    if best_mode == 2 {
        header.extend_from_slice(&desc);
    }
    *prev = Some(best.clone());
    (best_mode, FseEncoder::new(&best.0, best.1))
}

fn encode_literals(lits: &[u8], out: &mut Vec<u8>) {
    let n = lits.len();
    let raw_header = |out: &mut Vec<u8>, kind: u8| {
        if n < 32 {
            out.push(kind | (n as u8) << 3);
        } else if n < 4096 {
            out.extend_from_slice(&((kind as u16) | 1 << 2 | (n as u16) << 4).to_le_bytes());
        } else {
            let v = kind as u32 | 3 << 2 | (n as u32) << 4;
            out.extend_from_slice(&v.to_le_bytes()[..3]);
        }
    };
    if n > 0 && lits.iter().all(|&b| b == lits[0]) && n > 2 {
        raw_header(out, 1);
        out.push(lits[0]);
        return;
    }
    if n >= 64 {
        let mut counts = [0u32; 256];
        for &b in lits {
            counts[b as usize] += 1;
        }
        if let Some(h) = HufEncoder::new(&counts) {
            if let Some(desc) = h.description() {
                let est = desc.len() as u64 + h.cost_bits(&counts) / 8 + 10;
                if est + 16 < n as u64 {
                    let single = n < 256;
                    let mut payload = desc;
                    if single {
                        payload.extend_from_slice(&h.encode_stream(lits));
                    } else {
                        let seg = n.div_ceil(4);
                        let parts: Vec<Vec<u8>> = lits.chunks(seg).map(|c| h.encode_stream(c)).collect();
                        if parts.len() == 4 && parts[..3].iter().all(|p| p.len() <= 0xFFFF) {
                            for p in &parts[..3] {
                                payload.extend_from_slice(&(p.len() as u16).to_le_bytes());
                            }
                            for p in &parts {
                                payload.extend_from_slice(p);
                            }
                        } else {
                            payload.clear();
                        }
                    }
                    let c = payload.len();
                    if !payload.is_empty() && c < n {
                        let (sf, bytes, bits) = if single && n < 1024 && c < 1024 {
                            (0u64, 3usize, 10u32)
                        } else if n < 1024 && c < 1024 {
                            (1, 3, 10)
                        } else if n < 16384 && c < 16384 {
                            (2, 4, 14)
                        } else {
                            (3, 5, 18)
                        };
                        if !(single && sf != 0) {
                            let v = 2u64 | sf << 2 | (n as u64) << 4 | (c as u64) << (4 + bits);
                            out.extend_from_slice(&v.to_le_bytes()[..bytes]);
                            out.extend_from_slice(&payload);
                            let _ = h.max_bits;
                            return;
                        }
                    }
                }
            }
        }
    }
    raw_header(out, 0);
    out.extend_from_slice(lits);
}

/// Encode one compressed block body; `None` if it would not be smaller.
fn encode_block_body(lits: &[u8], seqs: &[Seq], rep: &mut Repeat, raw_len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(raw_len / 2);
    encode_literals(lits, &mut out);
    let n = seqs.len();
    if n == 0 {
        out.push(0);
        return (out.len() < raw_len).then_some(out);
    }
    if n < 128 {
        out.push(n as u8);
    } else if n < 0x7F00 {
        out.push((n >> 8) as u8 + 128);
        out.push(n as u8);
    } else {
        out.push(255);
        out.extend_from_slice(&((n - 0x7F00) as u16).to_le_bytes());
    }
    let mut llc = Vec::with_capacity(n);
    let mut mlc = Vec::with_capacity(n);
    let mut ofc = Vec::with_capacity(n);
    let (mut cl, mut cm, mut co) = ([0u32; 36], [0u32; 53], [0u32; 32]);
    for s in seqs {
        let (a, b, c) = (ll_code(s.lit_len), ml_code(s.match_len), highbit(s.of_value) as u8);
        cl[a as usize] += 1;
        cm[b as usize] += 1;
        co[c as usize] += 1;
        llc.push(a);
        mlc.push(b);
        ofc.push(c);
    }
    let mode_pos = out.len();
    out.push(0);
    let mut tables = Vec::new();
    let (m_ll, e_ll) = choose_table(&cl, n as u32, &LL_DEFAULT, 6, 9, &mut rep.ll, &mut tables);
    let (m_of, e_of) = choose_table(&co, n as u32, &OF_DEFAULT, 5, 8, &mut rep.of, &mut tables);
    let (m_ml, e_ml) = choose_table(&cm, n as u32, &ML_DEFAULT, 6, 9, &mut rep.ml, &mut tables);
    // RLE tables were written in order: fix the order to LL, OF, ML.
    out[mode_pos] = m_ll << 6 | m_of << 4 | m_ml << 2;
    out.extend_from_slice(&tables);

    let mut w = BitWriter::new();
    let last = n - 1;
    let mut s_ml = if m_ml == 1 { 0 } else { e_ml.init(mlc[last]) };
    let mut s_of = if m_of == 1 { 0 } else { e_of.init(ofc[last]) };
    let mut s_ll = if m_ll == 1 { 0 } else { e_ll.init(llc[last]) };
    let put_extra = |w: &mut BitWriter, i: usize| {
        let s = &seqs[i];
        w.put((s.lit_len - LL_BASE[llc[i] as usize]) as u64, LL_BITS[llc[i] as usize] as u32);
        w.put((s.match_len - ML_BASE[mlc[i] as usize]) as u64, ML_BITS[mlc[i] as usize] as u32);
        let ob = ofc[i] as u32;
        let extra = (s.of_value - (1 << ob)) as u64;
        if ob > 24 {
            w.put(extra & 0xFF_FFFF, 24);
            w.put(extra >> 24, ob - 24);
        } else {
            w.put(extra, ob);
        }
    };
    put_extra(&mut w, last);
    for i in (0..last).rev() {
        if m_of != 1 {
            e_of.encode(&mut s_of, ofc[i], &mut w);
        }
        if m_ml != 1 {
            e_ml.encode(&mut s_ml, mlc[i], &mut w);
        }
        if m_ll != 1 {
            e_ll.encode(&mut s_ll, llc[i], &mut w);
        }
        put_extra(&mut w, i);
    }
    if m_ml != 1 {
        e_ml.flush(s_ml, &mut w);
    }
    if m_of != 1 {
        e_of.flush(s_of, &mut w);
    }
    if m_ll != 1 {
        e_ll.flush(s_ll, &mut w);
    }
    out.extend_from_slice(&w.finish_marked());
    (out.len() < raw_len).then_some(out)
}

// ---------------------------------------------------------------------------
// Match finding

struct Strategy {
    /// 0 = greedy with a hash table, 1 = lazy, 2 = lazy2 (hash chains).
    kind: u8,
    hash_log: u32,
    chain_log: u32,
    search_depth: u32,
    min_match: usize,
    /// Stop searching when a match this long is found. In a tree, matches
    /// this long count as equal (the new position replaces the old one).
    target: usize,
    /// Find matches with a binary tree instead of a hash chain (level 12
    /// and up, unless the data has very few distinct bytes).
    tree: bool,
}

fn strategy(level: i32) -> Strategy {
    let s = |kind, hash_log, chain_log, search_depth, min_match, target| Strategy {
        kind,
        hash_log,
        chain_log,
        search_depth,
        min_match,
        target,
        tree: level >= 12,
    };
    match level {
        ..=1 => s(0, 16, 0, 0, 6, 0),
        2 => s(0, 17, 0, 0, 5, 0),
        3 => s(1, 17, 16, 2, 5, 16),
        4 => s(1, 18, 17, 4, 5, 24),
        5 => s(1, 19, 18, 6, 5, 32),
        6 => s(2, 19, 19, 8, 5, 48),
        7 => s(2, 20, 19, 12, 5, 64),
        8 => s(2, 20, 20, 16, 5, 64),
        9 => s(2, 21, 20, 24, 5, 96),
        10 => s(2, 21, 21, 32, 5, 128),
        11 => s(2, 21, 22, 48, 4, 128),
        12 => s(2, 22, 22, 64, 4, 192),
        13 => s(2, 22, 22, 96, 4, 256),
        14 => s(2, 22, 23, 128, 4, 256),
        15 => s(2, 22, 23, 192, 4, 384),
        16 => s(2, 23, 23, 256, 4, 512),
        17 => s(2, 23, 23, 384, 4, 768),
        18 => s(2, 23, 24, 512, 4, 1024),
        19 => s(2, 23, 24, 768, 4, 2048),
        20 => s(2, 24, 25, 1024, 4, 4096),
        21 => s(2, 24, 25, 1536, 4, 8192),
        _ => s(2, 25, 26, 2048, 4, 16384),
    }
}

#[inline(always)]
fn read32(d: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(d[i..i + 4].try_into().unwrap())
}

#[inline(always)]
fn read64(d: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(d[i..i + 8].try_into().unwrap())
}

#[inline(always)]
fn hash(d: &[u8], i: usize, log: u32, min_match: usize) -> usize {
    if min_match >= 6 && i + 8 <= d.len() {
        ((read64(d, i) << 16).wrapping_mul(0xCF1BBCDCB7A56463) >> (64 - log)) as usize
    } else if min_match == 5 && i + 8 <= d.len() {
        ((read64(d, i) << 24).wrapping_mul(0xCF1BBCDCB7A56463) >> (64 - log)) as usize
    } else {
        (read32(d, i).wrapping_mul(0x9E3779B1) >> (32 - log)) as usize
    }
}

/// Length of the common prefix of d[a..] and d[b..], a < b <= limit.
#[inline(always)]
fn common(d: &[u8], a: usize, b: usize, limit: usize) -> usize {
    let n = limit - b;
    let (x, y) = (&d[a..a + n], &d[b..limit]);
    let mut i = 0;
    for (p, q) in x.chunks_exact(8).zip(y.chunks_exact(8)) {
        let v = u64::from_le_bytes(p.try_into().unwrap()) ^ u64::from_le_bytes(q.try_into().unwrap());
        if v != 0 {
            return i + (v.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < n && x[i] == y[i] {
        i += 1;
    }
    i
}

/// Repeat offsets and the sequences of the block being built.
struct Parser {
    reps: [u32; 3],
}

impl Parser {
    /// Record a match; returns the stored offset value.
    fn store(&mut self, lit_len: u32, offset: u32) -> u32 {
        let r = self.reps;
        let code = if lit_len > 0 {
            if offset == r[0] {
                1
            } else if offset == r[1] {
                2
            } else if offset == r[2] {
                3
            } else {
                offset + 3
            }
        } else if offset == r[1] {
            1
        } else if offset == r[2] {
            2
        } else if offset == r[0].wrapping_sub(1) && r[0] > 1 {
            3
        } else {
            offset + 3
        };
        // Update the history exactly as the decoder will.
        if code > 3 {
            self.reps = [offset, r[0], r[1]];
        } else {
            let idx = code - 1 + (lit_len == 0) as u32;
            match idx {
                0 => {}
                1 => self.reps = [r[1], r[0], r[2]],
                2 => self.reps = [r[2], r[0], r[1]],
                _ => self.reps = [r[0] - 1, r[0], r[1]],
            }
        }
        code
    }
}

struct Matcher {
    s: Strategy,
    head: Vec<u32>,
    chain: Vec<u32>,
    /// Positions below this are inserted.
    next_insert: usize,
}

const NONE: u32 = u32::MAX;

/// Whether four byte values make up at least 90 % of `data` (sampled).
fn few_symbols(data: &[u8]) -> bool {
    let step = (data.len() / 65536).max(1);
    let mut counts = [0u32; 256];
    let mut n = 0u32;
    for &b in data.iter().step_by(step) {
        counts[b as usize] += 1;
        n += 1;
    }
    counts.sort_unstable_by(|a, b| b.cmp(a));
    let top: u32 = counts[..4].iter().sum();
    top as u64 * 10 >= n as u64 * 9
}

/// Link 1 of a position added to the tree but not yet sorted.
const UNSORTED: u32 = u32::MAX - 1;
/// A tree link slot that is not written.
const DROP: usize = usize::MAX;

impl Matcher {
    fn new(level: i32, data: &[u8]) -> Self {
        let input_len = data.len();
        let mut s = strategy(level);
        if s.tree && few_symbols(data) {
            // DNA, sparse disk images and the like: a tree sorts nearly every
            // position at high cost there, while a chain rejects candidates
            // cheaply.
            s.tree = false;
        }
        if s.tree {
            // A tree compares candidates in content order, so it needs far
            // fewer of them than a chain does in order of distance.
            s.search_depth /= 2;
        }
        // No point in tables larger than the input.
        let fit = (usize::BITS - input_len.max(1 << 10).leading_zeros()).max(10);
        s.hash_log = s.hash_log.min(fit + 1);
        s.chain_log = s.chain_log.min(fit);
        // A tree keeps two links per position in the same space.
        let chain = if s.kind > 0 { vec![NONE; 1 << s.chain_log] } else { Vec::new() };
        Self { head: vec![NONE; 1 << s.hash_log], chain, s, next_insert: 0 }
    }

    fn insert_until(&mut self, d: &[u8], end: usize) {
        let (hl, mm) = (self.s.hash_log, self.s.min_match);
        let cmask = self.chain.len().wrapping_sub(1);
        while self.next_insert < end {
            let i = self.next_insert;
            if i + 8 > d.len() {
                break;
            }
            let h = hash(d, i, hl, mm);
            if !self.chain.is_empty() {
                self.chain[i & cmask] = self.head[h];
            }
            self.head[h] = i as u32;
            self.next_insert += 1;
        }
    }

    /// Best match at `i` (length >= min_match), as (length, offset).
    fn find(&mut self, d: &[u8], i: usize, limit: usize) -> (usize, u32) {
        if i + 8 > d.len() {
            return (0, 0);
        }
        if self.s.tree {
            return self.tree_find(d, i, limit);
        }
        self.insert_until(d, i);
        let h = hash(d, i, self.s.hash_log, self.s.min_match);
        let mut cand = self.head[h];
        let mut best = (0usize, 0u32);
        if self.chain.is_empty() {
            if cand != NONE {
                let c = cand as usize;
                if read32(d, c) == read32(d, i) {
                    let len = common(d, c, i, limit);
                    if len >= self.s.min_match {
                        best = (len, (i - c) as u32);
                    }
                }
            }
            return best;
        }
        let csize = self.chain.len();
        let cmask = csize - 1;
        let mut depth = self.s.search_depth;
        let mut first = true;
        while cand != NONE && depth > 0 {
            let c = cand as usize;
            // The newest candidate (from the hash table) is always valid;
            // older ones only while the chain still remembers them.
            if !first && i - c >= csize {
                break;
            }
            // Quick reject: the byte that would extend the best match.
            if d[c + best.0.min(limit - i - 1)] == d[i + best.0.min(limit - i - 1)] && read32(d, c) == read32(d, i) {
                let len = common(d, c, i, limit);
                if len > best.0 {
                    best = (len, (i - c) as u32);
                    if len >= self.s.target || i + len >= limit {
                        break;
                    }
                }
            }
            if i - c >= csize {
                break;
            }
            first = false;
            cand = self.chain[c & cmask];
            depth -= 1;
        }
        if best.0 < self.s.min_match {
            (0, 0)
        } else {
            best
        }
    }

    // Binary tree match finding, after zstd's "DUBT" (ZSTD_DUBT_findBestMatch).
    //
    // Every position gets two links, kept in `chain`: the positions sorted
    // before and after it among earlier ones with the same hash, so a search
    // walks down a tree ordered by content and meets the longest earlier
    // matches in a few steps, where a hash chain has to try them one by one
    // in order of distance. Positions are first added unsorted, as a hash
    // chain (cheap: most are inside matches and never searched); a search
    // sorts the unsorted ones it meets before using the tree.

    fn tree_mask(&self) -> usize {
        self.chain.len() / 2 - 1
    }

    /// Add positions below `end` unsorted: link 0 is the previous position
    /// with the same hash, link 1 is the mark.
    fn tree_update(&mut self, d: &[u8], end: usize) {
        let (hl, mm) = (self.s.hash_log, self.s.min_match);
        let mask = self.tree_mask();
        while self.next_insert < end {
            let i = self.next_insert;
            if i + 8 > d.len() {
                break;
            }
            let h = hash(d, i, hl, mm);
            let slot = 2 * (i & mask);
            self.chain[slot] = self.head[h];
            self.chain[slot + 1] = UNSORTED;
            self.head[h] = i as u32;
            self.next_insert += 1;
        }
    }

    /// Sort the unsorted position `cur` into the tree below the position
    /// its link 0 names. Positions at or below `low` may have had their
    /// links reused and are not descended into.
    fn tree_sort(&mut self, d: &[u8], cur: usize, mut compares: u32, low: isize) {
        let mask = self.tree_mask();
        let bt = &mut self.chain;
        let mut smaller = 2 * (cur & mask);
        let mut larger = smaller + 1;
        let mut cand = bt[smaller];
        let (mut common_smaller, mut common_larger) = (0usize, 0usize);
        let end = (cur + self.s.target).min(d.len());
        while compares > 0 && cand != NONE {
            let c = cand as usize;
            let next = 2 * (c & mask);
            let mut len = common_smaller.min(common_larger);
            len += common(d, c + len, cur + len, end);
            if cur + len == end {
                // Long enough to count as equal: take its place in the tree.
                if c as isize > low {
                    bt[smaller] = bt[next];
                    bt[larger] = bt[next + 1];
                    return;
                }
                break;
            }
            if d[c + len] < d[cur + len] {
                bt[smaller] = cand;
                common_smaller = len;
                if c as isize <= low {
                    smaller = DROP;
                    break;
                }
                smaller = next + 1;
                cand = bt[smaller];
            } else {
                bt[larger] = cand;
                common_larger = len;
                if c as isize <= low {
                    larger = DROP;
                    break;
                }
                larger = next;
                cand = bt[larger];
            }
            compares -= 1;
        }
        if smaller != DROP {
            bt[smaller] = NONE;
        }
        if larger != DROP {
            bt[larger] = NONE;
        }
    }

    fn tree_find(&mut self, d: &[u8], i: usize, limit: usize) -> (usize, u32) {
        if i < self.next_insert {
            return (0, 0); // already added (not expected: searches move forward)
        }
        self.tree_update(d, i);
        let mask = self.tree_mask();
        let low = i as isize - mask as isize;
        let h = hash(d, i, self.s.hash_log, self.s.min_match);
        let mut compares = self.s.search_depth;

        // Walk the unsorted positions at the head of the list, reversing
        // their links so they can be sorted oldest first.
        let mut candidates = compares;
        let mut prev = NONE;
        let mut cand = self.head[h];
        while cand != NONE
            && cand as isize > low
            && self.chain[2 * (cand as usize & mask) + 1] == UNSORTED
            && candidates > 1
        {
            let slot = 2 * (cand as usize & mask);
            self.chain[slot + 1] = prev;
            prev = cand;
            cand = self.chain[slot];
            candidates -= 1;
        }
        if cand != NONE && cand as isize > low && self.chain[2 * (cand as usize & mask) + 1] == UNSORTED {
            // Too many to sort now: this one leaves the tree.
            let slot = 2 * (cand as usize & mask);
            self.chain[slot] = NONE;
            self.chain[slot + 1] = NONE;
        }
        let mut m = prev;
        while m != NONE {
            let newer = self.chain[2 * (m as usize & mask) + 1];
            self.tree_sort(d, m as usize, candidates, low);
            m = newer;
            candidates += 1;
        }

        // Search, adding `i` to the tree on the way down.
        let bt = &mut self.chain;
        let mut smaller = 2 * (i & mask);
        let mut larger = smaller + 1;
        let (mut common_smaller, mut common_larger) = (0usize, 0usize);
        let mut cand = self.head[h];
        self.head[h] = i as u32;
        self.next_insert = i + 1;
        let room = limit - i;
        let mut best = (0usize, 0u32);
        let end = (i + self.s.target).min(d.len());
        while compares > 0 && cand != NONE {
            let c = cand as usize;
            let next = 2 * (c & mask);
            let mut len = common_smaller.min(common_larger);
            len += common(d, c + len, i + len, end);
            let offset = (i - c) as u32;
            if i + len == end {
                // Long enough: measure it in full, and take its place in the tree.
                let full = (len + common(d, c + len, i + len, limit.max(i + len))).min(room);
                if full > best.0 || (full == best.0 && offset < best.1) {
                    best = (full, offset);
                }
                if c as isize > low {
                    bt[smaller] = bt[next];
                    bt[larger] = bt[next + 1];
                    smaller = DROP;
                    larger = DROP;
                }
                break;
            }
            let usable = len.min(room);
            if usable > best.0 || (usable == best.0 && offset < best.1) {
                best = (usable, offset);
            }
            if d[c + len] < d[i + len] {
                bt[smaller] = cand;
                common_smaller = len;
                if c as isize <= low {
                    smaller = DROP;
                    break;
                }
                smaller = next + 1;
                cand = bt[smaller];
            } else {
                bt[larger] = cand;
                common_larger = len;
                if c as isize <= low {
                    larger = DROP;
                    break;
                }
                larger = next;
                cand = bt[larger];
            }
            compares -= 1;
        }
        if smaller != DROP {
            bt[smaller] = NONE;
        }
        if larger != DROP {
            bt[larger] = NONE;
        }
        // Lengths in a tree are partly inferred from its order, which is only
        // approximate past `target` bytes: measure the chosen match itself,
        // so a wrong guess can cost compression but never correctness.
        if best.0 == 0 {
            return (0, 0);
        }
        let len = common(d, i - best.1 as usize, i, limit);
        if len < self.s.min_match {
            (0, 0)
        } else {
            (len, best.1)
        }
    }
}

/// Split `d[start..end]` into literals and sequences (greedy or lazy
/// matching, after zstd's `ZSTD_compressBlock_lazy_generic`).
fn parse(d: &[u8], start: usize, end: usize, m: &mut Matcher, p: &mut Parser, lits: &mut Vec<u8>, seqs: &mut Vec<Seq>) {
    let mut anchor = start;
    let mut ip = start;
    // Keep the last bytes as literals: matches need room to be checked.
    let ilimit = end.saturating_sub(8).max(start);
    let rep_len = |i: usize, off: u32| -> usize {
        let off = off as usize;
        if off == 0 || off > i || i + 4 > end || read32(d, i) != read32(d, i - off) {
            return 0;
        }
        common(d, i - off, i, end)
    };
    // Offsets are compared by their coded cost: `of_base` is 1 for the
    // most recent repeat offset, `offset + 3` otherwise.
    let cost = |of_base: u32| highbit(of_base) as i64;
    let depth = m.s.kind;
    while ip < ilimit {
        let (mut len, mut of_base, mut pos) = (0usize, 0u32, ip);
        let r = rep_len(ip + 1, p.reps[0]);
        if r >= 4 {
            (len, of_base, pos) = (r, 1, ip + 1);
        }
        let (l, o) = m.find(d, ip, end);
        if l > len {
            (len, of_base, pos) = (l, o + 3, ip);
        }
        if len < 4 {
            // Skip faster through data that does not compress.
            ip += ((ip - anchor) >> 8) + 1;
            continue;
        }
        // Lazy evaluation: is a match one or two bytes later better?
        if depth >= 1 {
            let mut cur = pos;
            'lazy: while cur < ilimit {
                cur += 1;
                if cur >= ilimit {
                    break;
                }
                let r = rep_len(cur, p.reps[0]);
                if r >= 4 && (r as i64) * 3 > (len as i64) * 3 - cost(of_base) + 1 {
                    (len, of_base, pos) = (r, 1, cur);
                }
                let (l, o) = m.find(d, cur, end);
                if l >= 4 && (l as i64) * 4 - cost(o + 3) > (len as i64) * 4 - cost(of_base) + 4 {
                    (len, of_base, pos) = (l, o + 3, cur);
                    continue 'lazy;
                }
                if depth >= 2 && cur + 1 < ilimit {
                    cur += 1;
                    let r = rep_len(cur, p.reps[0]);
                    if r >= 4 && (r as i64) * 4 > (len as i64) * 4 - cost(of_base) + 1 {
                        (len, of_base, pos) = (r, 1, cur);
                    }
                    let (l, o) = m.find(d, cur, end);
                    if l >= 4 && (l as i64) * 4 - cost(o + 3) > (len as i64) * 4 - cost(of_base) + 7 {
                        (len, of_base, pos) = (l, o + 3, cur);
                        continue 'lazy;
                    }
                }
                break;
            }
        }
        let offset = if of_base == 1 { p.reps[0] } else { of_base - 3 };
        // Extend backwards over equal bytes (not for the repeat offset,
        // whose position was chosen exactly).
        if of_base != 1 {
            let off = offset as usize;
            while pos > anchor && pos > off && d[pos - 1] == d[pos - 1 - off] {
                pos -= 1;
                len += 1;
            }
        }
        let lit_len = (pos - anchor) as u32;
        lits.extend_from_slice(&d[anchor..pos]);
        let of_value = p.store(lit_len, offset);
        seqs.push(Seq { lit_len, match_len: len as u32, of_value });
        ip = pos + len;
        anchor = ip;
        // Immediate repeats of the second offset, with no literals between.
        while ip < ilimit {
            let r = rep_len(ip, p.reps[1]);
            if r < 4 {
                break;
            }
            let o = p.reps[1];
            let v = p.store(0, o);
            seqs.push(Seq { lit_len: 0, match_len: r as u32, of_value: v });
            ip += r;
            anchor = ip;
        }
    }
    lits.extend_from_slice(&d[anchor..end]);
}

/// Compress `data` into one zstd frame.
pub fn compress(data: &[u8], params: &Params) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 3 + 32);
    out.extend_from_slice(&MAGIC.to_le_bytes());
    // Single segment with the content size: the window is the content.
    let n = data.len() as u64;
    let (flag, fcs): (u8, Vec<u8>) = if n < 256 {
        (0, vec![n as u8])
    } else if n < 65536 + 256 {
        (1, ((n - 256) as u16).to_le_bytes().to_vec())
    } else if n <= u32::MAX as u64 {
        (2, (n as u32).to_le_bytes().to_vec())
    } else {
        (3, n.to_le_bytes().to_vec())
    };
    out.push(flag << 6 | 0x20);
    out.extend_from_slice(&fcs);
    if data.is_empty() {
        out.extend_from_slice(&[1, 0, 0]); // last, raw, size 0
        return out;
    }
    let mut m = Matcher::new(params.level, data);
    let mut p = Parser { reps: [1, 4, 8] };
    let mut rep = Repeat::default();
    let mut start = 0;
    let mut lits = Vec::with_capacity(BLOCK_MAX);
    let mut seqs = Vec::with_capacity(BLOCK_MAX / 4);
    while start < data.len() {
        let end = (start + BLOCK_MAX).min(data.len());
        let last = (end == data.len()) as u32;
        let block = &data[start..end];
        if block.iter().all(|&b| b == block[0]) {
            let h = last | 1 << 1 | ((block.len() as u32) << 3);
            out.extend_from_slice(&h.to_le_bytes()[..3]);
            out.push(block[0]);
            start = end;
            continue;
        }
        lits.clear();
        seqs.clear();
        let saved_reps = p.reps;
        parse(data, start, end, &mut m, &mut p, &mut lits, &mut seqs);
        match encode_block_body(&lits, &seqs, &mut rep, block.len()) {
            Some(body) => {
                let h = last | 2 << 1 | ((body.len() as u32) << 3);
                out.extend_from_slice(&h.to_le_bytes()[..3]);
                out.extend_from_slice(&body);
            }
            None => {
                // Stored raw: the decoder's repeat offsets do not change.
                p.reps = saved_reps;
                rep = Repeat::default();
                let h = last | ((block.len() as u32) << 3);
                out.extend_from_slice(&h.to_le_bytes()[..3]);
                out.extend_from_slice(block);
            }
        }
        start = end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(data: &[u8], level: i32) -> usize {
        let z = compress(data, &Params::level(level));
        let d = super::super::decompress(&z, data.len()).unwrap_or_else(|e| panic!("level {level}: {e}"));
        assert!(d == data, "level {level} len {}", data.len());
        z.len()
    }

    #[test]
    fn roundtrips() {
        let mut r = crate::testrand::Rng::new(11);
        let words = ["the ", "lode ", "archive ", "zstd ", "block ", "of ", "and ", "data\n", "recovery ", "chunk "];
        let mut text = Vec::new();
        while text.len() < 600_000 {
            text.extend_from_slice(words[r.below(words.len() as u64) as usize].as_bytes());
        }
        let noise: Vec<u8> = (0..150_000).map(|_| r.u64() as u8).collect();
        let mut mixed = text[..200_000].to_vec();
        mixed.extend_from_slice(&noise[..50_000]);
        mixed.extend_from_slice(&[0u8; 200_000]);
        mixed.extend_from_slice(&text[..100_000]);
        let samples: Vec<u8> = (0..200_000u32).flat_map(|i| (i * 3 + (i % 7)).to_le_bytes()).collect();
        for data in [&b""[..], b"a", b"abcabcabcabcabcabcabcabc", &text, &noise, &mixed, &samples] {
            for level in [1, 2, 3, 5, 9, 12, 19] {
                roundtrip(data, level);
            }
        }
        // Every literal byte value (forces FSE-compressed Huffman weights).
        let all: Vec<u8> = (0..300_000u32)
            .map(|i| (i.wrapping_mul(2654435761u32) >> 13) as u8 & if i % 3 == 0 { 0xFF } else { 0x3F })
            .collect();
        roundtrip(&all, 12);
    }

    /// The tree match finder (level 12 and up) on what strains it: matches
    /// longer than its cutoff, near-copies, data past the tree's reach (so
    /// old positions are compared but not descended into), and few-symbol
    /// data, which goes to the hash chain.
    #[test]
    fn tree_roundtrips() {
        let mut r = crate::testrand::Rng::new(12);
        let unit: Vec<u8> = (0..300_000).map(|_| r.u64() as u8).collect();
        let mut copies = unit.clone();
        copies.extend_from_slice(&unit);
        copies.extend_from_slice(&unit[..123_457]);
        let mut noisy: Vec<u8> = unit[..1000].iter().cycle().take(3_000_000).copied().collect();
        for _ in 0..30_000 {
            let i = r.below(noisy.len() as u64) as usize;
            noisy[i] = r.u64() as u8;
        }
        let dna: Vec<u8> = (0..500_000).map(|_| b"ACGT"[r.below(4) as usize]).collect();
        assert!(few_symbols(&dna) && !few_symbols(&unit) && !few_symbols(&noisy));
        let mut text = Vec::new();
        let words: Vec<Vec<u8>> =
            (0..3000).map(|_| (0..3 + r.below(7)).map(|_| b'a' + r.below(16) as u8).collect()).collect();
        while text.len() < 2_500_000 {
            text.extend_from_slice(&words[r.below(words.len() as u64) as usize]);
            text.push(if r.below(12) == 0 { b'\n' } else { b' ' });
        }
        for data in [&copies, &noisy, &dna, &text, &vec![7u8; 400_000]] {
            for level in [12, 13, 19] {
                roundtrip(data, level);
            }
        }
        // Long copies cost next to nothing.
        assert!(roundtrip(&copies, 12) < unit.len() + 1000);
    }
}
