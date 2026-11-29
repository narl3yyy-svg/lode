//! Finite State Entropy tables (RFC 8878, section 4.1): reading normalized
//! counts, building decoding tables, and the default distributions.

use super::decode::BackBits;
use crate::error::{Error, Result};

fn corrupt(what: &str) -> Error {
    Error::corrupt(format!("zstd: {what}"))
}

/// Default distributions (RFC 8878, 3.1.1.3.2.2).
pub const LL_DEFAULT: [i16; 36] =
    [4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1];
pub const ML_DEFAULT: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
pub const OF_DEFAULT: [i16; 29] =
    [1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1];

#[derive(Clone, Copy, Default)]
pub struct Entry {
    pub symbol: u8,
    pub nb_bits: u8,
    pub base: u16,
}

impl Entry {
    /// The next state after emitting this entry's symbol.
    #[inline(always)]
    pub fn next(&self, bits: &mut BackBits<'_>) -> usize {
        self.base as usize + bits.read(self.nb_bits as u32) as usize
    }
}

#[derive(Clone)]
pub struct FseTable {
    pub log: u32,
    pub entries: Vec<Entry>,
}

impl FseTable {
    /// A table that always yields `symbol` and reads no bits.
    pub fn rle(symbol: u8) -> Self {
        Self { log: 0, entries: vec![Entry { symbol, nb_bits: 0, base: 0 }] }
    }

    /// Build the decoding table from normalized counts (-1 = "less than 1").
    pub fn build(norm: &[i16], log: u32) -> Result<Self> {
        let size = 1usize << log;
        let mut sum = 0i32;
        for &c in norm {
            sum += if c == -1 { 1 } else { c as i32 };
        }
        if sum != size as i32 || norm.len() > 256 {
            return Err(corrupt("normalized counts do not add up"));
        }
        let mut entries = vec![Entry::default(); size];
        let mut next = vec![0u32; norm.len()];
        let mut high = size - 1;
        for (s, &c) in norm.iter().enumerate() {
            if c == -1 {
                entries[high].symbol = s as u8;
                high = high.wrapping_sub(1);
                next[s] = 1;
            } else {
                next[s] = c as u32;
            }
        }
        let step = (size >> 1) + (size >> 3) + 3;
        let mask = size - 1;
        let mut pos = 0usize;
        for (s, &c) in norm.iter().enumerate() {
            for _ in 0..c.max(0) {
                entries[pos].symbol = s as u8;
                loop {
                    pos = (pos + step) & mask;
                    if high == usize::MAX || pos <= high {
                        break;
                    }
                }
            }
        }
        if pos != 0 {
            return Err(corrupt("bad symbol spread"));
        }
        for e in entries.iter_mut() {
            let s = e.symbol as usize;
            let x = next[s];
            next[s] += 1;
            let nb = log - (31 - x.leading_zeros());
            e.nb_bits = nb as u8;
            e.base = ((x << nb) as usize - size) as u16;
        }
        Ok(Self { log, entries })
    }
}

/// Read a table description; returns the counts, the accuracy log and the
/// number of bytes used.
pub fn read_ncount(src: &[u8], max_symbol: usize) -> Result<(Vec<i16>, u32, usize)> {
    // Forward, least-significant-bit-first bit reader.
    let bit = |pos: usize| -> u32 { src.get(pos / 8).map_or(0, |b| ((b >> (pos % 8)) & 1) as u32) };
    let read = |pos: usize, n: u32| -> u32 { (0..n).fold(0u32, |v, i| v | bit(pos + i as usize) << i) };
    if src.is_empty() {
        return Err(corrupt("missing table description"));
    }
    let mut pos = 0usize;
    let log = read(pos, 4) + 5;
    pos += 4;
    if log > 15 {
        return Err(corrupt("table accuracy too high"));
    }
    let mut remaining = (1i32 << log) + 1;
    let mut threshold = 1i32 << log;
    let mut nb_bits = log + 1;
    let mut norm: Vec<i16> = Vec::new();
    let mut previous0 = false;
    while remaining > 1 && norm.len() <= max_symbol {
        if previous0 {
            loop {
                let r = read(pos, 2);
                pos += 2;
                norm.resize(norm.len() + r as usize, 0);
                if r != 3 {
                    break;
                }
            }
            if norm.len() > max_symbol {
                return Err(corrupt("too many symbols"));
            }
        }
        let max = (2 * threshold - 1) - remaining;
        let low = read(pos, nb_bits - 1) as i32;
        let mut count;
        if low < max {
            count = low;
            pos += nb_bits as usize - 1;
        } else {
            count = read(pos, nb_bits) as i32;
            if count >= threshold {
                count -= max;
            }
            pos += nb_bits as usize;
        }
        count -= 1;
        remaining -= count.abs();
        norm.push(count as i16);
        previous0 = count == 0;
        while remaining < threshold {
            nb_bits -= 1;
            threshold >>= 1;
        }
    }
    let used = pos.div_ceil(8);
    if remaining != 1 || used > src.len() || norm.len() > max_symbol + 1 {
        return Err(corrupt("bad table description"));
    }
    Ok((norm, log, used))
}
