//! Huffman-coded literals (RFC 8878, section 4.2): reading the tree
//! description and decoding one or four streams.

use super::decode::BackBits;
use super::fse::{read_ncount, FseTable};
use crate::error::{Error, Result};

fn corrupt(what: &str) -> Error {
    Error::corrupt(format!("zstd: {what}"))
}

pub const MAX_BITS: u32 = 11;

#[derive(Clone)]
pub struct HufTable {
    max_bits: u32,
    /// For every `max_bits`-bit prefix: (symbol, code length).
    table: Vec<(u8, u8)>,
}

impl HufTable {
    /// Read a Huffman tree description; returns the table and the bytes used.
    pub fn read(src: &[u8]) -> Result<(Self, usize)> {
        let h = *src.first().ok_or_else(|| corrupt("missing Huffman table"))? as usize;
        let mut weights: Vec<u8>;
        let used = if h < 128 { 1 + h } else { 1 + (h - 127).div_ceil(2) };
        if h < 128 {
            // FSE-compressed weights.
            let data = src.get(1..1 + h).ok_or_else(|| corrupt("truncated Huffman table"))?;
            let (norm, log, n) = read_ncount(data, 255)?;
            if log > 6 {
                return Err(corrupt("Huffman weight table accuracy too high"));
            }
            let table = FseTable::build(&norm, log)?;
            let mut bits = BackBits::new(&data[n..])?;
            let mut s1 = bits.read(log) as usize;
            let mut s2 = bits.read(log) as usize;
            weights = Vec::new();
            // Two interleaved states share the stream; decode until it runs out.
            loop {
                weights.push(table.entries[s1].symbol);
                s1 = table.entries[s1].next(&mut bits);
                if bits.overflowed() {
                    weights.push(table.entries[s2].symbol);
                    break;
                }
                weights.push(table.entries[s2].symbol);
                s2 = table.entries[s2].next(&mut bits);
                if bits.overflowed() {
                    weights.push(table.entries[s1].symbol);
                    break;
                }
                if weights.len() > 255 {
                    return Err(corrupt("too many Huffman weights"));
                }
            }
        } else {
            let n = h - 127;
            let bytes = src.get(1..1 + n.div_ceil(2)).ok_or_else(|| corrupt("truncated Huffman table"))?;
            weights = Vec::with_capacity(n);
            for i in 0..n {
                let b = bytes[i / 2];
                weights.push(if i % 2 == 0 { b >> 4 } else { b & 15 });
            }
        }
        if weights.len() > 255 {
            return Err(corrupt("too many Huffman weights"));
        }
        // The last symbol's weight is implied: it brings the total to a
        // power of two.
        let mut total = 0u32;
        for &w in &weights {
            if w > MAX_BITS as u8 {
                return Err(corrupt("Huffman weight too large"));
            }
            if w > 0 {
                total += 1 << (w - 1);
            }
        }
        if total == 0 {
            return Err(corrupt("empty Huffman table"));
        }
        let max_bits = 32 - total.leading_zeros();
        if max_bits > MAX_BITS {
            return Err(corrupt("Huffman codes too long"));
        }
        let rest = (1u32 << max_bits) - total;
        if !rest.is_power_of_two() {
            return Err(corrupt("Huffman weights do not form a tree"));
        }
        weights.push(rest.trailing_zeros() as u8 + 1);
        Ok((Self::from_weights(&weights, max_bits)?, used))
    }

    fn from_weights(weights: &[u8], max_bits: u32) -> Result<Self> {
        let size = 1usize << max_bits;
        // Start of each weight's range: the smallest weights (longest
        // codes) come first.
        let mut count = [0usize; 16];
        for &w in weights {
            count[w as usize] += 1;
        }
        let mut start = [0usize; 16];
        let mut cur = 0usize;
        for w in 1..=max_bits as usize {
            start[w] = cur;
            cur += count[w] << (w - 1);
        }
        if cur != size {
            return Err(corrupt("Huffman weights do not fill the table"));
        }
        let mut table = vec![(0u8, 0u8); size];
        for (s, &w) in weights.iter().enumerate() {
            if w == 0 {
                continue;
            }
            let len = 1usize << (w - 1);
            let nb = (max_bits + 1 - w as u32) as u8;
            for e in &mut table[start[w as usize]..start[w as usize] + len] {
                *e = (s as u8, nb);
            }
            start[w as usize] += len;
        }
        Ok(Self { max_bits, table })
    }

    fn decode_stream(&self, src: &[u8], out: &mut [u8]) -> Result<()> {
        let mut bits = BackBits::new(src)?;
        for o in out.iter_mut() {
            let (s, nb) = self.table[bits.peek(self.max_bits) as usize];
            bits.skip(nb as u32);
            *o = s;
        }
        if !bits.finished() {
            return Err(corrupt("Huffman stream not fully used"));
        }
        Ok(())
    }

    pub fn decode1(&self, src: &[u8], out: &mut [u8]) -> Result<()> {
        self.decode_stream(src, out)
    }

    pub fn decode4(&self, src: &[u8], out: &mut [u8]) -> Result<()> {
        if src.len() < 10 {
            return Err(corrupt("truncated Huffman streams"));
        }
        let s1 = u16::from_le_bytes([src[0], src[1]]) as usize;
        let s2 = u16::from_le_bytes([src[2], src[3]]) as usize;
        let s3 = u16::from_le_bytes([src[4], src[5]]) as usize;
        let data = &src[6..];
        if s1 + s2 + s3 > data.len() {
            return Err(corrupt("bad Huffman jump table"));
        }
        let seg = out.len().div_ceil(4);
        if seg * 3 > out.len() {
            return Err(corrupt("too few literals for four streams"));
        }
        let (o1, rest) = out.split_at_mut(seg);
        let (o2, rest) = rest.split_at_mut(seg);
        let (o3, o4) = rest.split_at_mut(seg);
        self.decode_stream(&data[..s1], o1)?;
        self.decode_stream(&data[s1..s1 + s2], o2)?;
        self.decode_stream(&data[s1 + s2..s1 + s2 + s3], o3)?;
        self.decode_stream(&data[s1 + s2 + s3..], o4)?;
        Ok(())
    }
}
