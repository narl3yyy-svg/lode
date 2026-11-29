//! Content-defined chunking.
//!
//! Lode splits file data into variable-size chunks whose boundaries depend on
//! the *content* rather than on byte offsets, so inserting or deleting bytes
//! only changes the chunks around the edit and every later boundary is found
//! again. Chunks are the unit of deduplication.
//!
//! The algorithm is a gear rolling hash (`h = (h << 1) + G[byte]`) with
//! FastCDC-style *normalised chunking*: before the target size a stricter mask
//! (more bits) is used, after it a looser one. This narrows the chunk size
//! distribution around the target, which improves dedup ratio and keeps index
//! overhead predictable. The mask tests the **top** bits of the hash, which
//! depend on the last 64 input bytes (the effective window).
//!
//! For encrypted archives the gear table is derived from the archive key, so
//! chunk boundaries (and therefore chunk sizes) do not leak information about
//! the plaintext to someone who can only see the encrypted archive.

use crate::error::{Error, Result};

/// Chunk-size parameters. `avg` must be a power of two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChunkParams {
    pub min: usize,
    pub avg: usize,
    pub max: usize,
}

impl ChunkParams {
    /// Smallest accepted target size.
    pub const MIN_AVG: usize = 16 * 1024;
    /// Largest accepted target size.
    pub const MAX_AVG: usize = 8 * 1024 * 1024;

    /// Build parameters from a target average size (min = avg/4, max = avg*4).
    pub fn with_avg(avg: usize) -> Result<Self> {
        if !avg.is_power_of_two() || !(Self::MIN_AVG..=Self::MAX_AVG).contains(&avg) {
            return Err(Error::InvalidArgument(format!(
                "chunk size must be a power of two between {} KiB and {} MiB",
                Self::MIN_AVG / 1024,
                Self::MAX_AVG / (1024 * 1024)
            )));
        }
        Ok(Self { min: avg / 4, avg, max: avg * 4 })
    }
}

impl Default for ChunkParams {
    fn default() -> Self {
        Self::with_avg(256 * 1024).expect("valid default")
    }
}

/// Gear table plus derived masks.
#[derive(Clone)]
pub struct Chunker {
    gear: Box<[u64; 256]>,
    params: ChunkParams,
    mask_strict: u64,
    mask_loose: u64,
}

impl std::fmt::Debug for Chunker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Chunker").field("params", &self.params).finish()
    }
}

impl Chunker {
    /// Create a chunker whose gear table is expanded from a 32-byte seed with
    /// the BLAKE3 extendable output function.
    pub fn new(seed: &[u8; 32], params: ChunkParams) -> Self {
        let mut bytes = [0u8; 256 * 8];
        crate::blake3::Hasher::new_keyed(seed).update(b"lode gear table").finalize_xof(&mut bytes);
        let mut gear = Box::new([0u64; 256]);
        for (i, g) in gear.iter_mut().enumerate() {
            let mut b = [0u8; 8];
            b.copy_from_slice(&bytes[i * 8..i * 8 + 8]);
            *g = u64::from_le_bytes(b);
        }
        let bits = params.avg.trailing_zeros();
        let top = |n: u32| -> u64 { !0u64 << (64 - n) };
        Self { gear, params, mask_strict: top(bits + 2), mask_loose: top(bits - 2) }
    }

    pub fn params(&self) -> ChunkParams {
        self.params
    }

    /// Return the length of the next chunk at the start of `data`.
    ///
    /// When more input may follow, the caller must pass at least `params.max`
    /// bytes so the cut is content defined. At end of input any length works.
    pub fn next_cut(&self, data: &[u8]) -> usize {
        let n = data.len();
        let p = &self.params;
        if n <= p.min {
            return n;
        }
        let end = n.min(p.max);
        let center = p.avg.min(end);
        let gear = &*self.gear;
        let mut h: u64 = 0;
        let mut i = p.min;
        while i < center {
            h = (h << 1).wrapping_add(gear[data[i] as usize]);
            if h & self.mask_strict == 0 {
                return i + 1;
            }
            i += 1;
        }
        while i < end {
            h = (h << 1).wrapping_add(gear[data[i] as usize]);
            if h & self.mask_loose == 0 {
                return i + 1;
            }
            i += 1;
        }
        end
    }

    /// Split a complete buffer into chunk lengths (helper for tests and for
    /// in-memory data).
    pub fn split_all(&self, mut data: &[u8]) -> Vec<usize> {
        let mut out = Vec::new();
        while !data.is_empty() {
            let n = self.next_cut(data);
            out.push(n);
            data = &data[n..];
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pseudo_random(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8
            })
            .collect()
    }

    #[test]
    fn sizes_within_bounds_and_cover_input() {
        let c = Chunker::new(&[7u8; 32], ChunkParams::with_avg(16 * 1024).unwrap());
        let data = pseudo_random(3 << 20, 42);
        let cuts = c.split_all(&data);
        assert_eq!(cuts.iter().sum::<usize>(), data.len());
        for &len in &cuts[..cuts.len() - 1] {
            assert!(len >= c.params.min && len <= c.params.max, "{len}");
        }
        let avg = data.len() / cuts.len();
        assert!(avg > 8 * 1024 && avg < 40 * 1024, "average {avg}");
    }

    #[test]
    fn boundaries_resynchronise_after_insert() {
        let c = Chunker::new(&[1u8; 32], ChunkParams::with_avg(16 * 1024).unwrap());
        let data = pseudo_random(2 << 20, 9);
        let mut edited = b"inserted a few bytes at the start".to_vec();
        edited.extend_from_slice(&data);

        let chunks = |d: &[u8]| -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            let mut rest = d;
            for n in c.split_all(d) {
                out.push(rest[..n].to_vec());
                rest = &rest[n..];
            }
            out
        };
        let a = chunks(&data);
        let b = chunks(&edited);
        let shared = b.iter().filter(|ch| a.contains(ch)).count();
        assert!(shared + 3 >= a.len(), "only {shared} of {} chunks shared", a.len());
    }

    #[test]
    fn keyed_tables_differ() {
        let p = ChunkParams::with_avg(16 * 1024).unwrap();
        let data = pseudo_random(1 << 20, 5);
        let a = Chunker::new(&[1u8; 32], p).split_all(&data);
        let b = Chunker::new(&[2u8; 32], p).split_all(&data);
        assert_ne!(a, b);
    }

    #[test]
    fn rejects_bad_params() {
        assert!(ChunkParams::with_avg(1000).is_err());
        assert!(ChunkParams::with_avg(1024).is_err());
        assert!(ChunkParams::with_avg(1 << 30).is_err());
    }
}
