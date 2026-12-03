//! Compression codecs and per-block codec selection.
//!
//! Every data block is compressed independently with one *codec* after an
//! optional reversible *filter*. Which pair is used is decided per block from
//! the block's data class (see [`crate::classify`]) and **trial compression**
//! on samples of the block, so data is always routed to whatever works best
//! for it rather than one algorithm for everything.
//!
//! Lode writes one compression setting: strong zstd ([`ZSTD_LEVEL`]) after
//! the best filter. Readers decode every codec of format v1, including LCM
//! context mixing, which earlier releases wrote in their "smallest" mode.

pub mod filter;
pub mod legacy;

use legacy::lcm;

use crate::classify::Class;
use crate::error::{Error, Result};
pub use filter::Filter;

/// Largest uncompressed block a reader accepts (DoS guard).
pub const MAX_BLOCK_RAW: usize = 256 * 1024 * 1024;

/// The zstd level of every compressed block Lode writes.
pub const ZSTD_LEVEL: i32 = 12;

/// Codec as stored in a data block body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    Store,
    Zstd { level: i32 },
    Lcm { table_bits: u32 },
}

impl Codec {
    pub fn id(self) -> (u8, u32) {
        match self {
            Codec::Store => (0, 0),
            Codec::Zstd { level } => (1, level as u32),
            Codec::Lcm { table_bits } => (2, table_bits),
        }
    }

    pub fn from_id(id: u8, param: u32) -> Result<Self> {
        match id {
            0 => Ok(Codec::Store),
            1 => Ok(Codec::Zstd { level: param as i32 }),
            2 if lcm::valid_table_bits(param) => Ok(Codec::Lcm { table_bits: param }),
            _ => Err(Error::corrupt(format!("unknown codec {id}/{param}"))),
        }
    }

    pub fn name(self) -> String {
        match self {
            Codec::Store => "store".into(),
            Codec::Zstd { level } => format!("zstd-{level}"),
            Codec::Lcm { .. } => "lcm".into(),
        }
    }
}

/// Result of encoding one block.
#[derive(Debug, Clone)]
pub struct Encoded {
    pub codec: Codec,
    pub filter: Filter,
    pub data: Vec<u8>,
}

// ---------------------------------------------------------------------------
// zstd

fn zstd_compress(data: &[u8], level: i32) -> Result<Vec<u8>> {
    Ok(crate::zstd::compress(data, &crate::zstd::Params::level(level)))
}

fn zstd_decompress(data: &[u8], raw_len: usize) -> Result<Vec<u8>> {
    crate::zstd::decompress(data, raw_len)
}

/// Decode a whole zstd stream (one or more frames, skippable frames
/// allowed), refusing to produce more than `limit` bytes.
pub fn zstd_decode_frames(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    crate::zstd::decompress(data, limit)
}

// ---------------------------------------------------------------------------
// Block encode / decode

/// The block with `filter` applied to each chunk; without a filter, the
/// block itself (no copy).
fn apply_filter<'a>(raw: &'a [u8], lens: &[u32], filter: Filter) -> std::borrow::Cow<'a, [u8]> {
    if filter == Filter::None {
        return std::borrow::Cow::Borrowed(raw);
    }
    let mut buf = raw.to_vec();
    let mut off = 0usize;
    for &l in lens {
        let end = off + l as usize;
        filter.encode(&mut buf[off..end]);
        off = end;
    }
    std::borrow::Cow::Owned(buf)
}

/// Sample up to four evenly spaced 64 KiB windows of the block.
fn sample(raw: &[u8]) -> Vec<&[u8]> {
    const W: usize = 64 * 1024;
    if raw.len() <= 4 * W {
        return vec![raw];
    }
    let step = (raw.len() - W) / 3;
    (0..4).map(|i| &raw[i * step..i * step + W]).collect()
}

fn sampled_size(parts: &[&[u8]], filter: Filter, f: impl Fn(&[u8]) -> usize) -> usize {
    parts
        .iter()
        .map(|p| {
            let mut b = p.to_vec();
            filter.encode(&mut b);
            f(&b)
        })
        .sum()
}

fn zsize(level: i32) -> impl Fn(&[u8]) -> usize {
    move |b: &[u8]| zstd_compress(b, level).map(|v| v.len()).unwrap_or(usize::MAX)
}

/// Pick a filter for the block by trial (cheap zstd level on samples).
fn choose_filter(parts: &[&[u8]], class: Class) -> Filter {
    let mut candidates = vec![Filter::None];
    match class {
        Class::ExecX86 => candidates.push(Filter::X86),
        Class::ExecArm64 => candidates.push(Filter::Arm64),
        Class::Binary => candidates.extend([Filter::Delta(1), Filter::Delta(2), Filter::Delta(4)]),
        _ => {}
    }
    if candidates.len() == 1 {
        return Filter::None;
    }
    let probe = zsize(3);
    let mut best = (usize::MAX, Filter::None);
    for f in candidates {
        let s = sampled_size(parts, f, &probe);
        // A filter has to earn its place: require a 2% gain over no filter.
        let s_adj = if f == Filter::None { s } else { s + s / 50 };
        if s_adj < best.0 {
            best = (s_adj, f);
        }
    }
    best.1
}

/// Encode a block. `lens` are the chunk lengths making up `raw`.
pub fn encode_block(raw: &[u8], lens: &[u32], class: Class) -> Result<Encoded> {
    Ok(encode_choice(raw, lens, class)?.unwrap_or_else(|| Encoded {
        codec: Codec::Store,
        filter: Filter::None,
        data: raw.to_vec(),
    }))
}

/// [`encode_block`] that takes the block by value: when it is stored as is
/// (already compressed data), the block itself becomes the output, without
/// a copy.
pub fn encode_block_owned(raw: Vec<u8>, lens: &[u32], class: Class) -> Result<Encoded> {
    Ok(match encode_choice(&raw, lens, class)? {
        Some(e) => e,
        None => Encoded { codec: Codec::Store, filter: Filter::None, data: raw },
    })
}

/// The encoding of a block, or `None` to store it as is.
fn encode_choice(raw: &[u8], lens: &[u32], class: Class) -> Result<Option<Encoded>> {
    debug_assert_eq!(lens.iter().map(|&l| l as usize).sum::<usize>(), raw.len());
    if raw.is_empty() {
        return Ok(None);
    }
    let level = ZSTD_LEVEL;
    let parts = sample(raw);
    let sample_len: usize = parts.iter().map(|p| p.len()).sum();

    // Already-compressed data (photos, video, game packs, archives): probe
    // once. If even a fast pass cannot save 0.5 % it is stored as is; if it
    // saves only a little, a cheap fast level gets that last bit without
    // spending the time a strong level would waste on it.
    let probe = sampled_size(&parts, Filter::None, zsize(1));
    let ratio = probe as f64 / sample_len.max(1) as f64;
    if ratio > 0.995 {
        return Ok(None);
    }
    if ratio > 0.97 {
        let data = zstd_compress(raw, level.min(3))?;
        if data.len() < raw.len() {
            return Ok(Some(Encoded { codec: Codec::Zstd { level: level.min(3) }, filter: Filter::None, data }));
        }
        return Ok(None);
    }

    let filter = choose_filter(&parts, class);
    let filtered = apply_filter(raw, lens, filter);
    let data = zstd_compress(&filtered, level)?;
    drop(filtered);
    if data.len() >= raw.len() {
        return Ok(None);
    }
    Ok(Some(Encoded { codec: Codec::Zstd { level }, filter, data }))
}

/// Decode a block back to its raw (unfiltered) bytes.
pub fn decode_block(codec: Codec, filter: Filter, data: &[u8], raw_len: usize, lens: &[u32]) -> Result<Vec<u8>> {
    match codec {
        Codec::Store => decode_block_owned(codec, filter, data.to_vec(), raw_len, lens),
        _ => decode_inner(codec, filter, data, None, raw_len, lens),
    }
}

/// [`decode_block`] that takes the stored data by value: a stored block
/// becomes the output itself, without a copy.
pub fn decode_block_owned(
    codec: Codec,
    filter: Filter,
    data: Vec<u8>,
    raw_len: usize,
    lens: &[u32],
) -> Result<Vec<u8>> {
    match codec {
        Codec::Store => decode_inner(codec, filter, &[], Some(data), raw_len, lens),
        _ => decode_inner(codec, filter, &data, None, raw_len, lens),
    }
}

fn decode_inner(
    codec: Codec,
    filter: Filter,
    data: &[u8],
    owned: Option<Vec<u8>>,
    raw_len: usize,
    lens: &[u32],
) -> Result<Vec<u8>> {
    if raw_len > MAX_BLOCK_RAW {
        return Err(Error::corrupt(format!("block too large ({raw_len} bytes)")));
    }
    let mut out = match (codec, owned) {
        (Codec::Store, Some(v)) => v,
        (Codec::Store, None) => data.to_vec(),
        (Codec::Zstd { .. }, _) => zstd_decompress(data, raw_len)?,
        (Codec::Lcm { table_bits }, _) => lcm::decompress(data, raw_len, table_bits)?,
    };
    if out.len() != raw_len {
        return Err(Error::corrupt(format!("block decoded to {} bytes, expected {raw_len}", out.len())));
    }
    if filter != Filter::None {
        let mut off = 0usize;
        for &l in lens {
            let end = off
                .checked_add(l as usize)
                .filter(|&e| e <= out.len())
                .ok_or_else(|| Error::corrupt("chunk table exceeds block"))?;
            filter.decode(&mut out[off..end]);
            off = end;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(n: usize) -> Vec<u8> {
        let mut v = Vec::new();
        let mut i = 0u64;
        while v.len() < n {
            v.extend_from_slice(format!("{i} lorem ipsum dolor sit amet {}\n", i * 31 % 97).as_bytes());
            i += 1;
        }
        v.truncate(n);
        v
    }

    fn noise(n: usize) -> Vec<u8> {
        let mut x = 0x1234_5678_9abc_def0u64;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    fn check(raw: &[u8], lens: &[u32], class: Class) -> Encoded {
        let e = encode_block(raw, lens, class).unwrap();
        let d = decode_block(e.codec, e.filter, &e.data, raw.len(), lens).unwrap();
        assert_eq!(d, raw);
        e
    }

    #[test]
    #[cfg_attr(miri, ignore = "megabytes of data; no unsafe code (zstd:: and codec::filter:: run under Miri)")]
    fn every_class_roundtrips() {
        let t = text(600_000);
        let lens = [100_000u32, 200_000, 300_000];
        for class in [Class::Text, Class::Binary, Class::ExecX86, Class::ExecArm64] {
            let e = check(&t, &lens, class);
            assert_eq!(e.codec, Codec::Zstd { level: ZSTD_LEVEL });
            assert!(e.data.len() < t.len() / 4);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "megabytes of data; no unsafe code (zstd:: and codec::filter:: run under Miri)")]
    fn lcm_blocks_still_decode() {
        let t = text(200_000);
        let tb = lcm::table_bits_for(t.len());
        let c = lcm::compress(&t, tb);
        assert_eq!(
            decode_block(Codec::Lcm { table_bits: tb }, Filter::None, &c, t.len(), &[t.len() as u32]).unwrap(),
            t
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "megabytes of data; no unsafe code (zstd:: and codec::filter:: run under Miri)")]
    fn noise_is_stored() {
        let n = noise(300_000);
        let e = check(&n, &[300_000], Class::Binary);
        assert_eq!(e.codec, Codec::Store);
    }

    #[test]
    fn decode_rejects_bad_sizes() {
        assert!(decode_block(Codec::Store, Filter::None, b"abc", 4, &[4]).is_err());
        assert!(decode_block(Codec::Store, Filter::X86, b"abcd", 4, &[5]).is_err());
        assert!(decode_block(Codec::Store, Filter::None, b"", MAX_BLOCK_RAW + 1, &[]).is_err());
    }
}
