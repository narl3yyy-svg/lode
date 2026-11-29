//! Compression codecs and per-block codec selection.
//!
//! Every data block is compressed independently with one *codec* after an
//! optional reversible *filter*. Which pair is used is decided per block from
//! the block's data class (see [`crate::classify`]), the user's [`Mode`], and
//! **trial compression** on samples of the block, so data is always routed to
//! whatever works best for it rather than one algorithm for everything.

pub mod cm;
pub mod filter;

use crate::classify::Class;
use crate::error::{Error, Result};
pub use filter::Filter;

/// Largest uncompressed block a reader accepts (DoS guard).
pub const MAX_BLOCK_RAW: usize = 256 * 1024 * 1024;

/// User-selected speed/size trade-off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// zstd at a low level: near disk speed.
    Fast,
    /// Strong zstd with long-distance matching. The default.
    #[default]
    Balanced,
    /// Highest ratio: strongest zstd, and context mixing where it wins.
    /// Decompression of context-mixed blocks is slow.
    Smallest,
}

impl Mode {
    fn zstd_level(self) -> i32 {
        match self {
            Mode::Fast => 3,
            Mode::Balanced => 12,
            Mode::Smallest => 19,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Mode::Fast => "fast",
            Mode::Balanced => "balanced",
            Mode::Smallest => "smallest",
        }
    }
}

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
            2 if cm::valid_table_bits(param) => Ok(Codec::Lcm { table_bits: param }),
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

/// Settings that influence codec choice.
#[derive(Debug, Clone, Copy, Default)]
pub struct CodecSettings {
    pub mode: Mode,
    /// Explicit zstd level (1..=22) overriding the mode's default.
    pub zstd_level: Option<i32>,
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
    use zstd::zstd_safe::CParameter;
    let mut c = zstd::bulk::Compressor::new(level)?;
    c.set_parameter(CParameter::ChecksumFlag(false))?;
    c.set_parameter(CParameter::ContentSizeFlag(true))?;
    if data.len() > (4 << 20) && level >= 9 {
        let wlog = (usize::BITS - (data.len() - 1).leading_zeros()).clamp(20, 27);
        c.set_parameter(CParameter::WindowLog(wlog))?;
        c.set_parameter(CParameter::EnableLongDistanceMatching(true))?;
    }
    Ok(c.compress(data)?)
}

fn zstd_decompress(data: &[u8], raw_len: usize) -> Result<Vec<u8>> {
    use zstd::zstd_safe::DParameter;
    let mut d = zstd::bulk::Decompressor::new()?;
    d.set_parameter(DParameter::WindowLogMax(27))?;
    let out = d.decompress(data, raw_len).map_err(|e| Error::corrupt(format!("zstd: {e}")))?;
    Ok(out)
}

/// Decode a whole zstd stream (one or more frames, skippable frames
/// allowed), refusing to produce more than `limit` bytes.
pub fn zstd_decode_frames(data: &[u8], limit: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut out = Vec::new();
    zstd::stream::read::Decoder::new(data)?
        .take(limit as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| Error::corrupt(format!("zstd: {e}")))?;
    if out.len() > limit {
        return Err(Error::corrupt("zstd: output larger than allowed"));
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Block encode / decode

fn apply_filter(raw: &[u8], lens: &[u32], filter: Filter) -> Vec<u8> {
    let mut buf = raw.to_vec();
    if filter != Filter::None {
        let mut off = 0usize;
        for &l in lens {
            let end = off + l as usize;
            filter.encode(&mut buf[off..end]);
            off = end;
        }
    }
    buf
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
fn choose_filter(parts: &[&[u8]], class: Class, mode: Mode) -> Filter {
    let mut candidates = vec![Filter::None];
    match class {
        Class::ExecX86 => candidates.push(Filter::X86),
        Class::ExecArm64 => candidates.push(Filter::Arm64),
        Class::Binary if mode != Mode::Fast => {
            candidates.extend([Filter::Delta(1), Filter::Delta(2), Filter::Delta(4)])
        }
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
pub fn encode_block(raw: &[u8], lens: &[u32], class: Class, cfg: CodecSettings) -> Result<Encoded> {
    debug_assert_eq!(lens.iter().map(|&l| l as usize).sum::<usize>(), raw.len());
    if raw.is_empty() {
        return Ok(Encoded { codec: Codec::Store, filter: Filter::None, data: Vec::new() });
    }
    let mode = cfg.mode;
    let level = cfg.zstd_level.unwrap_or(mode.zstd_level()).clamp(1, 22);
    let parts = sample(raw);
    let sample_len: usize = parts.iter().map(|p| p.len()).sum();

    // Already-compressed data (photos, video, game packs, archives): probe
    // once. If even a fast pass cannot save 0.5 % it is stored as is; if it
    // saves only a little, a cheap fast level gets that last bit without
    // spending the time a strong level would waste on it.
    let probe = sampled_size(&parts, Filter::None, zsize(1));
    let ratio = probe as f64 / sample_len.max(1) as f64;
    if ratio > 0.995 {
        return Ok(Encoded { codec: Codec::Store, filter: Filter::None, data: raw.to_vec() });
    }
    if ratio > 0.97 {
        let data = zstd_compress(raw, level.min(3))?;
        if data.len() < raw.len() {
            return Ok(Encoded { codec: Codec::Zstd { level: level.min(3) }, filter: Filter::None, data });
        }
        return Ok(Encoded { codec: Codec::Store, filter: Filter::None, data: raw.to_vec() });
    }

    let filter = choose_filter(&parts, class, mode);
    let filtered = apply_filter(raw, lens, filter);
    let mut codec = Codec::Zstd { level };
    // Smallest mode: an exact trial, not an estimate. Context mixing needs
    // more data than a sample to warm up, so the whole block is compressed
    // both ways (concurrently) and the smaller result wins.
    let (mut data, lcm) = if mode == Mode::Smallest && class != Class::Compressed {
        let table_bits = cm::table_bits_for(raw.len());
        let (z, c) = crate::par::join(|| zstd_compress(&filtered, level), || cm::compress(&filtered, table_bits));
        (z?, Some((table_bits, c)))
    } else {
        (zstd_compress(&filtered, level)?, None)
    };
    if let Some((table_bits, c)) = lcm {
        if c.len() < data.len() {
            codec = Codec::Lcm { table_bits };
            data = c;
        }
    }
    if data.len() >= raw.len() {
        return Ok(Encoded { codec: Codec::Store, filter: Filter::None, data: raw.to_vec() });
    }
    Ok(Encoded { codec, filter, data })
}

/// Decode a block back to its raw (unfiltered) bytes.
pub fn decode_block(codec: Codec, filter: Filter, data: &[u8], raw_len: usize, lens: &[u32]) -> Result<Vec<u8>> {
    if raw_len > MAX_BLOCK_RAW {
        return Err(Error::corrupt(format!("block too large ({raw_len} bytes)")));
    }
    let mut out = match codec {
        Codec::Store => data.to_vec(),
        Codec::Zstd { .. } => zstd_decompress(data, raw_len)?,
        Codec::Lcm { table_bits } => cm::decompress(data, raw_len, table_bits)?,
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

    fn check(raw: &[u8], lens: &[u32], class: Class, mode: Mode) -> Encoded {
        let e = encode_block(raw, lens, class, CodecSettings { mode, zstd_level: None }).unwrap();
        let d = decode_block(e.codec, e.filter, &e.data, raw.len(), lens).unwrap();
        assert_eq!(d, raw);
        e
    }

    #[test]
    fn all_modes_roundtrip() {
        let t = text(600_000);
        let lens = [100_000u32, 200_000, 300_000];
        for mode in [Mode::Fast, Mode::Balanced, Mode::Smallest] {
            for class in [Class::Text, Class::Binary, Class::ExecX86, Class::ExecArm64] {
                let e = check(&t, &lens, class, mode);
                assert!(e.data.len() < t.len() / 4);
            }
        }
    }

    #[test]
    fn smallest_uses_cm_for_text() {
        let t = text(400_000);
        let e = check(&t, &[400_000], Class::Text, Mode::Smallest);
        assert!(matches!(e.codec, Codec::Lcm { .. }), "{:?}", e.codec);
    }

    #[test]
    fn noise_is_stored() {
        let n = noise(300_000);
        let e = check(&n, &[300_000], Class::Binary, Mode::Balanced);
        assert_eq!(e.codec, Codec::Store);
    }

    #[test]
    fn decode_rejects_bad_sizes() {
        assert!(decode_block(Codec::Store, Filter::None, b"abc", 4, &[4]).is_err());
        assert!(decode_block(Codec::Store, Filter::X86, b"abcd", 4, &[5]).is_err());
        assert!(decode_block(Codec::Store, Filter::None, b"", MAX_BLOCK_RAW + 1, &[]).is_err());
    }
}
