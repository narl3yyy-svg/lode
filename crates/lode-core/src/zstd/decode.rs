//! Zstandard decompression (RFC 8878), written from the specification.
//!
//! Supports everything in the format except dictionaries (Lode never uses
//! them): raw, RLE and compressed blocks; raw, RLE, Huffman and repeated
//! literals; predefined, RLE, FSE and repeated sequence tables; repeat
//! offsets; several frames; skippable frames; content checksums.

use super::fse::{FseTable, LL_DEFAULT, ML_DEFAULT, OF_DEFAULT};
use super::huf::HufTable;
use super::xxhash::Xxh64;
use super::{BLOCK_MAX, LL_BASE, LL_BITS, MAGIC, ML_BASE, ML_BITS};
use crate::error::{Error, Result};

fn corrupt(what: &str) -> Error {
    Error::corrupt(format!("zstd: {what}"))
}

/// Reads a bit stream backwards from its end, as FSE and Huffman streams
/// are written. Bits past the beginning read as zeros; `finished` tells
/// whether exactly all bits were used.
pub(crate) struct BackBits<'a> {
    data: &'a [u8],
    /// Bits not yet read (may go negative when reading past the start).
    pos: isize,
}

impl<'a> BackBits<'a> {
    pub fn new(data: &'a [u8]) -> Result<Self> {
        let last = *data.last().ok_or_else(|| corrupt("empty bit stream"))?;
        if last == 0 {
            return Err(corrupt("bit stream without end marker"));
        }
        let pad = last.leading_zeros() as isize + 1;
        Ok(Self { data, pos: data.len() as isize * 8 - pad })
    }

    /// The next `n` (<= 56) bits as an integer.
    #[inline(always)]
    pub fn read(&mut self, n: u32) -> u64 {
        if n == 0 {
            return 0;
        }
        self.pos -= n as isize;
        self.peek_at(self.pos, n)
    }

    /// The next `n` bits, without consuming them.
    #[inline(always)]
    pub fn peek(&self, n: u32) -> u64 {
        self.peek_at(self.pos - n as isize, n)
    }

    #[inline(always)]
    pub fn skip(&mut self, n: u32) {
        self.pos -= n as isize;
    }

    #[inline(always)]
    fn peek_at(&self, start: isize, n: u32) -> u64 {
        let mask = (1u64 << n) - 1;
        if start >= 0 {
            let byte = (start >> 3) as usize;
            let shift = (start & 7) as u32;
            let word = if byte + 8 <= self.data.len() {
                u64::from_le_bytes(self.data[byte..byte + 8].try_into().unwrap())
            } else {
                let mut b = [0u8; 8];
                let avail = &self.data[byte.min(self.data.len())..];
                b[..avail.len().min(8)].copy_from_slice(&avail[..avail.len().min(8)]);
                u64::from_le_bytes(b)
            };
            (word >> shift) & mask
        } else {
            // Past the beginning: the missing low bits are zeros.
            let have = n as isize + start;
            if have <= 0 {
                return 0;
            }
            let word = self.peek_at(0, have as u32);
            (word << (-start) as u32) & mask
        }
    }

    pub fn finished(&self) -> bool {
        self.pos == 0
    }

    pub fn overflowed(&self) -> bool {
        self.pos < 0
    }
}

/// Forward reader over a byte slice.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(corrupt("truncated input"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn le(&mut self, n: usize) -> Result<u64> {
        let b = self.take(n)?;
        let mut v = 0u64;
        for (i, &x) in b.iter().enumerate() {
            v |= (x as u64) << (8 * i);
        }
        Ok(v)
    }
}

/// Tables kept between blocks of a frame for the "repeat" modes.
struct FrameState {
    huf: Option<HufTable>,
    ll: Option<FseTable>,
    of: Option<FseTable>,
    ml: Option<FseTable>,
    reps: [usize; 3],
}

/// Decompress all frames in `src`, producing at most `limit` bytes.
pub fn decompress(src: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut input = Bytes(src);
    if src.is_empty() {
        return Err(corrupt("empty input"));
    }
    while !input.0.is_empty() {
        let magic = input.le(4)? as u32;
        if magic & 0xFFFF_FFF0 == 0x184D_2A50 {
            let n = input.le(4)? as usize;
            input.take(n)?;
            continue;
        }
        if magic != MAGIC {
            return Err(corrupt("bad frame magic"));
        }
        decode_frame(&mut input, &mut out, limit)?;
    }
    Ok(out)
}

fn decode_frame(input: &mut Bytes<'_>, out: &mut Vec<u8>, limit: usize) -> Result<()> {
    let fhd = input.u8()?;
    let fcs_flag = fhd >> 6;
    let single_segment = fhd & 0x20 != 0;
    let checksum = fhd & 0x04 != 0;
    if fhd & 0x08 != 0 {
        return Err(corrupt("reserved frame header bit set"));
    }
    let dict_id_len = [0, 1, 2, 4][(fhd & 3) as usize];
    if !single_segment {
        // The window descriptor only bounds the decoder's memory; this
        // decoder keeps the whole output, which `limit` bounds instead.
        let wd = input.u8()?;
        if 10 + (wd >> 3) as u32 > 41 {
            return Err(corrupt("window too large"));
        }
    }
    if dict_id_len > 0 && input.le(dict_id_len)? != 0 {
        return Err(corrupt("dictionaries are not supported"));
    }
    let fcs = match fcs_flag {
        0 if single_segment => Some(input.le(1)?),
        0 => None,
        1 => Some(input.le(2)? + 256),
        2 => Some(input.le(4)?),
        _ => Some(input.le(8)?),
    };
    let start = out.len();
    if let Some(n) = fcs {
        if n as usize > limit.saturating_sub(start) {
            return Err(corrupt("content larger than allowed"));
        }
        out.reserve(n as usize);
    }
    let mut st = FrameState { huf: None, ll: None, of: None, ml: None, reps: [1, 4, 8] };
    loop {
        let h = input.le(3)? as u32;
        let last = h & 1 != 0;
        let btype = (h >> 1) & 3;
        let size = (h >> 3) as usize;
        match btype {
            0 => {
                if size > BLOCK_MAX {
                    return Err(corrupt("block too large"));
                }
                check_room(out, size, limit)?;
                out.extend_from_slice(input.take(size)?);
            }
            1 => {
                if size > BLOCK_MAX {
                    return Err(corrupt("block too large"));
                }
                let b = input.u8()?;
                check_room(out, size, limit)?;
                out.resize(out.len() + size, b);
            }
            2 => {
                if size > BLOCK_MAX {
                    return Err(corrupt("block too large"));
                }
                let data = input.take(size)?;
                let before = out.len();
                decode_block(data, out, start, &mut st, limit)?;
                if out.len() - before > BLOCK_MAX {
                    return Err(corrupt("block decodes to more than 128 KiB"));
                }
            }
            _ => return Err(corrupt("reserved block type")),
        }
        if last {
            break;
        }
    }
    if let Some(n) = fcs {
        if (out.len() - start) as u64 != n {
            return Err(corrupt("content size does not match the frame header"));
        }
    }
    if checksum {
        let want = input.le(4)? as u32;
        let mut h = Xxh64::new(0);
        h.update(&out[start..]);
        if h.digest() as u32 != want {
            return Err(corrupt("checksum mismatch"));
        }
    }
    Ok(())
}

fn check_room(out: &[u8], add: usize, limit: usize) -> Result<()> {
    if out.len().checked_add(add).is_none_or(|n| n > limit) {
        return Err(corrupt("output larger than allowed"));
    }
    Ok(())
}

fn decode_block(data: &[u8], out: &mut Vec<u8>, frame_start: usize, st: &mut FrameState, limit: usize) -> Result<()> {
    let mut lit_buf = Vec::new();
    let (literals, rest): (&[u8], &[u8]) = {
        let mut b = Bytes(data);
        let b0 = b.u8()?;
        let ltype = b0 & 3;
        let sf = (b0 >> 2) & 3;
        match ltype {
            0 | 1 => {
                let regen = match sf {
                    0 | 2 => (b0 >> 3) as usize,
                    1 => (b0 >> 4) as usize | (b.u8()? as usize) << 4,
                    _ => (b0 >> 4) as usize | (b.u8()? as usize) << 4 | (b.u8()? as usize) << 12,
                };
                if regen > BLOCK_MAX {
                    return Err(corrupt("too many literals"));
                }
                if ltype == 0 {
                    (b.take(regen)?, b.0)
                } else {
                    let v = b.u8()?;
                    lit_buf.resize(regen, v);
                    (&lit_buf[..], b.0)
                }
            }
            _ => {
                let (streams4, hlen, bits) = match sf {
                    0 => (false, 3, 10),
                    1 => (true, 3, 10),
                    2 => (true, 4, 14),
                    _ => (true, 5, 18),
                };
                let mut hv = b0 as u64;
                for (i, &x) in b.take(hlen - 1)?.iter().enumerate() {
                    hv |= (x as u64) << (8 * (i + 1));
                }
                let mask = (1u64 << bits) - 1;
                let regen = ((hv >> 4) & mask) as usize;
                let csize = ((hv >> (4 + bits)) & mask) as usize;
                if regen > BLOCK_MAX {
                    return Err(corrupt("too many literals"));
                }
                let mut comp = b.take(csize)?;
                if ltype == 2 {
                    let (table, used) = HufTable::read(comp)?;
                    comp = &comp[used..];
                    st.huf = Some(table);
                }
                let table = st.huf.as_ref().ok_or_else(|| corrupt("repeated Huffman table without a previous one"))?;
                lit_buf.resize(regen, 0);
                if streams4 {
                    table.decode4(comp, &mut lit_buf)?;
                } else {
                    table.decode1(comp, &mut lit_buf)?;
                }
                (&lit_buf[..], b.0)
            }
        }
    };

    // Sequences section.
    let mut b = Bytes(rest);
    let b0 = b.u8()? as usize;
    let nb_seq = match b0 {
        0 => 0,
        1..=127 => b0,
        128..=254 => ((b0 - 128) << 8) + b.u8()? as usize,
        _ => b.u8()? as usize + ((b.u8()? as usize) << 8) + 0x7F00,
    };
    if nb_seq == 0 {
        if !b.0.is_empty() {
            return Err(corrupt("data after an empty sequences section"));
        }
        check_room(out, literals.len(), limit)?;
        out.extend_from_slice(literals);
        return Ok(());
    }
    let modes = b.u8()?;
    if modes & 3 != 0 {
        return Err(corrupt("reserved sequence mode bits set"));
    }
    let ll = read_table(&mut b, modes >> 6, &mut st.ll, &LL_DEFAULT, 6, 9, 35)?;
    let of = read_table(&mut b, (modes >> 4) & 3, &mut st.of, &OF_DEFAULT, 5, 8, 31)?;
    let ml = read_table(&mut b, (modes >> 2) & 3, &mut st.ml, &ML_DEFAULT, 6, 9, 52)?;
    let mut bits = BackBits::new(b.0)?;
    let mut s_ll = bits.read(ll.log) as usize;
    let mut s_of = bits.read(of.log) as usize;
    let mut s_ml = bits.read(ml.log) as usize;

    let mut lit_pos = 0usize;
    let reps = &mut st.reps;
    for i in 0..nb_seq {
        let ofc = of.entries[s_of].symbol as u32;
        let mlc = ml.entries[s_ml].symbol as usize;
        let llc = ll.entries[s_ll].symbol as usize;
        if ofc > 31 {
            return Err(corrupt("offset code too large"));
        }
        let ofv = (1u64 << ofc) as usize + bits.read(ofc) as usize;
        let mlen = ML_BASE[mlc] as usize + bits.read(ML_BITS[mlc] as u32) as usize;
        let llen = LL_BASE[llc] as usize + bits.read(LL_BITS[llc] as u32) as usize;
        let offset = if ofv > 3 {
            let o = ofv - 3;
            reps[2] = reps[1];
            reps[1] = reps[0];
            reps[0] = o;
            o
        } else {
            let idx = ofv - 1 + (llen == 0) as usize;
            match idx {
                0 => reps[0],
                1 => {
                    reps.swap(0, 1);
                    reps[0]
                }
                2 => {
                    let o = reps[2];
                    reps[2] = reps[1];
                    reps[1] = reps[0];
                    reps[0] = o;
                    o
                }
                _ => {
                    let o = reps[0].wrapping_sub(1);
                    if o == 0 {
                        return Err(corrupt("zero offset"));
                    }
                    reps[2] = reps[1];
                    reps[1] = reps[0];
                    reps[0] = o;
                    o
                }
            }
        };
        if i + 1 < nb_seq {
            s_ll = ll.entries[s_ll].next(&mut bits);
            s_ml = ml.entries[s_ml].next(&mut bits);
            s_of = of.entries[s_of].next(&mut bits);
        }
        // Execute the sequence.
        if lit_pos + llen > literals.len() {
            return Err(corrupt("sequence uses more literals than there are"));
        }
        check_room(out, llen + mlen, limit)?;
        out.extend_from_slice(&literals[lit_pos..lit_pos + llen]);
        lit_pos += llen;
        let have = out.len() - frame_start;
        if offset == 0 || offset > have {
            return Err(corrupt("match offset beyond the start of the data"));
        }
        let from = out.len() - offset;
        if offset >= mlen {
            out.extend_from_within(from..from + mlen);
        } else {
            // Overlapping copy: repeat the last `offset` bytes.
            out.reserve(mlen);
            for k in 0..mlen {
                let c = out[from + k];
                out.push(c);
            }
        }
    }
    if !bits.finished() {
        return Err(corrupt("sequence bit stream not fully used"));
    }
    check_room(out, literals.len() - lit_pos, limit)?;
    out.extend_from_slice(&literals[lit_pos..]);
    Ok(())
}

/// Read or select one sequence-symbol decoding table.
fn read_table<'s>(
    b: &mut Bytes<'_>,
    mode: u8,
    prev: &'s mut Option<FseTable>,
    default: &[i16],
    default_log: u32,
    max_log: u32,
    max_symbol: usize,
) -> Result<&'s FseTable> {
    match mode {
        0 => *prev = Some(FseTable::build(default, default_log)?),
        1 => {
            let s = b.u8()?;
            if s as usize > max_symbol {
                return Err(corrupt("RLE symbol out of range"));
            }
            *prev = Some(FseTable::rle(s));
        }
        2 => {
            let (norm, log, used) = super::fse::read_ncount(b.0, max_symbol)?;
            if log > max_log {
                return Err(corrupt("table accuracy too high"));
            }
            b.take(used)?;
            *prev = Some(FseTable::build(&norm, log)?);
        }
        _ => {
            if prev.is_none() {
                return Err(corrupt("repeated table without a previous one"));
            }
        }
    }
    Ok(prev.as_ref().unwrap())
}
