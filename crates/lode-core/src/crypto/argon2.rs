//! Argon2id, version 0x13 (RFC 9106). The lanes are filled on separate
//! threads, synchronised at each of the four slices of a pass.

#![allow(clippy::needless_range_loop)]

use super::blake2b::{blake2b_long, Blake2b};
use crate::zeroize::Zeroize;

const BLOCK_WORDS: usize = 128; // 1 KiB blocks of 64-bit words
const SYNC_POINTS: u32 = 4;
const VERSION: u32 = 0x13;
const ARGON2ID: u32 = 2;

type Block = [u64; BLOCK_WORDS];

#[inline(always)]
fn fblamka(x: u64, y: u64) -> u64 {
    let m = (x as u32 as u64).wrapping_mul(y as u32 as u64);
    x.wrapping_add(y).wrapping_add(m.wrapping_mul(2))
}

#[inline(always)]
fn gb(v: &mut Block, a: usize, b: usize, c: usize, d: usize) {
    v[a] = fblamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = fblamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = fblamka(v[a], v[b]);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = fblamka(v[c], v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// The BLAKE2b round P on 16 words given by their indexes.
#[inline(always)]
fn p(v: &mut Block, i: [usize; 16]) {
    gb(v, i[0], i[4], i[8], i[12]);
    gb(v, i[1], i[5], i[9], i[13]);
    gb(v, i[2], i[6], i[10], i[14]);
    gb(v, i[3], i[7], i[11], i[15]);
    gb(v, i[0], i[5], i[10], i[15]);
    gb(v, i[1], i[6], i[11], i[12]);
    gb(v, i[2], i[7], i[8], i[13]);
    gb(v, i[3], i[4], i[9], i[14]);
}

/// Compression G: `next = G(prev, refb)`, XORed into `next` when `xor`.
fn fill_block(prev: &Block, refb: &Block, next: &mut Block, xor: bool) {
    let mut r = [0u64; BLOCK_WORDS];
    for i in 0..BLOCK_WORDS {
        r[i] = prev[i] ^ refb[i];
    }
    let mut q = r;
    // Rows: 8 groups of 16 consecutive words.
    for row in 0..8 {
        let b = 16 * row;
        p(&mut q, std::array::from_fn(|k| b + k));
    }
    // Columns: word pairs (2c, 2c+1) of every row.
    for col in 0..8 {
        let b = 2 * col;
        p(
            &mut q,
            [
                b,
                b + 1,
                b + 16,
                b + 17,
                b + 32,
                b + 33,
                b + 48,
                b + 49,
                b + 64,
                b + 65,
                b + 80,
                b + 81,
                b + 96,
                b + 97,
                b + 112,
                b + 113,
            ],
        );
    }
    for i in 0..BLOCK_WORDS {
        let v = q[i] ^ r[i];
        next[i] = if xor { next[i] ^ v } else { v };
    }
}

fn block_from_bytes(b: &[u8]) -> Block {
    let mut out = [0u64; BLOCK_WORDS];
    for (i, w) in out.iter_mut().enumerate() {
        *w = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().unwrap());
    }
    out
}

/// Shared block memory. Lanes write only their own segment of the current
/// slice and read only blocks finished before the slice started (or earlier
/// in their own segment), so concurrent access never overlaps.
struct Memory {
    ptr: *mut Block,
    len: usize,
}

// SAFETY: see the access discipline above; the threads are scoped.
unsafe impl Sync for Memory {}

impl Memory {
    /// # Safety
    /// No other thread may be writing block `i`.
    unsafe fn get(&self, i: usize) -> &Block {
        assert!(i < self.len);
        // SAFETY: `i` is in bounds (checked) of the live allocation, and the
        // caller guarantees no thread writes block `i` meanwhile.
        unsafe { &*self.ptr.add(i) }
    }

    /// # Safety
    /// Only the owning lane may write block `i`, and nobody may read it at
    /// the same time.
    #[allow(clippy::mut_from_ref)]
    unsafe fn get_mut(&self, i: usize) -> &mut Block {
        assert!(i < self.len);
        // SAFETY: `i` is in bounds (checked) of the live allocation, and the
        // caller guarantees this is the only access to block `i`.
        unsafe { &mut *self.ptr.add(i) }
    }
}

struct Params {
    lanes: u32,
    lane_len: u32,
    segment_len: u32,
    passes: u32,
    blocks: u32,
}

/// Generator of data-independent reference positions (the Argon2i part).
struct AddressGen {
    input: Block,
    addresses: Block,
}

impl AddressGen {
    fn new(pass: u32, lane: u32, slice: u32, p: &Params) -> Self {
        let mut input = [0u64; BLOCK_WORDS];
        input[0] = pass as u64;
        input[1] = lane as u64;
        input[2] = slice as u64;
        input[3] = p.blocks as u64;
        input[4] = p.passes as u64;
        input[5] = ARGON2ID as u64;
        Self { input, addresses: [0; BLOCK_WORDS] }
    }

    fn next_block(&mut self) {
        self.input[6] += 1;
        let zero = [0u64; BLOCK_WORDS];
        let mut tmp = [0u64; BLOCK_WORDS];
        fill_block(&zero, &self.input, &mut tmp, false);
        fill_block(&zero, &tmp, &mut self.addresses, false);
    }
}

#[allow(clippy::explicit_counter_loop)]
fn fill_segment(mem: &Memory, p: &Params, pass: u32, lane: u32, slice: u32) {
    let data_independent = pass == 0 && slice < SYNC_POINTS / 2;
    let mut gen = AddressGen::new(pass, lane, slice, p);
    let mut start = 0u32;
    if pass == 0 && slice == 0 {
        start = 2; // the first two blocks of a lane are set up front
        if data_independent {
            gen.next_block();
        }
    }
    let lane_base = lane * p.lane_len;
    let mut cur = lane_base + slice * p.segment_len + start;
    let mut prev = if cur % p.lane_len == 0 { cur + p.lane_len - 1 } else { cur - 1 };
    for i in start..p.segment_len {
        if cur % p.lane_len == 1 {
            prev = cur - 1;
        }
        let pseudo = if data_independent {
            if i % BLOCK_WORDS as u32 == 0 {
                gen.next_block();
            }
            gen.addresses[(i % BLOCK_WORDS as u32) as usize]
        } else {
            // SAFETY: `prev` was written earlier in this segment or before.
            unsafe { mem.get(prev as usize)[0] }
        };
        let j1 = pseudo as u32;
        let j2 = (pseudo >> 32) as u32;
        let ref_lane = if pass == 0 && slice == 0 { lane } else { j2 % p.lanes };
        let same_lane = ref_lane == lane;
        // The reference area (RFC 9106, 3.4.1.2).
        let area: u32 = if pass == 0 {
            if same_lane {
                slice * p.segment_len + i - 1
            } else {
                slice * p.segment_len - if i == 0 { 1 } else { 0 }
            }
        } else if same_lane {
            p.lane_len - p.segment_len + i - 1
        } else {
            p.lane_len - p.segment_len - if i == 0 { 1 } else { 0 }
        };
        let x = (j1 as u64 * j1 as u64) >> 32;
        let y = (area as u64 * x) >> 32;
        let rel = area as u64 - 1 - y;
        let start_pos: u64 =
            if pass != 0 && slice != SYNC_POINTS - 1 { ((slice + 1) * p.segment_len) as u64 } else { 0 };
        let ref_index = (start_pos + rel) % p.lane_len as u64;
        let ref_block = ref_lane as u64 * p.lane_len as u64 + ref_index;
        // SAFETY: the reference block lies outside the segments being
        // written concurrently (Argon2's design guarantees this), and `cur`
        // belongs to this lane's current segment.
        unsafe {
            let prev_b = *mem.get(prev as usize);
            let ref_b = *mem.get(ref_block as usize);
            fill_block(&prev_b, &ref_b, mem.get_mut(cur as usize), pass > 0);
        }
        prev = cur;
        cur += 1;
    }
}

/// Argon2id with `m_kib` KiB of memory, `t` passes and `lanes` lanes,
/// writing `out.len()` bytes (4 or more).
#[allow(clippy::too_many_arguments)]
pub fn argon2id(
    password: &[u8],
    salt: &[u8],
    secret: &[u8],
    ad: &[u8],
    m_kib: u32,
    t: u32,
    lanes: u32,
    out: &mut [u8],
) {
    assert!(lanes >= 1 && t >= 1 && out.len() >= 4 && m_kib >= 8 * lanes);
    let segment_len = m_kib / (lanes * SYNC_POINTS);
    let lane_len = segment_len * SYNC_POINTS;
    let blocks = lane_len * lanes;
    let params = Params { lanes, lane_len, segment_len, passes: t, blocks };

    // H0
    let mut h0 = [0u8; 72];
    {
        let mut h = Blake2b::new(64);
        for v in [lanes, out.len() as u32, m_kib, t, VERSION, ARGON2ID] {
            h.update(&v.to_le_bytes());
        }
        for part in [password, salt, secret, ad] {
            h.update(&(part.len() as u32).to_le_bytes());
            h.update(part);
        }
        h.finalize_into(&mut h0[..64]);
    }

    let mut memory: Vec<Block> = vec![[0u64; BLOCK_WORDS]; blocks as usize];
    let mut bytes = [0u8; 1024];
    for lane in 0..lanes {
        for k in 0..2u32 {
            h0[64..68].copy_from_slice(&k.to_le_bytes());
            h0[68..72].copy_from_slice(&lane.to_le_bytes());
            blake2b_long(&mut bytes, &[&h0]);
            memory[(lane * lane_len + k) as usize] = block_from_bytes(&bytes);
        }
    }
    h0.zeroize();
    bytes.zeroize();

    let mem = Memory { ptr: memory.as_mut_ptr(), len: memory.len() };
    for pass in 0..t {
        for slice in 0..SYNC_POINTS {
            if lanes == 1 {
                fill_segment(&mem, &params, pass, 0, slice);
            } else {
                let (mem, params) = (&mem, &params);
                std::thread::scope(|s| {
                    for lane in 1..lanes {
                        s.spawn(move || fill_segment(mem, params, pass, lane, slice));
                    }
                    fill_segment(mem, params, pass, 0, slice);
                });
            }
        }
    }

    // Final block: XOR of each lane's last block.
    let mut fin = memory[(lane_len - 1) as usize];
    for lane in 1..lanes {
        let last = &memory[(lane * lane_len + lane_len - 1) as usize];
        for (a, b) in fin.iter_mut().zip(last.iter()) {
            *a ^= b;
        }
    }
    let mut fin_bytes = [0u8; 1024];
    for (i, w) in fin.iter().enumerate() {
        fin_bytes[8 * i..8 * i + 8].copy_from_slice(&w.to_le_bytes());
    }
    blake2b_long(out, &[&fin_bytes]);
    fin_bytes.zeroize();
    for b in memory.iter_mut() {
        crate::zeroize::wipe(b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn rfc9106_argon2id() {
        // RFC 9106, section 5.3.
        let mut out = [0u8; 32];
        argon2id(&[1; 32], &[2; 16], &[3; 8], &[4; 12], 32, 3, 4, &mut out);
        assert_eq!(hex(&out), "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659");
    }
}
