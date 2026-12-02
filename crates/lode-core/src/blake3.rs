//! BLAKE3 (<https://github.com/BLAKE3-team/BLAKE3-specs>), written from the
//! specification: hashing, keyed hashing, key derivation and extendable
//! output. Large inputs are hashed on several threads; the result is the same
//! as hashing on one.

const OUT_LEN: usize = 32;
const KEY_LEN: usize = 32;
const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const KEYED_HASH: u32 = 1 << 4;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

const IV: [u32; 8] = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

/// The message word schedule of each of the 7 rounds (the permutation
/// applied 0..6 times), precomputed.
const SCHEDULE: [[usize; 16]; 7] = {
    let mut s = [[0usize; 16]; 7];
    let mut i = 0;
    while i < 16 {
        s[0][i] = i;
        i += 1;
    }
    let mut r = 1;
    while r < 7 {
        let mut i = 0;
        while i < 16 {
            s[r][i] = s[r - 1][MSG_PERMUTATION[i]];
            i += 1;
        }
        r += 1;
    }
    s
};

#[inline(always)]
fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

#[inline(always)]
fn compress(cv: &[u32; 8], block: &[u32; 16], counter: u64, block_len: u32, flags: u32) -> [u32; 16] {
    let mut v = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    for s in &SCHEDULE {
        g(&mut v, 0, 4, 8, 12, block[s[0]], block[s[1]]);
        g(&mut v, 1, 5, 9, 13, block[s[2]], block[s[3]]);
        g(&mut v, 2, 6, 10, 14, block[s[4]], block[s[5]]);
        g(&mut v, 3, 7, 11, 15, block[s[6]], block[s[7]]);
        g(&mut v, 0, 5, 10, 15, block[s[8]], block[s[9]]);
        g(&mut v, 1, 6, 11, 12, block[s[10]], block[s[11]]);
        g(&mut v, 2, 7, 8, 13, block[s[12]], block[s[13]]);
        g(&mut v, 3, 4, 9, 14, block[s[14]], block[s[15]]);
    }
    for i in 0..8 {
        v[i] ^= v[i + 8];
        v[i + 8] ^= cv[i];
    }
    v
}

fn first8(w: &[u32; 16]) -> [u32; 8] {
    [w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]
}

#[inline(always)]
fn words(bytes: &[u8]) -> [u32; 16] {
    let mut w = [0u32; 16];
    for (i, c) in bytes.chunks_exact(4).enumerate() {
        w[i] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    w
}

fn key_words(key: &[u8; KEY_LEN]) -> [u32; 8] {
    let mut w = [0u32; 8];
    for (i, c) in key.chunks_exact(4).enumerate() {
        w[i] = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
    }
    w
}

/// The input to a final compression, kept so the root can produce any
/// amount of output.
#[derive(Clone, Copy)]
struct Output {
    cv: [u32; 8],
    block: [u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
}

impl Output {
    fn chaining_value(&self) -> [u32; 8] {
        first8(&compress(&self.cv, &self.block, self.counter, self.block_len, self.flags))
    }

    fn root_bytes(&self, out: &mut [u8]) {
        for (n, part) in out.chunks_mut(2 * OUT_LEN).enumerate() {
            let w = compress(&self.cv, &self.block, n as u64, self.block_len, self.flags | ROOT);
            for (i, b) in part.iter_mut().enumerate() {
                *b = w[i / 4].to_le_bytes()[i % 4];
            }
        }
    }
}

fn parent_output(left: &[u32; 8], right: &[u32; 8], key: &[u32; 8], flags: u32) -> Output {
    let mut block = [0u32; 16];
    block[..8].copy_from_slice(left);
    block[8..].copy_from_slice(right);
    Output { cv: *key, block, counter: 0, block_len: BLOCK_LEN as u32, flags: PARENT | flags }
}

#[derive(Clone)]
struct ChunkState {
    cv: [u32; 8],
    counter: u64,
    block: [u8; BLOCK_LEN],
    block_len: usize,
    blocks_done: u8,
    flags: u32,
}

impl ChunkState {
    fn new(key: &[u32; 8], counter: u64, flags: u32) -> Self {
        Self { cv: *key, counter, block: [0; BLOCK_LEN], block_len: 0, blocks_done: 0, flags }
    }

    fn len(&self) -> usize {
        BLOCK_LEN * self.blocks_done as usize + self.block_len
    }

    fn start_flag(&self) -> u32 {
        if self.blocks_done == 0 {
            CHUNK_START
        } else {
            0
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            // Compress a full block only when more input follows: the last
            // block of a chunk is compressed by `output`.
            if self.block_len == BLOCK_LEN {
                let w = words(&self.block);
                self.cv =
                    first8(&compress(&self.cv, &w, self.counter, BLOCK_LEN as u32, self.flags | self.start_flag()));
                self.blocks_done += 1;
                self.block_len = 0;
            }
            // Whole blocks straight from the input.
            while self.block_len == 0 && input.len() > BLOCK_LEN {
                let w = words(&input[..BLOCK_LEN]);
                self.cv =
                    first8(&compress(&self.cv, &w, self.counter, BLOCK_LEN as u32, self.flags | self.start_flag()));
                self.blocks_done += 1;
                input = &input[BLOCK_LEN..];
            }
            let take = (BLOCK_LEN - self.block_len).min(input.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&input[..take]);
            self.block_len += take;
            input = &input[take..];
        }
    }

    fn output(&self) -> Output {
        let mut block = self.block;
        block[self.block_len..].fill(0);
        Output {
            cv: self.cv,
            block: words(&block),
            counter: self.counter,
            block_len: self.block_len as u32,
            flags: self.flags | self.start_flag() | CHUNK_END,
        }
    }
}

/// Chaining value of one whole 1024-byte chunk.
fn chunk_cv(chunk: &[u8], key: &[u32; 8], counter: u64, flags: u32) -> [u32; 8] {
    let mut cs = ChunkState::new(key, counter, flags);
    cs.update(chunk);
    cs.output().chaining_value()
}

/// Chaining values of consecutive whole chunks starting at `counter`.
fn chunk_cvs(input: &[u8], key: &[u32; 8], counter: u64, flags: u32, out: &mut Vec<[u32; 8]>) {
    let mut chunks = input.chunks_exact(CHUNK_LEN);
    let mut counter = counter;
    #[cfg(target_arch = "x86_64")]
    if avx2::available() {
        while chunks.len() >= 8 {
            let group: [&[u8]; 8] = std::array::from_fn(|_| chunks.next().unwrap());
            // SAFETY: AVX2 support was checked at run time.
            out.extend_from_slice(&unsafe { avx2::hash8_chunks(&group, key, counter, flags) });
            counter += 8;
        }
    }
    for c in chunks {
        out.push(chunk_cv(c, key, counter, flags));
        counter += 1;
    }
}

/// Reduce a power-of-two list of chaining values to their subtree's.
fn merge_cvs(mut cvs: Vec<[u32; 8]>, key: &[u32; 8], flags: u32) -> [u32; 8] {
    while cvs.len() > 1 {
        cvs = cvs.chunks_exact(2).map(|p| parent_output(&p[0], &p[1], key, flags).chaining_value()).collect();
    }
    cvs[0]
}

/// Chaining value of a subtree of whole chunks (a power-of-two number of
/// them), using several threads for large subtrees when `parallel`.
fn subtree_cv(input: &[u8], key: &[u32; 8], counter: u64, flags: u32, parallel: bool) -> [u32; 8] {
    debug_assert!(input.len() >= CHUNK_LEN && (input.len() / CHUNK_LEN).is_power_of_two());
    if input.len() == CHUNK_LEN {
        return chunk_cv(input, key, counter, flags);
    }
    // Leaves of at least 256 KiB, about four per thread.
    let threads = if parallel { crate::par::threads() } else { 1 };
    let mut leaf = input.len();
    while threads > 1 && leaf >= 512 * 1024 && input.len() / leaf < threads * 4 {
        leaf /= 2;
    }
    let leaves: Vec<(u64, &[u8])> =
        input.chunks(leaf).enumerate().map(|(i, c)| (counter + (i * leaf / CHUNK_LEN) as u64, c)).collect();
    let leaf_cv = |&(ctr, part): &(u64, &[u8])| {
        let mut cvs = Vec::with_capacity(part.len() / CHUNK_LEN);
        chunk_cvs(part, key, ctr, flags, &mut cvs);
        merge_cvs(cvs, key, flags)
    };
    let cvs = if leaves.len() > 1 { crate::par::map(&leaves, leaf_cv) } else { leaves.iter().map(leaf_cv).collect() };
    merge_cvs(cvs, key, flags)
}

#[cfg(target_arch = "x86_64")]
mod avx2 {
    //! Eight chunks at once, one per 32-bit lane of the AVX2 registers.

    use super::{BLOCK_LEN, CHUNK_END, CHUNK_LEN, CHUNK_START, IV, SCHEDULE};
    use std::arch::x86_64::*;

    pub fn available() -> bool {
        use std::sync::atomic::{AtomicU8, Ordering};
        static STATE: AtomicU8 = AtomicU8::new(0);
        match STATE.load(Ordering::Relaxed) {
            1 => true,
            2 => false,
            _ => {
                let yes = std::is_x86_feature_detected!("avx2");
                STATE.store(if yes { 1 } else { 2 }, Ordering::Relaxed);
                yes
            }
        }
    }

    #[inline(always)]
    unsafe fn add(a: __m256i, b: __m256i) -> __m256i {
        // SAFETY: the AVX2 intrinsics need only AVX2 support, which
        // `hash8_chunks` (the only caller) requires of its own caller.
        unsafe { _mm256_add_epi32(a, b) }
    }

    #[inline(always)]
    unsafe fn xor(a: __m256i, b: __m256i) -> __m256i {
        // SAFETY: the AVX2 intrinsics need only AVX2 support, which
        // `hash8_chunks` (the only caller) requires of its own caller.
        unsafe { _mm256_xor_si256(a, b) }
    }

    #[inline(always)]
    unsafe fn rot16(x: __m256i) -> __m256i {
        // SAFETY: the AVX2 intrinsics need only AVX2 support, which
        // `hash8_chunks` (the only caller) requires of its own caller.
        unsafe {
            let m = _mm256_set_epi8(
                13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2, 13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0,
                3, 2,
            );
            _mm256_shuffle_epi8(x, m)
        }
    }

    #[inline(always)]
    unsafe fn rot8(x: __m256i) -> __m256i {
        // SAFETY: the AVX2 intrinsics need only AVX2 support, which
        // `hash8_chunks` (the only caller) requires of its own caller.
        unsafe {
            let m = _mm256_set_epi8(
                12, 15, 14, 13, 8, 11, 10, 9, 4, 7, 6, 5, 0, 3, 2, 1, 12, 15, 14, 13, 8, 11, 10, 9, 4, 7, 6, 5, 0, 3,
                2, 1,
            );
            _mm256_shuffle_epi8(x, m)
        }
    }

    #[inline(always)]
    unsafe fn rot12(x: __m256i) -> __m256i {
        // SAFETY: the AVX2 intrinsics need only AVX2 support, which
        // `hash8_chunks` (the only caller) requires of its own caller.
        unsafe { _mm256_or_si256(_mm256_srli_epi32(x, 12), _mm256_slli_epi32(x, 20)) }
    }

    #[inline(always)]
    unsafe fn rot7(x: __m256i) -> __m256i {
        // SAFETY: the AVX2 intrinsics need only AVX2 support, which
        // `hash8_chunks` (the only caller) requires of its own caller.
        unsafe { _mm256_or_si256(_mm256_srli_epi32(x, 7), _mm256_slli_epi32(x, 25)) }
    }

    #[inline(always)]
    unsafe fn g(v: &mut [__m256i; 16], a: usize, b: usize, c: usize, d: usize, x: __m256i, y: __m256i) {
        // SAFETY: the AVX2 intrinsics need only AVX2 support, which
        // `hash8_chunks` (the only caller) requires of its own caller.
        unsafe {
            v[a] = add(add(v[a], v[b]), x);
            v[d] = rot16(xor(v[d], v[a]));
            v[c] = add(v[c], v[d]);
            v[b] = rot12(xor(v[b], v[c]));
            v[a] = add(add(v[a], v[b]), y);
            v[d] = rot8(xor(v[d], v[a]));
            v[c] = add(v[c], v[d]);
            v[b] = rot7(xor(v[b], v[c]));
        }
    }

    /// Transpose an 8x8 matrix of 32-bit words held in eight registers.
    #[inline(always)]
    unsafe fn transpose(r: &mut [__m256i; 8]) {
        // SAFETY: the AVX2 intrinsics need only AVX2 support, which
        // `hash8_chunks` (the only caller) requires of its own caller.
        unsafe {
            let t0 = _mm256_unpacklo_epi32(r[0], r[1]);
            let t1 = _mm256_unpackhi_epi32(r[0], r[1]);
            let t2 = _mm256_unpacklo_epi32(r[2], r[3]);
            let t3 = _mm256_unpackhi_epi32(r[2], r[3]);
            let t4 = _mm256_unpacklo_epi32(r[4], r[5]);
            let t5 = _mm256_unpackhi_epi32(r[4], r[5]);
            let t6 = _mm256_unpacklo_epi32(r[6], r[7]);
            let t7 = _mm256_unpackhi_epi32(r[6], r[7]);
            let u0 = _mm256_unpacklo_epi64(t0, t2);
            let u1 = _mm256_unpackhi_epi64(t0, t2);
            let u2 = _mm256_unpacklo_epi64(t1, t3);
            let u3 = _mm256_unpackhi_epi64(t1, t3);
            let u4 = _mm256_unpacklo_epi64(t4, t6);
            let u5 = _mm256_unpackhi_epi64(t4, t6);
            let u6 = _mm256_unpacklo_epi64(t5, t7);
            let u7 = _mm256_unpackhi_epi64(t5, t7);
            r[0] = _mm256_permute2x128_si256(u0, u4, 0x20);
            r[1] = _mm256_permute2x128_si256(u1, u5, 0x20);
            r[2] = _mm256_permute2x128_si256(u2, u6, 0x20);
            r[3] = _mm256_permute2x128_si256(u3, u7, 0x20);
            r[4] = _mm256_permute2x128_si256(u0, u4, 0x31);
            r[5] = _mm256_permute2x128_si256(u1, u5, 0x31);
            r[6] = _mm256_permute2x128_si256(u2, u6, 0x31);
            r[7] = _mm256_permute2x128_si256(u3, u7, 0x31);
        }
    }

    /// Chaining values of eight whole chunks with counters `counter..+8`.
    ///
    /// # Safety
    /// The CPU must support AVX2 (check with [`available`]).
    #[target_feature(enable = "avx2")]
    pub unsafe fn hash8_chunks(chunks: &[&[u8]; 8], key: &[u32; 8], counter: u64, flags: u32) -> [[u32; 8]; 8] {
        for c in chunks {
            assert_eq!(c.len(), CHUNK_LEN);
        }
        // SAFETY: AVX2 is available (this function's contract). Every load
        // reads 32 bytes at `off` or `off + 32` of a chunk of CHUNK_LEN bytes
        // (asserted above) with `off + 64 <= CHUNK_LEN`, or from an
        // `[i32; 8]`; the store writes 32 bytes into an `[u32; 8]`.
        unsafe {
            let mut h: [__m256i; 8] = std::array::from_fn(|i| _mm256_set1_epi32(key[i] as i32));
            let lo: [i32; 8] = std::array::from_fn(|j| (counter + j as u64) as u32 as i32);
            let hi: [i32; 8] = std::array::from_fn(|j| ((counter + j as u64) >> 32) as u32 as i32);
            let ctr_lo = _mm256_loadu_si256(lo.as_ptr().cast());
            let ctr_hi = _mm256_loadu_si256(hi.as_ptr().cast());
            let block_len = _mm256_set1_epi32(BLOCK_LEN as i32);
            for b in 0..CHUNK_LEN / BLOCK_LEN {
                let off = b * BLOCK_LEN;
                // Message words: lane j holds word i of chunk j's block.
                let mut m0: [__m256i; 8] =
                    std::array::from_fn(|j| _mm256_loadu_si256(chunks[j][off..].as_ptr().cast()));
                let mut m1: [__m256i; 8] =
                    std::array::from_fn(|j| _mm256_loadu_si256(chunks[j][off + 32..].as_ptr().cast()));
                transpose(&mut m0);
                transpose(&mut m1);
                let m: [__m256i; 16] = std::array::from_fn(|i| if i < 8 { m0[i] } else { m1[i - 8] });
                let mut f = flags;
                if b == 0 {
                    f |= CHUNK_START;
                }
                if b == CHUNK_LEN / BLOCK_LEN - 1 {
                    f |= CHUNK_END;
                }
                let mut v = [
                    h[0],
                    h[1],
                    h[2],
                    h[3],
                    h[4],
                    h[5],
                    h[6],
                    h[7],
                    _mm256_set1_epi32(IV[0] as i32),
                    _mm256_set1_epi32(IV[1] as i32),
                    _mm256_set1_epi32(IV[2] as i32),
                    _mm256_set1_epi32(IV[3] as i32),
                    ctr_lo,
                    ctr_hi,
                    block_len,
                    _mm256_set1_epi32(f as i32),
                ];
                for s in &SCHEDULE {
                    g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
                    g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
                    g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
                    g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
                    g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
                    g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
                    g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
                    g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
                }
                for i in 0..8 {
                    h[i] = xor(v[i], v[i + 8]);
                }
            }
            transpose(&mut h);
            let mut out = [[0u32; 8]; 8];
            for (j, o) in out.iter_mut().enumerate() {
                _mm256_storeu_si256(o.as_mut_ptr().cast(), h[j]);
            }
            out
        }
    }
}

/// An incremental BLAKE3 hasher.
#[derive(Clone)]
pub struct Hasher {
    chunk: ChunkState,
    key: [u32; 8],
    stack: Vec<[u32; 8]>,
    flags: u32,
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Hasher {
    fn with(key: [u32; 8], flags: u32) -> Self {
        Self { chunk: ChunkState::new(&key, 0, flags), key, stack: Vec::with_capacity(54), flags }
    }

    /// Plain hashing.
    pub fn new() -> Self {
        Self::with(IV, 0)
    }

    /// Keyed hashing (a MAC / PRF).
    pub fn new_keyed(key: &[u8; KEY_LEN]) -> Self {
        Self::with(key_words(key), KEYED_HASH)
    }

    /// Key derivation: feed the key material with `update`.
    pub fn new_derive_key(context: &str) -> Self {
        let mut h = Self::with(IV, DERIVE_KEY_CONTEXT);
        h.update(context.as_bytes());
        let mut ck = [0u8; KEY_LEN];
        h.root().root_bytes(&mut ck);
        Self::with(key_words(&ck), DERIVE_KEY_MATERIAL)
    }

    /// Merge completed subtrees: `total_chunks` chunks have been added.
    fn add_cv(&mut self, mut cv: [u32; 8], mut total_chunks: u64) {
        while total_chunks & 1 == 0 {
            let left = self.stack.pop().expect("BLAKE3 stack");
            cv = parent_output(&left, &cv, &self.key, self.flags).chaining_value();
            total_chunks >>= 1;
        }
        self.stack.push(cv);
    }

    pub fn update(&mut self, input: &[u8]) -> &mut Self {
        self.update_inner(input, false)
    }

    /// Like [`Self::update`], using several threads for large inputs.
    pub fn update_parallel(&mut self, input: &[u8]) -> &mut Self {
        self.update_inner(input, true)
    }

    fn update_inner(&mut self, mut input: &[u8], parallel: bool) -> &mut Self {
        // Finish a partial chunk first.
        if self.chunk.len() > 0 {
            let take = (CHUNK_LEN - self.chunk.len()).min(input.len());
            self.chunk.update(&input[..take]);
            input = &input[take..];
            if input.is_empty() {
                return self;
            }
            let cv = self.chunk.output().chaining_value();
            let counter = self.chunk.counter;
            self.add_cv(cv, counter + 1);
            self.chunk = ChunkState::new(&self.key, counter + 1, self.flags);
        }
        // Whole subtrees: as large as both the input (keeping at least one
        // byte for the final chunk) and the alignment of the counter allow.
        while input.len() > CHUNK_LEN {
            let counter = self.chunk.counter;
            let mut size = ((input.len() - 1) / CHUNK_LEN).next_power_of_two();
            if size * CHUNK_LEN > input.len() - 1 {
                size /= 2;
            }
            if counter != 0 {
                size = size.min(1 << counter.trailing_zeros().min(40));
            }
            let bytes = size * CHUNK_LEN;
            let cv = subtree_cv(&input[..bytes], &self.key, counter, self.flags, parallel);
            // A subtree of `size` chunks is added like its chunks one by one:
            // merge as if a single chunk at this level arrived.
            let level = size.trailing_zeros();
            let total = (counter >> level) + 1;
            self.add_cv(cv, total);
            self.chunk = ChunkState::new(&self.key, counter + size as u64, self.flags);
            input = &input[bytes..];
        }
        self.chunk.update(input);
        self
    }

    fn root(&self) -> Output {
        let mut out = self.chunk.output();
        for left in self.stack.iter().rev() {
            out = parent_output(left, &out.chaining_value(), &self.key, self.flags);
        }
        out
    }

    pub fn finalize(&self) -> Hash {
        let mut h = [0u8; OUT_LEN];
        self.root().root_bytes(&mut h);
        Hash(h)
    }

    /// Extendable output: fill `out` with as many bytes as wanted.
    pub fn finalize_xof(&self, out: &mut [u8]) {
        self.root().root_bytes(out);
    }
}

/// A 256-bit BLAKE3 output.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Hash([u8; OUT_LEN]);

impl Hash {
    pub fn as_bytes(&self) -> &[u8; OUT_LEN] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl From<Hash> for [u8; OUT_LEN] {
    fn from(h: Hash) -> Self {
        h.0
    }
}

impl std::fmt::Debug for Hash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Hash({})", self.to_hex())
    }
}

pub fn hash(input: &[u8]) -> Hash {
    Hasher::new().update(input).finalize()
}

pub fn keyed_hash(key: &[u8; KEY_LEN], input: &[u8]) -> Hash {
    Hasher::new_keyed(key).update(input).finalize()
}

/// Derive a 32-byte key from `material` for the purpose named by `context`.
pub fn derive_key(context: &str, material: &[u8]) -> [u8; KEY_LEN] {
    Hasher::new_derive_key(context).update(material).finalize().0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// From the official BLAKE3 test vectors (test_vectors.json), first 32
    /// bytes of output, for the input lengths that exercise every tree shape.
    #[test]
    fn official_vectors() {
        let key = b"whats the Elvish word for friend";
        let ctx = "BLAKE3 2019-12-27 16:29:52 test vectors context";
        // Under Miri, the lengths up to eight chunks (every tree shape up to
        // three levels) are enough and much faster.
        for (n, h, k, d) in super::vectors::OFFICIAL.iter().filter(|v| !cfg!(miri) || v.0 <= 8 * 1024 + 1) {
            let data = input(*n);
            assert_eq!(hex(hash(&data).as_bytes()), *h, "hash {n}");
            assert_eq!(hex(keyed_hash(key, &data).as_bytes()), *k, "keyed {n}");
            assert_eq!(hex(&derive_key(ctx, &data)), *d, "derive {n}");
        }
    }

    #[test]
    fn simd_matches_portable() {
        let data = input(64 * 1024 + 5);
        let mut cvs = Vec::new();
        chunk_cvs(&data[..64 * 1024], &IV, 3, 0, &mut cvs);
        for (i, cv) in cvs.iter().enumerate() {
            assert_eq!(*cv, chunk_cv(&data[i * CHUNK_LEN..(i + 1) * CHUNK_LEN], &IV, 3 + i as u64, 0), "chunk {i}");
        }
        let mut cvs = Vec::new();
        chunk_cvs(&data[..16 * 1024], &IV, (1 << 32) - 4, KEYED_HASH, &mut cvs);
        for (i, cv) in cvs.iter().enumerate() {
            let c = &data[i * CHUNK_LEN..(i + 1) * CHUNK_LEN];
            assert_eq!(*cv, chunk_cv(c, &IV, (1 << 32) - 4 + i as u64, KEYED_HASH), "high counter {i}");
        }
    }

    #[test]
    fn incremental_and_parallel_agree() {
        let len = if cfg!(miri) { 20 * 1024 + 777 } else { 3 * 1024 * 1024 + 777 };
        let data = input(len);
        let one = hash(&data);
        assert_eq!(Hasher::new().update_parallel(&data).finalize(), one);
        let splits: &[usize] =
            if cfg!(miri) { &[1, 64, 1025, 8192] } else { &[1, 63, 64, 65, 1023, 1024, 1025, 4096, 70_000, 1 << 20] };
        for &split in splits {
            let mut h = Hasher::new();
            h.update(&data[..split]).update(&data[split..]);
            assert_eq!(h.finalize(), one, "split {split}");
            let mut h = Hasher::new();
            for c in data.chunks(split) {
                h.update_parallel(c);
            }
            assert_eq!(h.finalize(), one, "chunks {split}");
        }
        let mut long = [0u8; 200];
        Hasher::new().update(b"abc").finalize_xof(&mut long);
        assert_eq!(&long[..32], hash(b"abc").as_bytes());
    }
}

#[cfg(test)]
mod vectors;
