//! Deterministic pseudo-random data for property tests.

pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    pub fn u64(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn u32(&mut self) -> u32 {
        (self.u64() >> 32) as u32
    }

    /// Uniform in `0..n` (n > 0).
    pub fn below(&mut self, n: u64) -> u64 {
        self.u64() % n
    }

    /// `len` in `0..max_len`, each byte in `0..alphabet` (256 = any byte).
    pub fn bytes(&mut self, max_len: usize, alphabet: u32) -> Vec<u8> {
        let len = self.below(max_len as u64) as usize;
        (0..len).map(|_| (self.u64() % alphabet as u64) as u8).collect()
    }
}
