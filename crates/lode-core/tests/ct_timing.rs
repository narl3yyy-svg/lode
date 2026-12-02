//! Statistical timing tests (the "dudect" method: Reparaz, Balasch and
//! Verbauwhede, 2017), the second, independent layer of Lode's constant-time
//! checks after `tests/ctgrind.rs`.
//!
//! Each test times one operation on two classes of secret inputs, a fixed
//! one and random ones, interleaved in random order, and runs Welch's t-test
//! on the two timing distributions (also after cropping slow outliers). A
//! constant-time operation gives |t| near 0; dudect treats |t| > 10 as a
//! certain leak. A deliberately leaky comparison is tested too, to show the
//! method detects a real leak on this machine.
//!
//! Timing depends on the machine, so these run on demand (and nightly in
//! CI), not with `cargo test`:
//!
//! ```text
//! cargo test --release -p lode-archive --test ct_timing -- --ignored --test-threads=1 --nocapture
//! ```

use lode::crypto::{aes::Aes, chacha, ct, x25519};
use std::hint::black_box;
use std::time::Instant;

/// |t| above this fails the test (dudect's threshold for a definite leak).
const THRESHOLD: f64 = 10.0;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn fill(&mut self, b: &mut [u8]) {
        for x in b {
            *x = self.next() as u8;
        }
    }
}

/// Online mean and variance (Welford).
#[derive(Default, Clone, Copy)]
struct Stats {
    n: f64,
    mean: f64,
    m2: f64,
}

impl Stats {
    fn push(&mut self, x: f64) {
        self.n += 1.0;
        let d = x - self.mean;
        self.mean += d / self.n;
        self.m2 += d * (x - self.mean);
    }
    fn var(&self) -> f64 {
        self.m2 / (self.n - 1.0)
    }
}

fn welch_t(a: &Stats, b: &Stats) -> f64 {
    (a.mean - b.mean) / (a.var() / a.n + b.var() / b.n).sqrt()
}

/// Time `op` on `n` inputs from two classes (0 = fixed, 1 = random) and
/// return the largest |t| over the uncropped data and several crops.
fn measure(n: usize, mut prepare: impl FnMut(u8, &mut Rng) -> Vec<u8>, mut op: impl FnMut(&[u8])) -> f64 {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    // Prepare every input first, so generating them does not disturb the
    // timing of one class more than the other.
    let inputs: Vec<(u8, Vec<u8>)> = (0..n)
        .map(|_| {
            let class = (rng.next() & 1) as u8;
            (class, prepare(class, &mut rng))
        })
        .collect();
    // Warm up caches and the branch predictor.
    for (_, input) in inputs.iter().take(n / 10) {
        op(input);
    }
    let mut samples: Vec<(u8, u64)> = Vec::with_capacity(n);
    for (class, input) in &inputs {
        let start = Instant::now();
        op(black_box(input));
        samples.push((*class, start.elapsed().as_nanos() as u64));
    }
    let mut times: Vec<u64> = samples.iter().map(|s| s.1).collect();
    times.sort_unstable();
    let mut worst: f64 = 0.0;
    for pct in [100.0, 99.0, 95.0, 90.0, 80.0, 50.0] {
        let cut = times[((times.len() - 1) as f64 * pct / 100.0) as usize];
        let mut st = [Stats::default(); 2];
        for &(c, t) in &samples {
            if t <= cut {
                st[c as usize].push(t as f64);
            }
        }
        if st[0].n > 100.0 && st[1].n > 100.0 {
            worst = worst.max(welch_t(&st[0], &st[1]).abs());
        }
    }
    worst
}

fn report(name: &str, t: f64) {
    println!("{name:<40} max |t| = {t:7.2} (fails above {THRESHOLD})");
}

fn fixed_or_random(len: usize, fixed: u8) -> impl FnMut(u8, &mut Rng) -> Vec<u8> {
    move |class, rng| {
        let mut v = vec![fixed; len];
        if class == 1 {
            rng.fill(&mut v);
        }
        v
    }
}

#[test]
#[ignore]
fn method_detects_a_leak() {
    // An early-exit comparison: fast when the first byte differs.
    let reference = vec![0u8; 512];
    let t = measure(50_000, fixed_or_random(512, 0), |x| {
        black_box(x.iter().zip(&reference).all(|(a, b)| a == b));
    });
    report("leaky early-exit comparison (must leak)", t);
    assert!(t > THRESHOLD, "the timing test could not see an obvious leak on this machine");
}

#[test]
#[ignore]
fn tag_comparison() {
    let reference = vec![0u8; 512];
    let t = measure(200_000, fixed_or_random(512, 0), |x| {
        black_box(ct::eq(x, &reference));
    });
    report("ct::eq (512 bytes)", t);
    assert!(t < THRESHOLD);
}

#[test]
#[ignore]
fn x25519_scalar() {
    let u = x25519::x25519_base(&[7; 32]);
    // Fixed class: a scalar with few bits set after clamping.
    let t = measure(20_000, fixed_or_random(32, 0), |k| {
        black_box(x25519::x25519(k.try_into().unwrap(), &u));
    });
    report("X25519 (secret scalar)", t);
    assert!(t < THRESHOLD);
}

#[test]
#[ignore]
fn aead_open_wrong_tag() {
    // Opening with tags that are wrong in the first byte vs anywhere: the
    // rejection must not reveal how much of the tag was right.
    let key = [3u8; 32];
    let nonce = [4u8; 24];
    let mut msg = vec![9u8; 256];
    let good = chacha::xchacha20poly1305_seal(&key, &nonce, b"", &mut msg);
    let t = measure(
        100_000,
        |class, rng| {
            let mut tag = good;
            if class == 0 {
                tag[15] ^= 1; // only the last byte is wrong
            } else {
                rng.fill(&mut tag);
            }
            tag.to_vec()
        },
        |tag| {
            let mut c = msg.clone();
            black_box(chacha::xchacha20poly1305_open(&key, &nonce, b"", &mut c, tag.try_into().unwrap()));
        },
    );
    report("XChaCha20-Poly1305 open, wrong tag", t);
    assert!(t < THRESHOLD);
}

#[test]
#[ignore]
fn aes_key_and_data() {
    let t = measure(50_000, fixed_or_random(48, 0), |x| {
        let aes = Aes::new(&x[..32]);
        let mut b: [u8; 16] = x[32..].try_into().unwrap();
        aes.encrypt_block(&mut b);
        black_box(b);
    });
    report("AES-256 key schedule + block", t);
    assert!(t < THRESHOLD);
}

#[test]
#[ignore]
fn hex_key_decoding() {
    // All-'0' digits vs random hex digits.
    let t = measure(
        100_000,
        |class, rng| {
            let digits = b"0123456789abcdefABCDEF";
            (0..72).map(|_| if class == 0 { b'0' } else { digits[(rng.next() % 22) as usize] }).collect()
        },
        |s| {
            black_box(ct::hex_decode(s));
        },
    );
    report("hex decoding of a secret key", t);
    assert!(t < THRESHOLD);
}
