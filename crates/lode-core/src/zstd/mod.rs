//! Zstandard (RFC 8878), implemented in Lode itself.
//!
//! Zstandard is an open, documented format with many independent
//! implementations; Lode stores most data in it. The decoder reads every
//! valid frame (except ones needing a dictionary). The encoder is Lode's own:
//! it writes ordinary frames that any zstd implementation can read.

mod decode;
mod encode;
mod fse;
mod huf;
pub mod xxhash;

pub use decode::decompress;
pub use encode::{compress, Params};

pub(crate) const MAGIC: u32 = 0xFD2F_B528;
pub(crate) const BLOCK_MAX: usize = 128 * 1024;

/// Literal length codes: baseline and extra bits (RFC 8878, 3.1.1.3.2.1.1).
pub(crate) const LL_BASE: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024,
    2048, 4096, 8192, 16384, 32768, 65536,
];
pub(crate) const LL_BITS: [u8; 36] =
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

/// Match length codes: baseline and extra bits.
pub(crate) const ML_BASE: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
    33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539,
];
pub(crate) const ML_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2,
    3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_tables_are_consistent() {
        for i in 0..35 {
            assert_eq!(LL_BASE[i] + (1 << LL_BITS[i]), LL_BASE[i + 1], "LL {i}");
        }
        for i in 0..52 {
            assert_eq!(ML_BASE[i] + (1 << ML_BITS[i]), ML_BASE[i + 1], "ML {i}");
        }
    }
}

/// Run the reference `zstd` command, if installed, with `args` on `input`.
#[cfg(test)]
pub(crate) fn reference_zstd(args: &[&str], input: &[u8]) -> Option<Vec<u8>> {
    use std::io::{Read, Write};
    let mut child = std::process::Command::new("zstd")
        .args(args)
        .args(["-q", "-c", "--no-progress"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    let data = input.to_vec();
    let writer = std::thread::spawn(move || stdin.write_all(&data));
    let mut out = Vec::new();
    child.stdout.take()?.read_to_end(&mut out).ok()?;
    writer.join().ok()?.ok()?;
    child.wait().ok()?.success().then_some(out)
}

#[cfg(test)]
pub(crate) fn test_inputs() -> Vec<Vec<u8>> {
    let mut r = crate::testrand::Rng::new(7);
    let mut inputs: Vec<Vec<u8>> =
        vec![vec![], b"a".to_vec(), vec![0; 100_000], (0..=255u8).cycle().take(300_000).collect()];
    let words = ["the ", "lode ", "archive ", "zstd ", "block ", "of ", "and ", "data\n", "recovery ", "chunk "];
    let mut t = Vec::new();
    while t.len() < 700_000 {
        t.extend_from_slice(words[r.below(words.len() as u64) as usize].as_bytes());
    }
    inputs.push(t);
    inputs.push((0..200_000).map(|_| r.u64() as u8).collect());
    inputs.push((0..400_000u32).map(|i| ((i / 3) as u8).wrapping_mul(7) ^ (r.below(4) as u8)).collect());
    inputs
}

#[cfg(test)]
mod against_reference {
    /// Frames from the reference implementation at every level decode
    /// exactly (skipped when the `zstd` command is not installed; the golden
    /// corpus always runs).
    #[test]
    #[cfg_attr(miri, ignore = "runs the zstd command")]
    fn decodes_reference_frames() {
        for data in super::test_inputs() {
            for level in ["-1", "-3", "-9", "-12", "-19", "--ultra -22", "-19 --long=27"] {
                let args: Vec<&str> = level.split(' ').collect();
                let Some(z) = super::reference_zstd(&args, &data) else {
                    eprintln!("zstd command not available; skipped");
                    return;
                };
                let d = super::decompress(&z, data.len()).unwrap_or_else(|e| panic!("{level} len {}: {e}", data.len()));
                assert!(d == data, "{level} len {}", data.len());
            }
        }
    }

    /// The reference implementation reads Lode's frames.
    #[test]
    #[cfg_attr(miri, ignore = "runs the zstd command")]
    fn reference_decodes_our_frames() {
        for data in super::test_inputs() {
            for level in [1, 3, 9, 12, 19] {
                let z = super::compress(&data, &super::Params::level(level));
                let Some(d) = super::reference_zstd(&["-d"], &z) else {
                    eprintln!("zstd command not available; skipped");
                    return;
                };
                assert!(d == data, "level {level} len {}", data.len());
            }
        }
    }
}

#[cfg(test)]
mod bench {
    /// LODE_BENCH=file1:file2 cargo test --release zstd::bench -- --ignored --nocapture
    #[test]
    #[ignore]
    fn ratio_and_speed() {
        let files = std::env::var("LODE_BENCH").unwrap_or_default();
        for f in files.split(':').filter(|f| !f.is_empty()) {
            let data = std::fs::read(f).unwrap();
            let data = &data[..data.len().min(16 << 20)];
            for level in [1, 3, 6, 9, 12, 15, 19] {
                let t = std::time::Instant::now();
                let ours = super::compress(data, &super::Params::level(level));
                let tc = t.elapsed();
                let t = std::time::Instant::now();
                let back = super::decompress(&ours, data.len()).unwrap();
                let td = t.elapsed();
                assert!(back == data);
                let theirs = super::reference_zstd(&[&format!("-{level}")], data).map_or(0, |z| z.len());
                let mb = data.len() as f64 / 1e6;
                println!(
                    "{:<12} L{level:<2} {:>9} bytes ({:+.1}% vs zstd command)  compress {:>6.1} MB/s  decompress {:>6.0} MB/s",
                    std::path::Path::new(f).file_name().unwrap().to_string_lossy(),
                    ours.len(),
                    (ours.len() as f64 / theirs.max(1) as f64 - 1.0) * 100.0,
                    mb / tc.as_secs_f64(),
                    mb / td.as_secs_f64()
                );
            }
        }
    }
}
