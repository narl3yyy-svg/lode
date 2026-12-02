//! Recovery: damage a real archive (from the golden corpus) in ways chosen by
//! the fuzzer, then check and repair it. Repair must never panic, and when
//! it reports the damage as fully repaired, the protected region of the file
//! must be byte for byte the original again. Damage beyond repair must be
//! reported as such, never "fixed" into different data.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::io::{Read, Seek, SeekFrom};

static SEEDS: [&[u8]; 2] = [
    include_bytes!("../../crates/lode-core/tests/corpus/smallest.lode"),
    include_bytes!("../../crates/lode-core/tests/corpus/long.lode"),
];

/// End of the protected region, from the final trailer (FORMAT.md 4).
fn protected_len(file: &[u8]) -> usize {
    let t = &file[file.len() - 128..];
    u64::from_le_bytes(t[56..64].try_into().unwrap()) as usize
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, ops)) = data.split_first() else { return };
    let original = SEEDS[pick as usize % SEEDS.len()];
    let mut damaged = original.to_vec();
    // Each op: offset (u32), length (u8), mode, value.
    for op in ops.chunks_exact(7).take(8) {
        let at = u32::from_le_bytes(op[..4].try_into().unwrap()) as usize % damaged.len();
        let len = (1 + op[4] as usize).min(damaged.len() - at);
        for (i, b) in damaged[at..at + len].iter_mut().enumerate() {
            *b = match op[5] % 3 {
                0 => *b ^ op[6].max(1),
                1 => 0,
                _ => op[6].wrapping_add(i as u8),
            };
        }
    }
    let dir = lode::tmp::tempdir().unwrap();
    let path = dir.path().join("damaged.lode");
    std::fs::write(&path, &damaged).unwrap();
    let file = std::fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
    let Ok(report) = lode::recovery::check(&file, true) else { return };
    // "No recovery data found" (every copy of its description destroyed) is
    // not a claim that the data is intact.
    let repaired =
        report.has_recovery && report.fully_repairable() && (!report.metadata_damaged || report.metadata_repaired);
    if !repaired {
        return;
    }
    let mut now = Vec::new();
    let mut f = &file;
    f.seek(SeekFrom::Start(0)).unwrap();
    f.read_to_end(&mut now).unwrap();
    let p = protected_len(original);
    assert!(now.len() >= p, "repair shortened the archive");
    // Byte for byte the (known good) original, so it opens and verifies as
    // the original does; no need to spend fuzzing time checking that again.
    assert!(now[..p] == original[..p], "reported repaired, but the data differs: {report:?}");
});
