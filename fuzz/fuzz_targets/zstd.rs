//! zstd: Lode's own decoder on arbitrary input, and both directions against
//! the reference library (libzstd, through the `zstd` crate):
//! libzstd's output must decode with Lode, Lode's output with libzstd, and
//! where both decoders accept the same input they must agree.
#![no_main]
use libfuzzer_sys::fuzz_target;
use lode::zstd;

const LIMIT: usize = 1 << 20;

fuzz_target!(|data: &[u8]| {
    // Arbitrary bytes: never panic, never exceed the limit.
    let mine = zstd::decompress(data, LIMIT);
    if let Ok(out) = &mine {
        assert!(out.len() <= LIMIT);
        if let Ok(theirs) = ::zstd::bulk::decompress(data, LIMIT) {
            assert_eq!(out, &theirs, "the two decoders disagree");
        }
    }
    if data.is_empty() {
        return;
    }
    let level = 1 + data[0] as i32 % 19;
    let input = &data[1..];
    // Lode compresses, libzstd and Lode decompress.
    let c = zstd::compress(input, &zstd::Params::level(level));
    assert_eq!(::zstd::bulk::decompress(&c, input.len()).unwrap(), input);
    assert_eq!(zstd::decompress(&c, input.len().max(1)).unwrap(), input);
    // libzstd compresses, Lode decompresses.
    let c = ::zstd::bulk::compress(input, level).unwrap();
    assert_eq!(zstd::decompress(&c, input.len().max(1)).unwrap(), input);
});
