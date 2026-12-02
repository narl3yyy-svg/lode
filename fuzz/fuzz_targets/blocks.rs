//! Block decoding: codecs and filters on arbitrary input, plus round trips.
#![no_main]
use libfuzzer_sys::fuzz_target;
use lode::codec::legacy::lcm as cm;
use lode::codec::{decode_block, Codec, Filter};

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let raw_len = (u16::from_le_bytes([data[0], data[1]]) as usize) % 8192;
    let body = &data[4..];
    let lens = [raw_len as u32];
    for codec in [Codec::Store, Codec::Zstd { level: 3 }, Codec::Lcm { table_bits: 12 }] {
        for filter in [Filter::None, Filter::X86, Filter::Arm64, Filter::Delta(1 + data[2] % 16)] {
            let _ = decode_block(codec, filter, body, raw_len, &lens);
        }
    }
    // Round trips must be exact.
    let c = cm::compress(body, 12);
    assert_eq!(cm::decompress(&c, body.len(), 12).unwrap(), body);
    for f in [Filter::X86, Filter::Arm64, Filter::Delta(1 + data[3] % 16)] {
        let mut b = body.to_vec();
        f.encode(&mut b);
        f.decode(&mut b);
        assert_eq!(b, body);
    }
});
