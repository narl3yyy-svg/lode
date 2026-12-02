//! The LCM (context-mixing) decoder of earlier releases, on arbitrary input
//! with every table size, plus exact round trips.
#![no_main]
use libfuzzer_sys::fuzz_target;
use lode::codec::legacy::lcm as cm;

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let tb = 10 + data[0] as u32 % 15;
    let raw_len = u16::from_le_bytes([data[1], data[2]]) as usize;
    let body = &data[3..];
    if cm::valid_table_bits(tb) {
        if let Ok(out) = cm::decompress(body, raw_len, tb) {
            assert_eq!(out.len(), raw_len);
        }
        let c = cm::compress(body, tb);
        assert_eq!(cm::decompress(&c, body.len(), tb).unwrap(), body);
    }
});
