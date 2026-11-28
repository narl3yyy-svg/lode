//! Parsers for headers, trailers, records, catalogs and indexes.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = lode::format::Header::decode(data);
    let _ = lode::format::Trailer::decode(data);
    let _ = lode::format::DataBody::decode(data);
    let _ = lode::format::decode_meta(data);
    let _ = lode::catalog::decode_catalog(data);
    let _ = lode::catalog::Index::decode(data);
    if data.len() >= 64 {
        let _ = lode::format::check_record(&data[..64], &data[64..]);
    }
});
