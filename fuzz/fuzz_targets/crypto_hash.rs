//! Differential: Lode's SHA-256, SHA-512, BLAKE2b and BLAKE3 against the
//! `sha2`, `blake2` and `blake3` crates, including split (streaming) input,
//! keyed hashing, key derivation and extendable output.
#![no_main]
use blake2::digest::{Update, VariableOutput};
use libfuzzer_sys::fuzz_target;
use lode::crypto::{blake2b, sha2 as mine};
use sha2::Digest;

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let cut = (u16::from_le_bytes([data[0], data[1]]) as usize).min(data.len() - 2);
    let out_len = 1 + data[2] as usize % 64;
    let input = &data[2..];
    let (a, b) = input.split_at(cut.min(input.len()));

    assert_eq!(mine::sha256(input)[..], sha2::Sha256::digest(input)[..]);
    assert_eq!(mine::sha512(input)[..], sha2::Sha512::digest(input)[..]);
    let mut s = mine::Sha256::new();
    s.update(a).update(b);
    assert_eq!(s.finalize()[..], sha2::Sha256::digest(input)[..]);
    let mut s = mine::Sha512::new();
    s.update(a).update(b);
    assert_eq!(s.finalize()[..], sha2::Sha512::digest(input)[..]);

    let mut out = vec![0u8; out_len];
    blake2b::blake2b(&mut out, input);
    let mut theirs = vec![0u8; out_len];
    let mut h = blake2::Blake2bVar::new(out_len).unwrap();
    h.update(input);
    h.finalize_variable(&mut theirs).unwrap();
    assert_eq!(out, theirs);

    assert_eq!(lode::blake3::hash(input).as_bytes(), blake3::hash(input).as_bytes());
    let key: [u8; 32] = std::array::from_fn(|i| data[i % data.len()]);
    assert_eq!(lode::blake3::keyed_hash(&key, input).as_bytes(), blake3::keyed_hash(&key, input).as_bytes());
    assert_eq!(lode::blake3::derive_key("lode fuzz context", input), blake3::derive_key("lode fuzz context", input));
    let mut h = lode::blake3::Hasher::new();
    h.update(a).update(b);
    let mut xof = vec![0u8; 1 + data[0] as usize * 4];
    h.finalize_xof(&mut xof);
    let mut theirs = vec![0u8; xof.len()];
    blake3::Hasher::new().update(input).finalize_xof().fill(&mut theirs);
    assert_eq!(xof, theirs);
    let mut p = lode::blake3::Hasher::new();
    p.update_parallel(input);
    assert_eq!(p.finalize().as_bytes(), blake3::hash(input).as_bytes());
});
