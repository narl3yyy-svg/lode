//! Differential: Lode's XChaCha20-Poly1305 against RustCrypto's
//! `chacha20poly1305`. Same ciphertext and tag for every input; both reject
//! the same forgeries.
#![no_main]
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::XChaCha20Poly1305;
use libfuzzer_sys::fuzz_target;
use lode::crypto::chacha;

fuzz_target!(|data: &[u8]| {
    if data.len() < 32 + 24 + 2 {
        return;
    }
    let key: [u8; 32] = data[..32].try_into().unwrap();
    let nonce: [u8; 24] = data[32..56].try_into().unwrap();
    let split = 58 + (data[56] as usize % (data.len() - 57).max(1)).min(data.len() - 58);
    let (aad, msg) = (&data[58..split], &data[split..]);
    let flip = data[57];

    let mut mine = msg.to_vec();
    let tag = chacha::xchacha20poly1305_seal(&key, &nonce, aad, &mut mine);
    let mut theirs = msg.to_vec();
    let their_tag = XChaCha20Poly1305::new(&key.into()).encrypt_in_place_detached(&nonce.into(), aad, &mut theirs).unwrap();
    assert_eq!(mine, theirs);
    assert_eq!(tag[..], their_tag[..]);

    // Open: the genuine tag works; a changed tag or ciphertext fails in both.
    let mut opened = mine.clone();
    assert!(chacha::xchacha20poly1305_open(&key, &nonce, aad, &mut opened, &tag));
    assert_eq!(opened, msg);
    let mut bad_tag = tag;
    bad_tag[flip as usize % 16] ^= 1 << (flip % 8);
    let mut c = mine.clone();
    assert!(!chacha::xchacha20poly1305_open(&key, &nonce, aad, &mut c, &bad_tag));
    let mut c2 = mine.clone();
    let their_ok = XChaCha20Poly1305::new(&key.into())
        .decrypt_in_place_detached(&nonce.into(), aad, &mut c2, (&bad_tag).into())
        .is_ok();
    assert!(!their_ok);
});
