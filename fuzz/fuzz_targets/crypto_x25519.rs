//! Differential: Lode's X25519 and Ed25519-to-X25519 conversion against
//! `x25519-dalek` and `curve25519-dalek`, on arbitrary (also non-canonical
//! and low-order) inputs.
#![no_main]
use curve25519_dalek::edwards::CompressedEdwardsY;
use libfuzzer_sys::fuzz_target;
use lode::crypto::x25519;

fuzz_target!(|data: &[u8]| {
    if data.len() < 64 {
        return;
    }
    let k: [u8; 32] = data[..32].try_into().unwrap();
    let u: [u8; 32] = data[32..64].try_into().unwrap();
    assert_eq!(x25519::x25519(&k, &u), x25519_dalek::x25519(k, u));
    assert_eq!(x25519::x25519_base(&k), x25519_dalek::x25519(k, x25519_dalek::X25519_BASEPOINT_BYTES));

    // Ed25519 public key -> X25519: same result, same refusals.
    let theirs = CompressedEdwardsY(u)
        .decompress()
        .filter(|p| !p.is_small_order())
        .map(|p| p.to_montgomery().to_bytes());
    assert_eq!(x25519::ed25519_to_x25519(&u), theirs, "{u:02x?}");
});
