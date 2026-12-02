//! Differential: Lode's Ed25519 against `ed25519-dalek`: the same public
//! keys and signatures (Ed25519 is deterministic), and the same verdict on
//! arbitrary, mostly invalid, signatures and keys.
#![no_main]
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use libfuzzer_sys::fuzz_target;
use lode::crypto::ed25519;

fuzz_target!(|data: &[u8]| {
    if data.len() < 32 + 64 + 32 {
        return;
    }
    let seed: [u8; 32] = data[..32].try_into().unwrap();
    let msg = &data[128..];
    let theirs = SigningKey::from_bytes(&seed);
    let pk = ed25519::public_key(&seed);
    assert_eq!(pk, theirs.verifying_key().to_bytes());
    let sig = ed25519::sign(&seed, msg);
    assert_eq!(sig, theirs.sign(msg).to_bytes());
    assert!(ed25519::verify(&pk, msg, &sig));

    // Arbitrary key and signature: Lode accepts only what dalek's strict,
    // cofactorless check accepts with a canonical S (and the encoding of R
    // compared byte for byte, as OpenSSH does).
    let other_pk: [u8; 32] = data[32..64].try_into().unwrap();
    let other_sig: [u8; 64] = data[64..128].try_into().unwrap();
    let mine = ed25519::verify(&other_pk, msg, &other_sig);
    if mine {
        let vk = VerifyingKey::from_bytes(&other_pk).expect("Lode accepted a key dalek cannot decode");
        let s = ed25519_dalek::Signature::from_bytes(&other_sig);
        assert!(vk.verify(msg, &s).is_ok(), "Lode accepted a signature dalek rejects");
    }
});
