//! Lode's constant-time checker. Run with `scripts/ctgrind.sh`, which builds
//! this file with `--cfg lode_ctgrind` and runs it under Valgrind's memcheck.
//!
//! Every input that would be secret in real use (keys, passwords, plaintext,
//! shared secrets) is marked *undefined* with `ct::secret`. Memcheck then
//! reports any conditional jump or memory address that depends on it, in the
//! optimised machine code. Outputs are released with `ct::public_bytes`
//! before they are compared, since a ciphertext or a public key is public.
//!
//! Not covered, by design of the algorithms (see docs/SECURITY.md): the
//! second half of Argon2id (data-dependent memory access is what makes it
//! "id"), and bcrypt_pbkdf / Blowfish (key-dependent S-boxes), which only
//! decrypt an SSH key file on the user's own machine.
#![cfg(lode_ctgrind)]

use lode::crypto::{aes::Aes, base64, blake2b, chacha, ct, sha2, x25519};
use lode::crypto::{Credential, DataKey, KeySlot, Keys, PublicKey, SecretKey};

/// A secret copy of `bytes`.
fn secret<const N: usize>(bytes: [u8; N]) -> [u8; N] {
    ct::secret(&bytes);
    bytes
}

fn secret_vec(bytes: &[u8]) -> Vec<u8> {
    let v = bytes.to_vec();
    ct::secret(&v);
    v
}

fn pattern<const N: usize>(seed: u8) -> [u8; N] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
}

#[test]
fn checker_is_running() {
    assert!(ct::checker_active(), "run this test with scripts/ctgrind.sh (under Valgrind)");
}

#[test]
fn x25519_ladder() {
    let k: [u8; 32] = pattern(1);
    let u = x25519::x25519_base(&pattern(2));
    let want = x25519::x25519(&k, &u);
    let got = x25519::x25519(&secret(k), &u);
    ct::public_bytes(&got);
    assert_eq!(got, want);
    let pk = x25519::x25519_base(&secret(k));
    ct::public_bytes(&pk);
    assert_eq!(pk, x25519::x25519_base(&k));
}

#[test]
fn xchacha20_poly1305() {
    let key: [u8; 32] = pattern(3);
    let nonce: [u8; 24] = pattern(4);
    let msg: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
    let mut buf = secret_vec(&msg);
    let tag = chacha::xchacha20poly1305_seal(&secret(key), &nonce, b"aad", &mut buf);
    ct::public_bytes(&buf);
    ct::public_bytes(&tag);
    // Open with a secret key; the plaintext comes out secret.
    let mut opened = buf.clone();
    assert!(chacha::xchacha20poly1305_open(&secret(key), &nonce, b"aad", &mut opened, &tag));
    ct::public_bytes(&opened);
    assert_eq!(opened, msg);
    // A wrong tag is rejected without a secret-dependent branch on where it differs.
    let mut bad = tag;
    bad[15] ^= 1;
    let mut c = buf.clone();
    assert!(!chacha::xchacha20poly1305_open(&secret(key), &nonce, b"aad", &mut c, &bad));
}

#[test]
fn poly1305_and_hchacha() {
    let key: [u8; 32] = pattern(5);
    let msg = secret_vec(&[7u8; 77]);
    let tag = chacha::poly1305(&secret(key), &msg);
    ct::public_bytes(&tag);
    assert_eq!(tag, chacha::poly1305(&key, &[7u8; 77]));
    let sub = chacha::hchacha20(&secret(key), &pattern(6));
    ct::public_bytes(&sub);
    assert_eq!(sub, chacha::hchacha20(&key, &pattern(6)));
}

#[test]
fn aes_all_modes() {
    for len in [16usize, 24, 32] {
        let key: Vec<u8> = (0..len as u8).collect();
        let iv: [u8; 16] = pattern(7);
        let msg: Vec<u8> = (0..96u8).collect();
        // CTR: encrypt then decrypt.
        let aes = Aes::new(&secret_vec(&key));
        let mut c = secret_vec(&msg);
        aes.ctr(&iv, &mut c);
        ct::public_bytes(&c);
        let mut p = c.clone();
        Aes::new(&key).ctr(&iv, &mut p);
        assert_eq!(p, msg);
        // CBC decryption (what OpenSSH key files use).
        let mut d = c.clone();
        assert!(aes.cbc_decrypt(&iv, &mut d));
        ct::public_bytes(&d);
    }
    // GCM, with the test case from the GCM specification (case 3).
    let key = unhex("feffe9928665731c6d6a8f9467308308");
    let iv: [u8; 12] = unhex("cafebabefacedbaddecaf888").try_into().unwrap();
    let ct_ = unhex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985");
    let tag: [u8; 16] = unhex("4d5c2af327cd64a62cf35abd2ba6fab4").try_into().unwrap();
    let mut buf = ct_.clone();
    assert!(Aes::new(&secret_vec(&key)).gcm_open(&iv, b"", &mut buf, &tag));
    ct::public_bytes(&buf);
    assert_eq!(buf[..4], [0xd9, 0x31, 0x32, 0x25]);
    let mut bad = tag;
    bad[0] ^= 1;
    let mut buf = ct_;
    assert!(!Aes::new(&secret_vec(&key)).gcm_open(&iv, b"", &mut buf, &bad));
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn hashes() {
    let data = secret_vec(&[0x5a; 300]);
    let h = sha2::sha256(&data);
    ct::public_bytes(&h);
    assert_eq!(h, sha2::sha256(&[0x5a; 300]));
    let h = sha2::sha512(&data);
    ct::public_bytes(&h);
    assert_eq!(h, sha2::sha512(&[0x5a; 300]));
    let mut out = [0u8; 64];
    blake2b::blake2b(&mut out, &data);
    ct::public_bytes(&out);
    let mut want = [0u8; 64];
    blake2b::blake2b(&mut want, &[0x5a; 300]);
    assert_eq!(out, want);
    // BLAKE3 keyed hashing and key derivation, as used for chunk ids and
    // sub-keys. 5000 bytes reaches the multi-chunk (and AVX2, if present) path.
    let big = secret_vec(&vec![0x33u8; 5000]);
    let key: [u8; 32] = pattern(8);
    let k = lode::blake3::keyed_hash(&secret(key), &big);
    ct::public_bytes(k.as_bytes());
    assert_eq!(k, lode::blake3::keyed_hash(&key, &vec![0x33u8; 5000]));
    let d = lode::blake3::derive_key("lode ctgrind test", &secret(key));
    ct::public_bytes(&d);
    assert_eq!(d, lode::blake3::derive_key("lode ctgrind test", &key));
}

#[test]
fn record_encryption_with_the_data_key() {
    let dk = DataKey::from_bytes(secret(pattern(9)));
    let keys = Keys::from_data_key(&dk);
    let mut buf = vec![0u8; 24]; // room for the nonce
    buf.extend_from_slice(&secret_vec(b"file contents that must stay private"));
    keys.seal_in_place(&mut buf, 24, b"aad").unwrap();
    ct::public_bytes(&buf);
    let out = keys.open(&buf, b"aad", "record").unwrap();
    ct::public_bytes(&out);
    assert_eq!(out, b"file contents that must stay private");
    let id = keys.chunk_id(&secret_vec(&[1u8; 2000]));
    ct::public_bytes(&id);
}

#[test]
fn recipient_key_slot() {
    let id = [9u8; 16];
    let sk = SecretKey::from_ed25519_seed(&pattern(10));
    let pk = sk.public();
    let dk = DataKey::from_bytes(pattern(11));
    let slot = KeySlot::new_recipient(&dk, &pk, &id).unwrap();
    // Unlock with a secret key whose bytes are all marked secret.
    let text = sk.to_text();
    // The "lodesk1" prefix is public; the 72 hex digits are the key.
    ct::secret(&text.as_bytes()[7..]);
    let parsed = SecretKey::parse_file(&text).unwrap();
    let got = slot.try_unlock(&Credential::Secret(parsed), &id).unwrap();
    assert!(ct::public(got.is_some()));
    assert_eq!(PublicKey::parse(&pk.to_string()).unwrap().0, pk.0);
    // Writing a secret key file: the hex encoding must not branch on the key.
    let secret_sk = SecretKey::from_ed25519_seed(&secret(pattern(10)));
    let out = secret_sk.to_text();
    ct::public_bytes(out.as_bytes());
    assert_eq!(*out, *sk.to_text());
}

#[test]
fn ed25519_signing() {
    // The seed (and so the secret scalar and the nonce) is secret; the
    // message, the public key and the signature are not.
    let seed: [u8; 32] = pattern(12);
    let pk = lode::crypto::ed25519::public_key(&secret(seed));
    ct::public_bytes(&pk);
    assert_eq!(pk, lode::crypto::ed25519::public_key(&seed));
    let sig = lode::crypto::ed25519::sign(&secret(seed), b"root hash");
    ct::public_bytes(&sig);
    assert!(lode::crypto::ed25519::verify(&pk, b"root hash", &sig));
}

#[test]
fn comparisons_and_encodings() {
    let a = secret_vec(&[1, 2, 3, 4]);
    assert!(ct::eq(&a, &[1, 2, 3, 4]));
    assert!(!ct::eq(&a, &[1, 2, 3, 5]));
    assert!(!ct::all_zero(&a));
    let hex = secret_vec(b"00ff7ab3C0DE");
    let v = ct::hex_decode(&hex).unwrap();
    ct::public_bytes(&v);
    assert_eq!(v, [0, 0xff, 0x7a, 0xb3, 0xc0, 0xde]);
    // Base64 with line breaks, as in an OpenSSH private key file.
    let text = String::from("Zm9v\nYmFy\r\nYg==");
    ct::secret(text.as_bytes());
    let v = base64::decode(&text).unwrap();
    ct::public_bytes(&v);
    assert_eq!(v, b"foobarb");
}
