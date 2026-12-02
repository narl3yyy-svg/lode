//! Differential: Lode's Argon2id and bcrypt_pbkdf against the `argon2` and
//! `bcrypt-pbkdf` crates, with small parameters so each run is quick.
#![no_main]
use libfuzzer_sys::fuzz_target;
use lode::crypto::{argon2::argon2id, bcrypt::bcrypt_pbkdf};

fuzz_target!(|data: &[u8]| {
    if data.len() < 12 {
        return;
    }
    let lanes = 1 + data[0] as u32 % 4;
    let m_kib = 8 * lanes + data[1] as u32 % 64;
    let t = 1 + data[2] as u32 % 3;
    let out_len = 4 + data[3] as usize % 60;
    let rest = &data[12..];
    let cut = (data[4] as usize).min(rest.len());
    let (password, salt_src) = rest.split_at(cut);
    // Argon2 needs a salt of at least 8 bytes.
    let salt: Vec<u8> = salt_src.iter().chain(&data[4..12]).copied().collect();

    let mut mine = vec![0u8; out_len];
    argon2id(password, &salt, &[], &[], m_kib, t, lanes, &mut mine);
    let params = argon2::Params::new(m_kib, t, lanes, Some(out_len)).unwrap();
    let mut theirs = vec![0u8; out_len];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(password, &salt, &mut theirs)
        .unwrap();
    assert_eq!(mine, theirs);

    // bcrypt_pbkdf as OpenSSH uses it, with 1 to 4 rounds.
    if !password.is_empty() && !salt_src.is_empty() {
        let rounds = 1 + data[5] as u32 % 4;
        let len = 1 + data[6] as usize % 64;
        let mut mine = vec![0u8; len];
        assert!(bcrypt_pbkdf(password, salt_src, rounds, &mut mine));
        let mut theirs = vec![0u8; len];
        bcrypt_pbkdf::bcrypt_pbkdf(password, salt_src, rounds, &mut theirs).unwrap();
        assert_eq!(mine, theirs);
    }
});
