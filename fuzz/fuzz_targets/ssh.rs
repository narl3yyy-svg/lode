//! OpenSSH key parsing: public key lines and private key files, from raw
//! text and from bytes wrapped in the PEM armour (with and without the
//! `openssh-key-v1` magic), so the fuzzer reaches the binary parser.
//! Passphrase-protected keys are parsed without a passphrase: running
//! bcrypt_pbkdf with fuzzer-chosen rounds would only make the fuzzer slow.
#![no_main]
use libfuzzer_sys::fuzz_target;
use lode::crypto::base64;
use lode::ssh;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else { return };
    let text = String::from_utf8_lossy(rest);
    let _ = ssh::looks_like_public(&text);
    let _ = ssh::parse_public(&text);
    let _ = ssh::parse_private(&text, None);
    let blob: Vec<u8> = match mode % 3 {
        0 => [&b"openssh-key-v1\0"[..], rest].concat(),
        1 => rest.to_vec(),
        _ => {
            // A public key line around the bytes.
            let line = format!("ssh-ed25519 {} comment", base64::encode(rest, true));
            let _ = ssh::parse_public(&line);
            return;
        }
    };
    let pem = format!(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
        base64::encode(&blob, true)
    );
    let _ = ssh::private_needs_passphrase(&pem);
    let _ = ssh::parse_private(&pem, None);
    let _ = lode::crypto::SecretKey::parse_file(&pem);
});
