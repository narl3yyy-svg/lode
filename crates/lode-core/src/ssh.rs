//! SSH ed25519 keys as recipients.
//!
//! An `ssh-ed25519` public key (a line from `~/.ssh/id_ed25519.pub` or
//! `authorized_keys`) can be used wherever a `lodepk1…` key is accepted: the
//! Ed25519 point is mapped to its X25519 (Montgomery) form, the same way
//! `age` and libsodium do, and the archive gets an ordinary public-key slot.
//! The matching OpenSSH private key file, optionally protected with a
//! passphrase, opens it. The archive does not record which key was used, and
//! Lode never searches for keys: the user says where the private key is.
//!
//! Only ed25519 keys work this way: RSA and ECDSA keys cannot do an X25519
//! key exchange.

use crate::crypto::{aes::Aes, base64, bcrypt::bcrypt_pbkdf, chacha, sha2};
use crate::crypto::{PublicKey, SecretKey};
use crate::error::{Error, Result};
use crate::zeroize::{Zeroize, Zeroizing};

const PRIVATE_PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const PRIVATE_END: &str = "-----END OPENSSH PRIVATE KEY-----";
const MAGIC: &[u8] = b"openssh-key-v1\0";

/// True for text that looks like an OpenSSH public key line, of any type.
pub fn looks_like_public(s: &str) -> bool {
    let s = s.trim_start();
    ["ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-"].iter().any(|p| s.starts_with(p))
}

/// True for the contents of an OpenSSH private key file.
pub fn looks_like_private(text: &str) -> bool {
    text.trim_start().starts_with(PRIVATE_PEM)
}

/// Reader for the SSH wire encoding (RFC 4251: big-endian uint32 and
/// length-prefixed strings).
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn u32(&mut self) -> Option<u32> {
        let (a, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*a))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        if n > self.0.len() {
            return None;
        }
        let (a, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(a)
    }

    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.0.len() {
            return None;
        }
        let (a, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(a)
    }
}

/// A parsed SSH public key: the recipient and a short label for people.
#[derive(Debug, Clone)]
pub struct SshPublic {
    pub key: PublicKey,
    /// The Ed25519 public key itself (for checking signatures).
    pub ed25519: [u8; 32],
    /// The key's comment (often `user@host`), may be empty.
    pub comment: String,
    /// `SHA256:…`, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
}

fn invalid_public() -> Error {
    Error::InvalidArgument("not a valid SSH public key".into())
}

/// Parse one `ssh-ed25519 AAAA… comment` line.
pub fn parse_public(line: &str) -> Result<SshPublic> {
    let mut fields = line.split_whitespace();
    let algo = fields.next().ok_or_else(invalid_public)?;
    let blob = fields.next().and_then(base64::decode).ok_or_else(invalid_public)?;
    let comment = fields.collect::<Vec<_>>().join(" ");
    let mut w = Wire(&blob);
    let inner = w.string().ok_or_else(invalid_public)?;
    if inner != algo.as_bytes() {
        return Err(invalid_public());
    }
    if algo != "ssh-ed25519" {
        let known = ["ssh-rsa", "ssh-dss", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"];
        if known.contains(&algo) || algo.starts_with("sk-") {
            return Err(Error::InvalidArgument(format!(
                "{algo} keys cannot encrypt; use an ed25519 key (ssh-keygen -t ed25519)"
            )));
        }
        return Err(invalid_public());
    }
    let pk: [u8; 32] = w.string().and_then(|k| k.try_into().ok()).ok_or_else(invalid_public)?;
    if !w.0.is_empty() {
        return Err(invalid_public());
    }
    let fp = base64::encode(&sha2::sha256(&blob), false);
    Ok(SshPublic { key: PublicKey::from_ed25519(&pk)?, ed25519: pk, comment, fingerprint: format!("SHA256:{fp}") })
}

fn invalid_private() -> Error {
    Error::InvalidArgument("not a valid OpenSSH private key".into())
}

/// The decoded `openssh-key-v1` container.
struct Container {
    cipher: String,
    kdf: String,
    kdf_options: Vec<u8>,
    public_blob: Vec<u8>,
    /// The (possibly encrypted) private section, with an AEAD tag after it
    /// for authenticated ciphers.
    private: Vec<u8>,
    tag: Vec<u8>,
}

fn container(text: &str) -> Result<Container> {
    let text = text.trim();
    let body = text
        .strip_prefix(PRIVATE_PEM)
        .and_then(|t| t.trim_end().strip_suffix(PRIVATE_END))
        .ok_or_else(invalid_private)?;
    let raw = Zeroizing::new(base64::decode(body).ok_or_else(invalid_private)?);
    let rest = raw.strip_prefix(MAGIC).ok_or_else(invalid_private)?;
    let mut w = Wire(rest);
    let cipher = String::from_utf8_lossy(w.string().ok_or_else(invalid_private)?).into_owned();
    let kdf = String::from_utf8_lossy(w.string().ok_or_else(invalid_private)?).into_owned();
    let kdf_options = w.string().ok_or_else(invalid_private)?.to_vec();
    if w.u32() != Some(1) {
        return Err(Error::InvalidArgument("SSH key files with several keys are not supported".into()));
    }
    let public_blob = w.string().ok_or_else(invalid_private)?.to_vec();
    let private = w.string().ok_or_else(invalid_private)?.to_vec();
    let tag = w.0.to_vec();
    Ok(Container { cipher, kdf, kdf_options, public_blob, private, tag })
}

/// Cipher parameters: key length, IV length, block size, tag length.
fn cipher_params(name: &str) -> Option<(usize, usize, usize, usize)> {
    Some(match name {
        "none" => (0, 0, 8, 0),
        "aes128-ctr" | "aes128-cbc" => (16, 16, 16, 0),
        "aes192-ctr" | "aes192-cbc" => (24, 16, 16, 0),
        "aes256-ctr" | "aes256-cbc" => (32, 16, 16, 0),
        "aes128-gcm@openssh.com" => (16, 12, 16, 16),
        "aes256-gcm@openssh.com" => (32, 12, 16, 16),
        "chacha20-poly1305@openssh.com" => (64, 0, 8, 16),
        _ => return None,
    })
}

/// Decrypt the private section in place.
fn decrypt(c: &Container, passphrase: &[u8], private: &mut [u8]) -> Result<()> {
    let (key_len, iv_len, block, tag_len) = cipher_params(&c.cipher)
        .ok_or_else(|| Error::InvalidArgument(format!("SSH key cipher {} is not supported", c.cipher)))?;
    if c.kdf != "bcrypt" {
        return Err(Error::InvalidArgument(format!("SSH key derivation {} is not supported", c.kdf)));
    }
    let mut o = Wire(&c.kdf_options);
    let salt = o.string().ok_or_else(invalid_private)?;
    let rounds = o.u32().ok_or_else(invalid_private)?;
    if rounds == 0 || rounds > 1 << 20 || private.len() % block != 0 || c.tag.len() != tag_len {
        return Err(invalid_private());
    }
    let mut km = Zeroizing::new(vec![0u8; key_len + iv_len]);
    if !bcrypt_pbkdf(passphrase, salt, rounds, &mut km) {
        return Err(invalid_private());
    }
    let (key, iv) = km.split_at(key_len);
    let ok = match c.cipher.as_str() {
        "aes128-ctr" | "aes192-ctr" | "aes256-ctr" => {
            Aes::new(key).ctr(iv.try_into().unwrap(), private);
            true
        }
        "aes128-cbc" | "aes192-cbc" | "aes256-cbc" => Aes::new(key).cbc_decrypt(iv.try_into().unwrap(), private),
        "aes128-gcm@openssh.com" | "aes256-gcm@openssh.com" => {
            Aes::new(key).gcm_open(iv.try_into().unwrap(), &[], private, c.tag.as_slice().try_into().unwrap())
        }
        "chacha20-poly1305@openssh.com" => {
            chacha::openssh_chacha_open(key.try_into().unwrap(), 0, private, c.tag.as_slice().try_into().unwrap())
        }
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(Error::WrongKey)
    }
}

/// Read an OpenSSH private key file. Passphrase-protected keys need
/// `passphrase`; without one they give [`Error::KeyLocked`].
pub fn parse_private(text: &str, passphrase: Option<&[u8]>) -> Result<SecretKey> {
    let (seed, _) = parse_private_ed25519(text, passphrase)?;
    Ok(SecretKey::from_ed25519_seed(&seed))
}

/// Read an OpenSSH ed25519 private key file: its 32-byte seed and public
/// key, for signing. Passphrase-protected keys need `passphrase`.
pub fn parse_private_ed25519(text: &str, passphrase: Option<&[u8]>) -> Result<(Zeroizing<[u8; 32]>, [u8; 32])> {
    let c = container(text)?;
    let mut private = Zeroizing::new(c.private.clone());
    if c.cipher != "none" {
        let Some(pass) = passphrase else { return Err(Error::KeyLocked) };
        decrypt(&c, pass, &mut private)?;
    } else if c.kdf != "none" {
        return Err(invalid_private());
    }
    let mut w = Wire(&private);
    let (c1, c2) = (w.u32(), w.u32());
    if c1.is_none() || c1 != c2 {
        // The check words differ when the passphrase is wrong.
        return Err(if c.cipher == "none" { invalid_private() } else { Error::WrongKey });
    }
    let algo = w.string().ok_or_else(invalid_private)?;
    if algo != b"ssh-ed25519" {
        return Err(Error::InvalidArgument(format!(
            "{} keys cannot decrypt; Lode uses ed25519 SSH keys",
            String::from_utf8_lossy(algo)
        )));
    }
    let pk: &[u8; 32] = w.string().and_then(|k| k.try_into().ok()).ok_or_else(invalid_private)?;
    let sk = w.string().filter(|k| k.len() == 64).ok_or_else(invalid_private)?;
    if &sk[32..] != pk {
        return Err(Error::InvalidArgument("SSH key file is inconsistent".into()));
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&sk[..32]);
    let secret = SecretKey::from_ed25519_seed(&seed);
    // The file's public half must belong to its private half and to the
    // public key stored in the clear.
    let mut pubw = Wire(&c.public_blob);
    let outer_pk = (pubw.string() == Some(b"ssh-ed25519".as_slice())).then(|| pubw.string()).flatten();
    if outer_pk != Some(pk.as_slice()) || secret.public() != PublicKey::from_ed25519(pk)? {
        return Err(Error::InvalidArgument("SSH key file is inconsistent".into()));
    }
    let _ = w.string(); // comment
    let rest = w.bytes(w.0.len()).unwrap_or_default();
    if rest.iter().enumerate().any(|(i, &b)| b as usize != i + 1) {
        return Err(invalid_private());
    }
    // The seed must give the stored public key (RFC 8032).
    if crate::crypto::ed25519::public_key(&seed) != *pk {
        return Err(Error::InvalidArgument("SSH key file is inconsistent".into()));
    }
    let pk = *pk;
    private.zeroize();
    drop(secret);
    Ok((seed, pk))
}

/// Whether an OpenSSH private key file needs a passphrase (`None` when the
/// text is not an OpenSSH private key).
pub fn private_needs_passphrase(text: &str) -> Option<bool> {
    if !looks_like_private(text) {
        return None;
    }
    container(text).ok().map(|c| c.cipher != "none")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{unlock, Credential, DataKey, KeySlot};

    // Keys made by `ssh-keygen -t ed25519 -C lode-corpus` for the golden
    // corpus (test keys, not secret); the second has a passphrase.
    const PLAIN: &str = include_str!("../tests/corpus/keys/ssh_plain");
    const PLAIN_PUB: &str = include_str!("../tests/corpus/keys/ssh_plain.pub");
    const LOCKED: &str = include_str!("../tests/corpus/keys/ssh_locked");
    const LOCKED_PUB: &str = include_str!("../tests/corpus/keys/ssh_locked.pub");
    const PASS: &[u8] = b"lode corpus passphrase";

    #[test]
    fn ssh_key_opens_what_its_public_key_locked() {
        let pubk = parse_public(PLAIN_PUB).unwrap();
        assert_eq!(pubk.comment, "lode-corpus");
        assert!(pubk.fingerprint.starts_with("SHA256:") && pubk.fingerprint.len() == 7 + 43);
        assert_eq!(PublicKey::parse(PLAIN_PUB).unwrap(), pubk.key);
        let id = [4u8; 16];
        let dk = DataKey::generate().unwrap();
        let slot = KeySlot::new_recipient(&dk, &pubk.key, &id).unwrap();
        let secret = SecretKey::parse_file(PLAIN).unwrap();
        assert!(unlock(std::slice::from_ref(&slot), &[Credential::Secret(secret)], &id).is_ok());
        let other = SecretKey::parse_file_with_passphrase(LOCKED, Some(PASS)).unwrap();
        assert_eq!(other.public(), parse_public(LOCKED_PUB).unwrap().key);
        assert!(unlock(&[slot], &[Credential::Secret(other)], &id).is_err());
    }

    #[test]
    fn locked_keys_need_the_right_passphrase() {
        assert_eq!(private_needs_passphrase(LOCKED), Some(true));
        assert_eq!(private_needs_passphrase(PLAIN), Some(false));
        assert_eq!(private_needs_passphrase("lodesk1abc"), None);
        assert!(matches!(SecretKey::parse_file(LOCKED), Err(Error::KeyLocked)));
        assert!(matches!(SecretKey::parse_file_with_passphrase(LOCKED, Some(b"nope")), Err(Error::WrongKey)));
    }

    #[test]
    fn rejects_other_key_types_and_junk() {
        let rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7 test";
        assert!(parse_public(rsa).is_err());
        assert!(parse_public("ssh-ed25519 AAAA").is_err());
        assert!(PublicKey::parse("hello").is_err());
        assert!(looks_like_public("ssh-ed25519 AAAA x"));
        assert!(!looks_like_public("lodepk1abc"));
        let mut broken = PLAIN.to_string();
        broken.insert(60, '!');
        assert!(SecretKey::parse_file(&broken).is_err());
    }

    /// Keys made by the real `ssh-keygen` with every cipher it offers for
    /// key files. Skipped when OpenSSH is not installed.
    #[test]
    fn real_ssh_keygen_keys_with_every_cipher() {
        let dir = crate::tmp::tempdir().unwrap();
        let make = |name: &str, pass: &str, cipher: Option<&str>| {
            let mut cmd = std::process::Command::new("ssh-keygen");
            cmd.args(["-q", "-t", "ed25519", "-C", "demo", "-N", pass, "-f"]).arg(dir.path().join(name));
            if let Some(c) = cipher {
                cmd.args(["-Z", c]);
            }
            cmd.stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
            cmd.status().is_ok_and(|s| s.success())
        };
        if !make("plain", "", None) {
            eprintln!("ssh-keygen not available; skipped");
            return;
        }
        let read = |n: &str| std::fs::read_to_string(dir.path().join(n)).unwrap();
        let pubk = PublicKey::parse(&read("plain.pub")).unwrap();
        assert_eq!(SecretKey::parse_file(&read("plain")).unwrap().public(), pubk);
        let ciphers = [
            "aes256-ctr",
            "aes128-ctr",
            "aes192-ctr",
            "aes128-cbc",
            "aes256-cbc",
            "aes128-gcm@openssh.com",
            "aes256-gcm@openssh.com",
            "chacha20-poly1305@openssh.com",
        ];
        let mut tried = 0;
        for c in ciphers {
            let name = c.replace('@', "_");
            if !make(&name, "correct horse", Some(c)) {
                continue; // this OpenSSH build does not offer it
            }
            tried += 1;
            let text = read(&name);
            let want = PublicKey::parse(&read(&format!("{name}.pub"))).unwrap();
            let sk = SecretKey::parse_file_with_passphrase(&text, Some(b"correct horse"))
                .unwrap_or_else(|e| panic!("{c}: {e}"));
            assert_eq!(sk.public(), want, "{c}");
            assert!(
                matches!(SecretKey::parse_file_with_passphrase(&text, Some(b"wrong")), Err(Error::WrongKey)),
                "{c}"
            );
            assert_eq!(parse_public(&read(&format!("{name}.pub"))).unwrap().comment, "demo");
        }
        assert!(tried >= 3, "only {tried} ciphers could be tested");
    }
}
