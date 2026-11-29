//! SSH ed25519 keys as recipients.
//!
//! An `ssh-ed25519` public key (a line from `~/.ssh/id_ed25519.pub` or
//! `authorized_keys`) can be used wherever a `lodepk1…` key is accepted: the
//! Ed25519 point is mapped to its X25519 (Montgomery) form, the same way
//! `age` and libsodium do, and the archive gets an ordinary public-key slot.
//! The matching OpenSSH private key file, optionally protected with a
//! passphrase, opens it. The archive does not record which key was used.
//!
//! Only ed25519 keys work this way: RSA and ECDSA keys cannot do an X25519
//! key exchange.

use std::path::{Path, PathBuf};

use ssh_key::{HashAlg, PrivateKey};
use zeroize::Zeroizing;

use crate::crypto::{PublicKey, SecretKey};
use crate::error::{Error, Result};

const PRIVATE_PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";

/// True for text that looks like an OpenSSH public key line, of any type.
pub fn looks_like_public(s: &str) -> bool {
    let s = s.trim_start();
    ["ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-"].iter().any(|p| s.starts_with(p))
}

/// True for the contents of an OpenSSH private key file.
pub fn looks_like_private(text: &str) -> bool {
    text.trim_start().starts_with(PRIVATE_PEM)
}

/// A parsed SSH public key: the recipient and a short label for people.
#[derive(Debug, Clone)]
pub struct SshPublic {
    pub key: PublicKey,
    /// The key's comment (often `user@host`), may be empty.
    pub comment: String,
    /// `SHA256:…`, as `ssh-keygen -l` prints it.
    pub fingerprint: String,
}

/// Parse one `ssh-ed25519 AAAA… comment` line.
pub fn parse_public(line: &str) -> Result<SshPublic> {
    let line = line.trim();
    let pk = ssh_key::PublicKey::from_openssh(line)
        .map_err(|_| Error::InvalidArgument("not a valid SSH public key".into()))?;
    let Some(ed) = pk.key_data().ed25519() else {
        return Err(Error::InvalidArgument(format!(
            "{} keys cannot encrypt; use an ed25519 key (ssh-keygen -t ed25519)",
            pk.algorithm().as_str()
        )));
    };
    Ok(SshPublic {
        key: PublicKey::from_ed25519(&ed.0)?,
        comment: pk.comment().to_string(),
        fingerprint: pk.fingerprint(HashAlg::Sha256).to_string(),
    })
}

/// Read an OpenSSH private key file. Passphrase-protected keys need
/// `passphrase`; without one they give [`Error::KeyLocked`].
pub fn parse_private(text: &str, passphrase: Option<&[u8]>) -> Result<SecretKey> {
    let key = PrivateKey::from_openssh(text.trim())
        .map_err(|_| Error::InvalidArgument("not a valid OpenSSH private key".into()))?;
    let key = if key.is_encrypted() {
        match passphrase {
            None => return Err(Error::KeyLocked),
            Some(p) => key.decrypt(p).map_err(|_| Error::WrongKey)?,
        }
    } else {
        key
    };
    let Some(pair) = key.key_data().ed25519() else {
        return Err(Error::InvalidArgument(format!(
            "{} keys cannot decrypt; Lode uses ed25519 SSH keys",
            key.algorithm().as_str()
        )));
    };
    let seed = Zeroizing::new(pair.private.to_bytes());
    let sk = SecretKey::from_ed25519_seed(&seed);
    // The file's public half must belong to its private half.
    if sk.public() != PublicKey::from_ed25519(&pair.public.0)? {
        return Err(Error::InvalidArgument("SSH key file is inconsistent".into()));
    }
    Ok(sk)
}

/// An ed25519 private key file found on disk.
#[derive(Debug, Clone)]
pub struct Identity {
    pub path: PathBuf,
    /// Protected with a passphrase.
    pub encrypted: bool,
    pub comment: String,
}

impl Identity {
    /// Load the key; `passphrase` is used only if the file needs one.
    pub fn load(&self, passphrase: Option<&[u8]>) -> Result<SecretKey> {
        let text = Zeroizing::new(
            std::fs::read_to_string(&self.path).map_err(|e| Error::PathIo { path: self.path.clone(), err: e })?,
        );
        parse_private(&text, passphrase)
    }
}

/// The ed25519 private keys in an SSH directory (normally `~/.ssh`), sorted
/// with `id_ed25519` first. Other key types and unreadable files are skipped.
pub fn find_identities(dir: &Path) -> Vec<Identity> {
    let Ok(rd) = std::fs::read_dir(dir) else { return Vec::new() };
    let mut found = Vec::new();
    for e in rd.flatten() {
        let path = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if name.ends_with(".pub") || name.starts_with("known_hosts") || name == "config" || name == "authorized_keys" {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&path) else { continue };
        if !meta.is_file() || meta.len() > 64 * 1024 {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path).map(Zeroizing::new) else { continue };
        if !looks_like_private(&text) {
            continue;
        }
        // The public half is readable without the passphrase.
        let Ok(key) = PrivateKey::from_openssh(text.trim()) else { continue };
        if key.public_key().key_data().ed25519().is_none() {
            continue;
        }
        // A locked key keeps its comment in the encrypted part: take the one
        // from the matching .pub file.
        let mut comment = key.comment().to_string();
        if comment.is_empty() {
            let pub_path = dir.join(format!("{name}.pub"));
            if let Some(p) = std::fs::read_to_string(pub_path).ok().and_then(|t| parse_public(&t).ok()) {
                comment = p.comment;
            }
        }
        found.push(Identity { path, encrypted: key.is_encrypted(), comment });
    }
    found.sort_by_key(|i| (i.path.file_name().is_none_or(|n| n != "id_ed25519"), i.path.clone()));
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{unlock, Credential, DataKey, KeySlot};
    use ssh_key::private::Ed25519Keypair;
    use ssh_key::LineEnding;

    fn keypair(seed: u8) -> PrivateKey {
        let mut k = PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]));
        k.set_comment("test@lode");
        k
    }

    #[test]
    fn ssh_key_opens_what_its_public_key_locked() {
        let sk = keypair(7);
        let line = sk.public_key().to_openssh().unwrap();
        let pem = sk.to_openssh(LineEnding::LF).unwrap();
        let pubk = parse_public(&line).unwrap();
        assert_eq!(pubk.comment, "test@lode");
        assert!(pubk.fingerprint.starts_with("SHA256:"));
        // Same key in Lode's own text form works too.
        assert_eq!(PublicKey::parse(&line).unwrap(), pubk.key);

        let id = [4u8; 16];
        let dk = DataKey::generate().unwrap();
        let slot = KeySlot::new_recipient(&dk, &pubk.key, &id).unwrap();
        let secret = SecretKey::parse_file(&pem).unwrap();
        assert!(unlock(std::slice::from_ref(&slot), &[Credential::Secret(secret)], &id).is_ok());
        let other = SecretKey::parse_file(&keypair(8).to_openssh(LineEnding::LF).unwrap()).unwrap();
        assert!(unlock(&[slot], &[Credential::Secret(other)], &id).is_err());
    }

    #[test]
    fn rejects_other_key_types_and_junk() {
        let rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7 test";
        assert!(parse_public(rsa).is_err());
        assert!(parse_public("ssh-ed25519 AAAA").is_err());
        assert!(PublicKey::parse("hello").is_err());
        assert!(looks_like_public("ssh-ed25519 AAAA x"));
        assert!(!looks_like_public("lodepk1abc"));
    }

    #[test]
    fn finds_keys_in_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let sk = keypair(9);
        std::fs::write(dir.path().join("work"), sk.to_openssh(LineEnding::LF).unwrap()).unwrap();
        std::fs::write(dir.path().join("id_ed25519"), keypair(10).to_openssh(LineEnding::LF).unwrap()).unwrap();
        std::fs::write(dir.path().join("id_ed25519.pub"), sk.public_key().to_openssh().unwrap()).unwrap();
        std::fs::write(dir.path().join("known_hosts"), "x").unwrap();
        std::fs::write(dir.path().join("notes"), "not a key").unwrap();
        let ids = find_identities(dir.path());
        assert_eq!(ids.len(), 2);
        assert!(ids[0].path.ends_with("id_ed25519"));
        assert!(!ids[0].encrypted);
        assert!(ids[1].load(None).is_ok());
    }

    /// Keys made by the real `ssh-keygen`, with and without a passphrase.
    /// Skipped when OpenSSH is not installed.
    #[test]
    fn real_ssh_keygen_keys() {
        let dir = tempfile::tempdir().unwrap();
        let make = |name: &str, pass: &str| {
            std::process::Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-C", "demo", "-N", pass, "-f"])
                .arg(dir.path().join(name))
                .status()
                .is_ok_and(|s| s.success())
        };
        if !make("plain", "") || !make("locked", "correct horse") {
            eprintln!("ssh-keygen not available; skipped");
            return;
        }
        let read = |n: &str| std::fs::read_to_string(dir.path().join(n)).unwrap();
        for (name, pass) in [("plain", None), ("locked", Some(&b"correct horse"[..]))] {
            let pubk = PublicKey::parse(&read(&format!("{name}.pub"))).unwrap();
            let sk = SecretKey::parse_file_with_passphrase(&read(name), pass).unwrap();
            assert_eq!(sk.public(), pubk, "{name}");
        }
        assert!(matches!(SecretKey::parse_file(&read("locked")), Err(Error::KeyLocked)));
        assert!(matches!(SecretKey::parse_file_with_passphrase(&read("locked"), Some(b"nope")), Err(Error::WrongKey)));
        let ids = find_identities(dir.path());
        assert_eq!(ids.len(), 2);
        assert!(ids.iter().any(|i| i.encrypted && i.comment == "demo"));
    }
}
