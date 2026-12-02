//! Signing an archive's root hash with an SSH ed25519 key, in OpenSSH's
//! SSHSIG format (PROTOCOL.sshsig), so `ssh-keygen -Y sign` and
//! `ssh-keygen -Y verify` interoperate.
//!
//! What is signed is the archive's root hash, the hash of its index record,
//! which commits to every record (FORMAT.md 3.4): the message is the root
//! hash in lowercase hex followed by a newline, exactly what
//! `lode info --root-hash` prints. So a signature survives `lode repair` and
//! `lode protect`, which do not change any record, and
//!
//! ```text
//! lode info --root-hash a.lode | ssh-keygen -Y verify -f allowed_signers -I me -n lode -s a.lode.sig
//! ```
//!
//! checks it with OpenSSH alone. The namespace is `lode`.

use crate::bytes::ByteWriter;
use crate::crypto::{base64, ed25519, sha2};
use crate::error::{Error, Result};

/// The SSHSIG namespace Lode signs in.
pub const NAMESPACE: &str = "lode";

const MAGIC: &[u8; 6] = b"SSHSIG";
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";

/// The message signed for an archive with this root hash.
pub fn root_hash_message(root_hash: &[u8; 32]) -> Vec<u8> {
    let mut m = crate::crypto::ct::hex_encode(root_hash).into_bytes();
    m.push(b'\n');
    m
}

fn string(w: &mut ByteWriter, s: &[u8]) {
    w.raw(&(s.len() as u32).to_be_bytes());
    w.raw(s);
}

fn public_blob(pk: &[u8; 32]) -> Vec<u8> {
    let mut w = ByteWriter::new();
    string(&mut w, b"ssh-ed25519");
    string(&mut w, pk);
    w.into_inner()
}

/// The data the signature covers (PROTOCOL.sshsig, "Signed Data").
fn signed_data(namespace: &str, hash_alg: &str, digest: &[u8]) -> Vec<u8> {
    let mut w = ByteWriter::new();
    w.raw(MAGIC);
    string(&mut w, namespace.as_bytes());
    string(&mut w, b"");
    string(&mut w, hash_alg.as_bytes());
    string(&mut w, digest);
    w.into_inner()
}

fn digest(hash_alg: &str, message: &[u8]) -> Result<Vec<u8>> {
    match hash_alg {
        "sha512" => Ok(sha2::sha512(message).to_vec()),
        "sha256" => Ok(sha2::sha256(message).to_vec()),
        other => Err(Error::InvalidArgument(format!("unsupported signature hash {other}"))),
    }
}

/// Sign `message` in `namespace` with an ed25519 key (its 32-byte seed),
/// returning the armoured signature, as `ssh-keygen -Y sign` writes it.
pub fn sign(seed: &[u8; 32], namespace: &str, message: &[u8]) -> String {
    let pk = ed25519::public_key(seed);
    let digest = sha2::sha512(message);
    let sig = ed25519::sign(seed, &signed_data(namespace, "sha512", &digest));
    let mut sig_blob = ByteWriter::new();
    string(&mut sig_blob, b"ssh-ed25519");
    string(&mut sig_blob, &sig);
    let mut w = ByteWriter::new();
    w.raw(MAGIC);
    w.raw(&1u32.to_be_bytes());
    string(&mut w, &public_blob(&pk));
    string(&mut w, namespace.as_bytes());
    string(&mut w, b"");
    string(&mut w, b"sha512");
    string(&mut w, &sig_blob.into_inner());
    let b64 = base64::encode(&w.into_inner(), true);
    let mut out = String::from(BEGIN);
    out.push('\n');
    for line in b64.as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(END);
    out.push('\n');
    out
}

/// A parsed SSHSIG signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// The signer's ed25519 public key.
    pub public_key: [u8; 32],
    pub namespace: String,
    pub hash_alg: String,
    signature: [u8; 64],
}

/// Big-endian SSH wire reader.
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(a)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
}

fn bad() -> Error {
    Error::InvalidArgument("not a valid SSH signature".into())
}

/// Parse an armoured SSHSIG signature (ed25519 only).
pub fn parse(text: &str) -> Result<Signature> {
    let body = text.trim().strip_prefix(BEGIN).and_then(|t| t.strip_suffix(END)).ok_or_else(bad)?;
    let raw = base64::decode(body).ok_or_else(bad)?;
    let mut w = Wire(&raw);
    if w.take(6) != Some(MAGIC.as_slice()) || w.u32() != Some(1) {
        return Err(bad());
    }
    let mut pk = Wire(w.string().ok_or_else(bad)?);
    let algo = pk.string().ok_or_else(bad)?;
    if algo != b"ssh-ed25519" {
        return Err(Error::InvalidArgument(format!(
            "{} signatures are not supported; Lode uses ed25519 keys",
            String::from_utf8_lossy(algo)
        )));
    }
    let public_key: [u8; 32] = pk.string().and_then(|k| k.try_into().ok()).ok_or_else(bad)?;
    let namespace = String::from_utf8(w.string().ok_or_else(bad)?.to_vec()).map_err(|_| bad())?;
    let _reserved = w.string().ok_or_else(bad)?;
    let hash_alg = String::from_utf8(w.string().ok_or_else(bad)?.to_vec()).map_err(|_| bad())?;
    let mut s = Wire(w.string().ok_or_else(bad)?);
    if s.string() != Some(b"ssh-ed25519".as_slice()) {
        return Err(bad());
    }
    let signature: [u8; 64] = s.string().and_then(|k| k.try_into().ok()).ok_or_else(bad)?;
    if !w.0.is_empty() || !s.0.is_empty() || !pk.0.is_empty() {
        return Err(bad());
    }
    Ok(Signature { public_key, namespace, hash_alg, signature })
}

impl Signature {
    /// Check the signature over `message` in `namespace`, made by `signer`.
    pub fn verify(&self, signer: &[u8; 32], namespace: &str, message: &[u8]) -> Result<()> {
        if self.public_key != *signer {
            return Err(Error::AuthFailed("the signature was made with a different key".into()));
        }
        if self.namespace != namespace {
            return Err(Error::AuthFailed(format!("the signature is for \"{}\", not \"{namespace}\"", self.namespace)));
        }
        let data = signed_data(namespace, &self.hash_alg, &digest(&self.hash_alg, message)?);
        if !ed25519::verify(signer, &data, &self.signature) {
            return Err(Error::AuthFailed("the signature does not match".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tampering() {
        let seed = [7u8; 32];
        let pk = ed25519::public_key(&seed);
        let msg = root_hash_message(&[0xAB; 32]);
        let text = sign(&seed, NAMESPACE, &msg);
        assert!(text.starts_with(BEGIN) && text.trim_end().ends_with(END));
        assert!(text.lines().all(|l| l.len() <= 70));
        let s = parse(&text).unwrap();
        assert_eq!(s.public_key, pk);
        s.verify(&pk, NAMESPACE, &msg).unwrap();
        assert!(s.verify(&pk, NAMESPACE, b"other\n").is_err());
        assert!(s.verify(&pk, "file", &msg).is_err());
        assert!(s.verify(&ed25519::public_key(&[8; 32]), NAMESPACE, &msg).is_err());
        assert!(parse("-----BEGIN SSH SIGNATURE-----\nAAAA\n-----END SSH SIGNATURE-----").is_err());
    }
}
