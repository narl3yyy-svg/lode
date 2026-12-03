//! Encryption and key management.
//!
//! * Every encrypted archive has one random 256-bit **data key**.
//! * The data key is stored in one or more **key slots** in the header, each
//!   wrapping it with XChaCha20-Poly1305 under a key-encryption key (KEK):
//!   - *password slots* derive the KEK with **Argon2id** (memory hard);
//!   - *recipient slots* derive it from an **X25519** exchange with an
//!     ephemeral key, so anyone holding the public key can create archives that
//!     only the secret-key holder can read (useful for backup servers). The
//!     public key is a `lodepk1…` key or an `ssh-ed25519` key (see [`crate::ssh`]).
//! * Independent sub-keys are derived from the data key with BLAKE3's
//!   `derive_key` for record encryption, chunk identifiers (keyed hashing) and
//!   the chunker gear table.
//! * Every record payload is sealed with XChaCha20-Poly1305 using a random
//!   192-bit nonce, and the record header plus archive id are bound as
//!   associated data. Tampering, truncation or swapping records between
//!   archives is detected.

use crate::zeroize::{Zeroize, Zeroizing};
pub mod aes;
pub mod argon2;
pub mod base64;
pub mod bcrypt;
pub mod blake2b;
mod blowfish_tables;
pub mod chacha;
pub mod ct;
pub mod ed25519;
pub mod sha2;
#[cfg(test)]
mod wycheproof;
pub mod x25519;

use chacha::{xchacha20poly1305_open, xchacha20poly1305_seal};

use crate::bytes::{ByteReader, ByteWriter};
use crate::error::{Error, Result};

pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

const CTX_RECORD: &str = "lode 2026-11 v1 record encryption key";
const CTX_CHUNK_ID: &str = "lode 2026-11 v1 chunk identifier key";
const CTX_GEAR: &str = "lode 2026-11 v1 chunker gear seed";
const CTX_GEAR_PLAIN: &str = "lode 2026-11 v1 public chunker gear seed";
const CTX_X25519: &str = "lode 2026-11 v1 x25519 key wrapping";

/// Fill a buffer with operating-system randomness.
pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    crate::sys::random(buf).map_err(|e| Error::Io(std::io::Error::other(format!("no system randomness: {e}"))))
}

pub fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut a = [0u8; N];
    random_bytes(&mut a)?;
    Ok(a)
}

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for KdfParams {
    /// 256 MiB, 3 passes, 4 lanes: roughly 0.5–1 s on a modern desktop.
    fn default() -> Self {
        Self { m_kib: 256 * 1024, t: 3, p: 4 }
    }
}

impl KdfParams {
    /// Upper bounds a reader accepts, so a hostile archive cannot make us
    /// allocate unbounded memory or spin forever.
    pub const MAX_M_KIB: u32 = 4 * 1024 * 1024;
    pub const MAX_T: u32 = 64;
    pub const MAX_P: u32 = 64;

    pub fn validate(&self) -> Result<()> {
        if self.m_kib < 8 * self.p.max(1)
            || self.m_kib > Self::MAX_M_KIB
            || self.t == 0
            || self.t > Self::MAX_T
            || self.p == 0
            || self.p > Self::MAX_P
        {
            return Err(Error::InvalidArgument(format!(
                "Argon2 parameters out of range: m={} KiB t={} p={}",
                self.m_kib, self.t, self.p
            )));
        }
        Ok(())
    }

    fn derive(&self, password: &[u8], salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
        self.validate()?;
        let mut out = Zeroizing::new([0u8; 32]);
        argon2::argon2id(password, salt, &[], &[], self.m_kib, self.t, self.p, &mut *out);
        Ok(out)
    }
}

/// The archive's random data key.
#[derive(Clone)]
pub struct DataKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for DataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DataKey(..)")
    }
}

impl DataKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(Zeroizing::new(random_array()?)))
    }

    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(Zeroizing::new(b))
    }
}

/// Sub-keys derived from the data key (or public constants when unencrypted).
#[derive(Clone)]
pub struct Keys {
    record: Option<Zeroizing<[u8; 32]>>,
    chunk_id: Option<Zeroizing<[u8; 32]>>,
    gear: Zeroizing<[u8; 32]>,
}

impl Keys {
    /// Keys for an unencrypted archive.
    pub fn plain() -> Self {
        Self { record: None, chunk_id: None, gear: Zeroizing::new(crate::blake3::derive_key(CTX_GEAR_PLAIN, b"")) }
    }

    pub fn from_data_key(dk: &DataKey) -> Self {
        Self {
            record: Some(Zeroizing::new(crate::blake3::derive_key(CTX_RECORD, &dk.0[..]))),
            chunk_id: Some(Zeroizing::new(crate::blake3::derive_key(CTX_CHUNK_ID, &dk.0[..]))),
            gear: Zeroizing::new(crate::blake3::derive_key(CTX_GEAR, &dk.0[..])),
        }
    }

    pub fn encrypted(&self) -> bool {
        self.record.is_some()
    }

    pub fn gear_seed(&self) -> &[u8; 32] {
        &self.gear
    }

    /// Chunk identifier: BLAKE3, keyed when the archive is encrypted.
    pub fn chunk_id(&self, data: &[u8]) -> [u8; 32] {
        let h = match &self.chunk_id {
            Some(k) => {
                let mut hasher = crate::blake3::Hasher::new_keyed(k);
                if data.len() >= 1 << 20 {
                    hasher.update_parallel(data);
                } else {
                    hasher.update(data);
                }
                hasher.finalize()
            }
            None => {
                if data.len() >= 1 << 20 {
                    crate::blake3::Hasher::new().update_parallel(data).finalize()
                } else {
                    crate::blake3::hash(data)
                }
            }
        };
        *h.as_bytes()
    }

    /// Encrypt `buf[start..]` in place and append the tag. `buf[start-24..start]`
    /// must be reserved for the nonce, which is filled here.
    pub fn seal_in_place(&self, buf: &mut Vec<u8>, start: usize, aad: &[u8]) -> Result<()> {
        let key = self.record.as_ref().ok_or_else(|| Error::InvalidArgument("archive is not encrypted".into()))?;
        let nonce: [u8; NONCE_LEN] = random_array()?;
        buf[start - NONCE_LEN..start].copy_from_slice(&nonce);
        let tag = xchacha20poly1305_seal(key, &nonce, aad, &mut buf[start..]);
        buf.extend_from_slice(&tag);
        Ok(())
    }

    /// Like [`Self::open`], but in place: `sealed` becomes the plaintext,
    /// without a second buffer of its size.
    pub fn open_in_place(&self, sealed: &mut Vec<u8>, aad: &[u8], what: &str) -> Result<()> {
        let key = self.record.as_ref().ok_or(Error::KeyRequired)?;
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return Err(Error::AuthFailed(format!("{what}: too short")));
        }
        let ct_end = sealed.len() - TAG_LEN;
        let nonce: [u8; NONCE_LEN] = sealed[..NONCE_LEN].try_into().unwrap();
        let tag: [u8; TAG_LEN] = sealed[ct_end..].try_into().unwrap();
        if !xchacha20poly1305_open(key, &nonce, aad, &mut sealed[NONCE_LEN..ct_end], &tag) {
            return Err(Error::AuthFailed(what.to_string()));
        }
        sealed.truncate(ct_end);
        sealed.drain(..NONCE_LEN);
        Ok(())
    }

    /// Decrypt `nonce || ciphertext || tag` and return the plaintext.
    pub fn open(&self, sealed: &[u8], aad: &[u8], what: &str) -> Result<Vec<u8>> {
        let key = self.record.as_ref().ok_or(Error::KeyRequired)?;
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return Err(Error::AuthFailed(format!("{what}: too short")));
        }
        let (nonce, rest) = sealed.split_at(NONCE_LEN);
        let (ct, tag) = rest.split_at(rest.len() - TAG_LEN);
        let mut out = ct.to_vec();
        let (nonce, tag) = (nonce.try_into().unwrap(), tag.try_into().unwrap());
        if !xchacha20poly1305_open(key, nonce, aad, &mut out, tag) {
            return Err(Error::AuthFailed(what.to_string()));
        }
        Ok(out)
    }
}

fn wrap(kek: &[u8; 32], dk: &DataKey, aad: &[u8]) -> Result<([u8; NONCE_LEN], [u8; 48])> {
    let nonce: [u8; NONCE_LEN] = random_array()?;
    let mut buf = *dk.0;
    let tag = xchacha20poly1305_seal(kek, &nonce, aad, &mut buf);
    let mut out = [0u8; 48];
    out[..32].copy_from_slice(&buf);
    out[32..].copy_from_slice(&tag);
    buf.zeroize();
    Ok((nonce, out))
}

fn unwrap(kek: &[u8; 32], nonce: &[u8; NONCE_LEN], wrapped: &[u8; 48], aad: &[u8]) -> Option<DataKey> {
    let mut buf = Zeroizing::new([0u8; 32]);
    buf.copy_from_slice(&wrapped[..32]);
    let tag: &[u8; 16] = wrapped[32..].try_into().unwrap();
    xchacha20poly1305_open(kek, nonce, aad, &mut buf[..], tag).then_some(DataKey(buf))
}

/// A key slot stored in the archive header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySlot {
    Password { kdf: KdfParams, salt: [u8; 16], nonce: [u8; NONCE_LEN], wrapped: [u8; 48] },
    Recipient { ephemeral: [u8; 32], nonce: [u8; NONCE_LEN], wrapped: [u8; 48] },
}

const SLOT_PASSWORD: u8 = 1;
const SLOT_RECIPIENT: u8 = 2;

impl KeySlot {
    fn aad(archive_id: &[u8; 16], prefix: &[u8]) -> Vec<u8> {
        let mut a = Vec::with_capacity(16 + prefix.len() + 16);
        a.extend_from_slice(b"lode key slot v1");
        a.extend_from_slice(archive_id);
        a.extend_from_slice(prefix);
        a
    }

    fn password_prefix(kdf: &KdfParams, salt: &[u8; 16]) -> Vec<u8> {
        let mut w = ByteWriter::new();
        w.u8(SLOT_PASSWORD);
        w.u32(kdf.m_kib);
        w.u32(kdf.t);
        w.u32(kdf.p);
        w.raw(salt);
        w.into_inner()
    }

    fn recipient_prefix(eph: &[u8; 32], recipient: &[u8; 32]) -> Vec<u8> {
        let mut w = ByteWriter::new();
        w.u8(SLOT_RECIPIENT);
        w.raw(eph);
        w.raw(recipient);
        w.into_inner()
    }

    pub fn new_password(dk: &DataKey, password: &[u8], kdf: KdfParams, archive_id: &[u8; 16]) -> Result<Self> {
        let salt: [u8; 16] = random_array()?;
        let kek = kdf.derive(password, &salt)?;
        let aad = Self::aad(archive_id, &Self::password_prefix(&kdf, &salt));
        let (nonce, wrapped) = wrap(&kek, dk, &aad)?;
        Ok(KeySlot::Password { kdf, salt, nonce, wrapped })
    }

    pub fn new_recipient(dk: &DataKey, recipient: &PublicKey, archive_id: &[u8; 16]) -> Result<Self> {
        let eph_secret = Zeroizing::new(random_array::<32>()?);
        let eph_pub = x25519::x25519_base(&eph_secret);
        let shared = Zeroizing::new(x25519::x25519(&eph_secret, &recipient.0));
        if ct::all_zero(&shared[..]) {
            return Err(Error::InvalidArgument("invalid recipient public key".into()));
        }
        let kek = Self::x25519_kek(&shared, &eph_pub, &recipient.0);
        let aad = Self::aad(archive_id, &Self::recipient_prefix(&eph_pub, &recipient.0));
        let (nonce, wrapped) = wrap(&kek, dk, &aad)?;
        Ok(KeySlot::Recipient { ephemeral: eph_pub, nonce, wrapped })
    }

    fn x25519_kek(shared: &[u8; 32], eph: &[u8; 32], recipient: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        let mut material = Zeroizing::new([0u8; 96]);
        material[..32].copy_from_slice(shared);
        material[32..64].copy_from_slice(eph);
        material[64..].copy_from_slice(recipient);
        Zeroizing::new(crate::blake3::derive_key(CTX_X25519, &material[..]))
    }

    pub fn kind_name(&self) -> &'static str {
        match self {
            KeySlot::Password { .. } => "password",
            KeySlot::Recipient { .. } => "public key",
        }
    }

    /// Try to open this slot with a credential.
    pub fn try_unlock(&self, cred: &Credential, archive_id: &[u8; 16]) -> Result<Option<DataKey>> {
        match (self, cred) {
            (KeySlot::Password { kdf, salt, nonce, wrapped }, Credential::Password(pw)) => {
                let kek = kdf.derive(pw, salt)?;
                let aad = Self::aad(archive_id, &Self::password_prefix(kdf, salt));
                Ok(unwrap(&kek, nonce, wrapped, &aad))
            }
            (KeySlot::Recipient { ephemeral, nonce, wrapped }, Credential::Secret(sk)) => {
                let mine = x25519::x25519_base(&sk.0);
                let shared = Zeroizing::new(x25519::x25519(&sk.0, ephemeral));
                if ct::all_zero(&shared[..]) {
                    return Ok(None);
                }
                let kek = Self::x25519_kek(&shared, ephemeral, &mine);
                let aad = Self::aad(archive_id, &Self::recipient_prefix(ephemeral, &mine));
                Ok(unwrap(&kek, nonce, wrapped, &aad))
            }
            _ => Ok(None),
        }
    }

    pub fn encode(&self, w: &mut ByteWriter) {
        match self {
            KeySlot::Password { kdf, salt, nonce, wrapped } => {
                w.u8(SLOT_PASSWORD);
                w.u32(kdf.m_kib);
                w.u32(kdf.t);
                w.u32(kdf.p);
                w.raw(salt);
                w.raw(nonce);
                w.raw(wrapped);
            }
            KeySlot::Recipient { ephemeral, nonce, wrapped } => {
                w.u8(SLOT_RECIPIENT);
                w.raw(ephemeral);
                w.raw(nonce);
                w.raw(wrapped);
            }
        }
    }

    pub fn decode(r: &mut ByteReader<'_>) -> Result<Self> {
        match r.u8()? {
            SLOT_PASSWORD => {
                let kdf = KdfParams { m_kib: r.u32()?, t: r.u32()?, p: r.u32()? };
                Ok(KeySlot::Password { kdf, salt: r.array()?, nonce: r.array()?, wrapped: r.array()? })
            }
            SLOT_RECIPIENT => Ok(KeySlot::Recipient { ephemeral: r.array()?, nonce: r.array()?, wrapped: r.array()? }),
            k => Err(Error::corrupt(format!("unknown key slot type {k}"))),
        }
    }
}

/// Something that can unlock an archive.
pub enum Credential {
    Password(Zeroizing<Vec<u8>>),
    Secret(SecretKey),
    /// The archive's data key itself, as returned in
    /// [`crate::writer::Summary::data_key`]: lets the program that just wrote
    /// an archive read it back without the password or secret key.
    DataKey(DataKey),
}

/// Try every credential against every slot.
pub fn unlock(slots: &[KeySlot], creds: &[Credential], archive_id: &[u8; 16]) -> Result<DataKey> {
    if creds.is_empty() {
        return Err(Error::KeyRequired);
    }
    if let Some(dk) = creds.iter().find_map(|c| match c {
        Credential::DataKey(dk) => Some(dk.clone()),
        _ => None,
    }) {
        return Ok(dk);
    }
    for cred in creds {
        for slot in slots {
            if let Some(dk) = slot.try_unlock(cred, archive_id)? {
                return Ok(dk);
            }
        }
    }
    Err(Error::WrongKey)
}

// ---------------------------------------------------------------------------
// Public-key text format

const PK_PREFIX: &str = "lodepk1";
const SK_PREFIX: &str = "lodesk1";

/// X25519 public key of a recipient.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PublicKey(pub [u8; 32]);

/// X25519 secret key.
#[derive(Clone)]
pub struct SecretKey(Zeroizing<[u8; 32]>);

fn key_check(prefix: &str, key: &[u8; 32]) -> [u8; 4] {
    let mut h = crate::blake3::Hasher::new();
    h.update(b"lode key checksum");
    h.update(prefix.as_bytes());
    h.update(key);
    let mut c = [0u8; 4];
    c.copy_from_slice(&h.finalize().as_bytes()[..4]);
    c
}

fn encode_key(prefix: &str, key: &[u8; 32]) -> String {
    let mut b = key.to_vec();
    b.extend_from_slice(&key_check(prefix, key));
    let hex = Zeroizing::new(ct::hex_encode(&b));
    b.zeroize();
    let mut text = String::with_capacity(prefix.len() + hex.len());
    text.push_str(prefix);
    text.push_str(&hex);
    text
}

fn decode_key(prefix: &str, s: &str) -> Result<[u8; 32]> {
    decode_key_bytes(prefix, s.as_bytes())
}

fn decode_key_bytes(prefix: &str, s: &[u8]) -> Result<[u8; 32]> {
    // Constant time in the key characters: the text may be a secret key.
    let s = ct::trim(s);
    let body = s
        .strip_prefix(prefix.as_bytes())
        .ok_or_else(|| Error::InvalidArgument(format!("key must start with {prefix}")))?;
    let bytes = Zeroizing::new(ct::hex_decode(body).unwrap_or_default());
    if bytes.len() != 36 {
        return Err(Error::InvalidArgument("malformed key".into()));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes[..32]);
    if !ct::eq(&bytes[32..], &key_check(prefix, &key)) {
        return Err(Error::InvalidArgument("key checksum mismatch (typo?)".into()));
    }
    Ok(key)
}

impl PublicKey {
    /// Parse a `lodepk1…` key or an `ssh-ed25519 AAAA…` line.
    pub fn parse(s: &str) -> Result<Self> {
        if crate::ssh::looks_like_public(s) {
            return Ok(crate::ssh::parse_public(s)?.key);
        }
        Ok(Self(decode_key(PK_PREFIX, s)?))
    }

    /// The X25519 form of an Ed25519 public key (birational map to the
    /// Montgomery curve). Rejects invalid and small-order points.
    pub fn from_ed25519(ed: &[u8; 32]) -> Result<Self> {
        let bad = || Error::InvalidArgument("invalid ed25519 public key".into());
        x25519::ed25519_to_x25519(ed).map(Self).ok_or_else(bad)
    }
}

impl std::fmt::Display for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&encode_key(PK_PREFIX, &self.0))
    }
}

impl SecretKey {
    pub fn generate() -> Result<Self> {
        Ok(Self(Zeroizing::new(random_array()?)))
    }

    pub fn public(&self) -> PublicKey {
        PublicKey(x25519::x25519_base(&self.0))
    }

    /// Text form, as written to key files.
    pub fn to_text(&self) -> Zeroizing<String> {
        Zeroizing::new(encode_key(SK_PREFIX, &self.0))
    }

    /// The X25519 secret matching [`PublicKey::from_ed25519`]: the first half
    /// of SHA-512 of the Ed25519 seed (clamped when used).
    pub fn from_ed25519_seed(seed: &[u8; 32]) -> Self {
        let h = Zeroizing::new(sha2::sha512(seed));
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&h[..32]);
        Self(k)
    }

    /// Parse a key file: a Lode key file (`lodesk1…`) or an OpenSSH ed25519
    /// private key without a passphrase.
    pub fn parse_file(contents: &str) -> Result<Self> {
        Self::parse_file_with_passphrase(contents, None)
    }

    /// Like [`Self::parse_file`]; `passphrase` unlocks a protected SSH key.
    pub fn parse_file_with_passphrase(contents: &str, passphrase: Option<&[u8]>) -> Result<Self> {
        if crate::ssh::looks_like_private(contents) {
            return crate::ssh::parse_private(contents, passphrase);
        }
        // Line breaks are layout, not key material: only their positions are
        // made public, so finding the key line does not scan the key itself
        // with branches.
        let prefix = SK_PREFIX.as_bytes();
        let line = contents
            .as_bytes()
            .split(|&c| ct::public(c == b'\n'))
            .map(ct::trim)
            .find(|l| l.len() >= prefix.len() && ct::eq(&l[..prefix.len()], prefix))
            .ok_or_else(|| Error::InvalidArgument("no secret key found in key file".into()))?;
        Ok(Self(Zeroizing::new(decode_key_bytes(SK_PREFIX, line)?)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_kdf() -> KdfParams {
        KdfParams { m_kib: 64, t: 1, p: 1 }
    }

    #[test]
    fn password_slot_roundtrip() {
        let id = [9u8; 16];
        let dk = DataKey::generate().unwrap();
        let slot = KeySlot::new_password(&dk, b"hunter2", fast_kdf(), &id).unwrap();
        let mut w = ByteWriter::new();
        slot.encode(&mut w);
        let decoded = KeySlot::decode(&mut ByteReader::new(&w.buf)).unwrap();
        assert_eq!(decoded, slot);
        let good = Credential::Password(Zeroizing::new(b"hunter2".to_vec()));
        let bad = Credential::Password(Zeroizing::new(b"hunter3".to_vec()));
        let got = unlock(std::slice::from_ref(&decoded), &[good], &id).unwrap();
        assert_eq!(*got.0, *dk.0);
        assert!(matches!(unlock(std::slice::from_ref(&decoded), &[bad], &id), Err(Error::WrongKey)));
        // A slot moved to another archive must not open.
        let good = Credential::Password(Zeroizing::new(b"hunter2".to_vec()));
        assert!(unlock(&[decoded], &[good], &[1u8; 16]).is_err());
    }

    #[test]
    fn recipient_slot_roundtrip() {
        let id = [3u8; 16];
        let dk = DataKey::generate().unwrap();
        let sk = SecretKey::generate().unwrap();
        let pk = PublicKey::parse(&sk.public().to_string()).unwrap();
        let slot = KeySlot::new_recipient(&dk, &pk, &id).unwrap();
        let sk2 = SecretKey::parse_file(&format!("# comment\n{}\n", *sk.to_text())).unwrap();
        let got = unlock(std::slice::from_ref(&slot), &[Credential::Secret(sk2)], &id).unwrap();
        assert_eq!(*got.0, *dk.0);
        let other = SecretKey::generate().unwrap();
        assert!(unlock(&[slot], &[Credential::Secret(other)], &id).is_err());
    }

    #[test]
    fn key_text_detects_typos() {
        let pk = SecretKey::generate().unwrap().public().to_string();
        let mut chars: Vec<char> = pk.chars().collect();
        let i = 12;
        chars[i] = if chars[i] == '0' { '1' } else { '0' };
        let typo: String = chars.into_iter().collect();
        assert!(PublicKey::parse(&typo).is_err());
        assert!(PublicKey::parse("lodepk1zz").is_err());
    }

    #[test]
    fn seal_open() {
        let keys = Keys::from_data_key(&DataKey::generate().unwrap());
        let mut buf = vec![0u8; NONCE_LEN];
        buf.extend_from_slice(b"secret payload");
        keys.seal_in_place(&mut buf, NONCE_LEN, b"aad").unwrap();
        assert_eq!(keys.open(&buf, b"aad", "t").unwrap(), b"secret payload");
        assert!(keys.open(&buf, b"aad2", "t").is_err());
        let last = buf.len() - 1;
        buf[last] ^= 1;
        assert!(keys.open(&buf, b"aad", "t").is_err());
    }

    #[test]
    fn chunk_ids_keyed() {
        let a = Keys::plain().chunk_id(b"x");
        let b = Keys::from_data_key(&DataKey::generate().unwrap()).chunk_id(b"x");
        assert_eq!(a, *crate::blake3::hash(b"x").as_bytes());
        assert_ne!(a, b);
    }

    #[test]
    fn kdf_bounds() {
        assert!(KdfParams { m_kib: 1 << 30, t: 1, p: 1 }.validate().is_err());
        assert!(KdfParams { m_kib: 64, t: 0, p: 1 }.validate().is_err());
        assert!(KdfParams::default().validate().is_ok());
    }
}
