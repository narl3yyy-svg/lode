//! Key slot management: add, remove and change passwords and public keys of
//! an encrypted archive, without touching its contents.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use lode::crypto::{Credential, KdfParams, KeySlot, SecretKey};
use lode::keyslots::{add, change_password, list, remove, NewSlot, SlotKind};
use lode::reader::Archive;
use lode::writer::{append, create, Output, WriteOptions};
use lode::zeroize::Zeroizing;

const KDF: KdfParams = KdfParams { m_kib: 1024, t: 1, p: 1 };

fn pw(s: &str) -> Credential {
    Credential::Password(Zeroizing::new(s.as_bytes().to_vec()))
}

fn new_pw(s: &str) -> NewSlot {
    NewSlot::Password(Zeroizing::new(s.as_bytes().to_vec()), KDF)
}

fn contents(a: &Archive) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut m = BTreeMap::new();
    for e in a.view(None).unwrap() {
        let mut v = Vec::new();
        a.copy_contents(&e, &mut v).unwrap();
        m.insert(e.path.clone(), v);
    }
    m
}

/// An encrypted archive with the password "alpha" and two generations (so
/// the file holds two header copies).
fn archive(dir: &Path) -> PathBuf {
    let src = dir.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a.txt"), "first file ".repeat(1000)).unwrap();
    let opts = WriteOptions {
        passwords: vec![Zeroizing::new(b"alpha".to_vec())],
        kdf: KDF,
        recovery_ppm: 30_000,
        ..Default::default()
    };
    let arc = dir.join("k.lode");
    create(Output::Path { path: arc.clone(), overwrite: false }, None, std::slice::from_ref(&src), &opts).unwrap();
    fs::write(src.join("b.txt"), "second file ".repeat(1000)).unwrap();
    append(&arc, std::slice::from_ref(&src), &opts, &[pw("alpha")], false).unwrap();
    arc
}

fn opens(path: &Path, c: Credential) -> bool {
    Archive::open(path, &[c]).is_ok()
}

fn salt_of(path: &Path, index: usize) -> [u8; 16] {
    match &lode::reader::probe(path).unwrap().slots[index] {
        KeySlot::Password { salt, .. } => *salt,
        _ => panic!("not a password slot"),
    }
}

fn file_contains(path: &Path, needle: &[u8]) -> bool {
    fs::read(path).unwrap().windows(needle.len()).any(|w| w == needle)
}

#[test]
fn add_list_change_remove() {
    let dir = lode::tmp::tempdir().unwrap();
    let arc = archive(dir.path());
    let opts = WriteOptions::default();
    let want = contents(&Archive::open(&arc, &[pw("alpha")]).unwrap());
    let id = lode::reader::probe(&arc).unwrap().archive_id;
    let alpha_salt = salt_of(&arc, 0);
    // Both header copies (create and append) hold the slot.
    assert!(file_contains(&arc, &alpha_salt));

    // Add a password and a public key, with the old password.
    let sk = SecretKey::generate().unwrap();
    add(&arc, &[pw("alpha")], &[new_pw("beta"), NewSlot::PublicKey(sk.public())], &opts).unwrap();
    assert!(opens(&arc, pw("alpha")) && opens(&arc, pw("beta")));
    assert!(opens(&arc, Credential::Secret(SecretKey::parse_file(&sk.to_text()).unwrap())));
    assert!(!opens(&arc, pw("wrong")));
    let slots = list(&arc, &[pw("beta")]).unwrap();
    assert_eq!(slots.len(), 3);
    assert_eq!(slots[0].kind, SlotKind::Password(KDF));
    assert_eq!(slots[2].kind, SlotKind::PublicKey);
    assert_eq!(slots.iter().map(|s| s.opens).collect::<Vec<_>>(), vec![false, true, false]);
    assert_eq!(lode::reader::probe(&arc).unwrap().archive_id, id, "the archive id stays");
    assert_eq!(contents(&Archive::open(&arc, &[pw("beta")]).unwrap()), want);

    // Change "beta" to "gamma" (slot 1, the parameters stay).
    change_password(&arc, &[pw("alpha")], Some(1), Zeroizing::new(b"gamma".to_vec()), None, &opts).unwrap();
    assert!(!opens(&arc, pw("beta")) && opens(&arc, pw("gamma")));
    // Several password slots: which one must be said.
    assert!(change_password(&arc, &[pw("alpha")], None, Zeroizing::new(b"x".to_vec()), None, &opts).is_err());
    assert!(change_password(&arc, &[pw("alpha")], Some(2), Zeroizing::new(b"x".to_vec()), None, &opts).is_err());

    // Remove "alpha" (slot 0) using "gamma": gone from the whole file,
    // including the header copies older generations left behind.
    remove(&arc, &[pw("gamma")], 0, &opts, false).unwrap();
    assert!(!opens(&arc, pw("alpha")));
    assert!(opens(&arc, pw("gamma")));
    assert!(!file_contains(&arc, &alpha_salt), "a removed slot survived in the file");
    assert_eq!(list(&arc, &[]).unwrap().len(), 2);
    let a = Archive::open(&arc, &[pw("gamma")]).unwrap();
    assert_eq!(contents(&a), want);
    assert!(lode::verify::verify(&a, None).unwrap().ok());
    assert_eq!(a.index().generations.len(), 2, "generations are kept");
    drop(a);
    // The recovery data was rebuilt and still repairs.
    let f = fs::File::open(&arc).unwrap();
    assert_eq!(lode::recovery::ppm(&f).unwrap(), Some(30_000));
}

#[test]
fn refuses_to_lock_out() {
    let dir = lode::tmp::tempdir().unwrap();
    let arc = archive(dir.path());
    let opts = WriteOptions::default();
    // The last slot can never go.
    assert!(remove(&arc, &[pw("alpha")], 0, &opts, true).is_err());
    add(&arc, &[pw("alpha")], &[new_pw("beta")], &opts).unwrap();
    // Removing the only slot the given password opens: refused unless forced.
    let before = fs::read(&arc).unwrap();
    assert!(remove(&arc, &[pw("alpha")], 0, &opts, false).is_err());
    assert!(fs::read(&arc).unwrap() == before, "a refused change modified the archive");
    remove(&arc, &[pw("alpha")], 0, &opts, true).unwrap();
    assert!(opens(&arc, pw("beta")) && !opens(&arc, pw("alpha")));
    // Wrong credentials change nothing.
    assert!(add(&arc, &[pw("nope")], &[new_pw("x")], &opts).is_err());
    assert!(remove(&arc, &[pw("beta")], 5, &opts, false).is_err());
}

#[test]
fn unencrypted_and_damaged_archives_are_refused() {
    let dir = lode::tmp::tempdir().unwrap();
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a.txt"), "plain").unwrap();
    let plain = dir.path().join("plain.lode");
    create(Output::Path { path: plain.clone(), overwrite: false }, None, &[src], &WriteOptions::default()).unwrap();
    assert!(add(&plain, &[], &[new_pw("x")], &WriteOptions::default()).is_err());

    let arc = archive(dir.path());
    // Damage inside a data record. (Damage in an old index or header copy
    // would not matter: the rewrite leaves those out.)
    let data = Archive::open(&arc, &[pw("alpha")])
        .unwrap()
        .index()
        .records
        .iter()
        .find(|r| r.rtype == lode::format::RecordType::Data)
        .map(|r| (r.offset + r.len / 2) as usize)
        .unwrap();
    let mut d = fs::read(&arc).unwrap();
    d[data] ^= 0xFF;
    fs::write(&arc, &d).unwrap();
    assert!(add(&arc, &[pw("alpha")], &[new_pw("beta")], &WriteOptions::default()).is_err());
    assert!(fs::read(&arc).unwrap() == d, "a failed change modified the archive");
}

/// The documented limit: the data key never changes, so an old copy of the
/// file and a removed password still yield a key that opens the new file.
#[test]
fn old_copies_keep_old_passwords() {
    let dir = lode::tmp::tempdir().unwrap();
    let arc = archive(dir.path());
    let old_copy = dir.path().join("old-copy.lode");
    fs::copy(&arc, &old_copy).unwrap();
    let opts = WriteOptions::default();
    add(&arc, &[pw("alpha")], &[new_pw("beta")], &opts).unwrap();
    remove(&arc, &[pw("beta")], 0, &opts, false).unwrap();
    assert!(!opens(&arc, pw("alpha")));
    let from_old = Archive::open(&old_copy, &[pw("alpha")]).unwrap().credentials();
    assert!(Archive::open(&arc, &from_old).is_ok(), "documented in keyslots.rs and SECURITY.md");
}
