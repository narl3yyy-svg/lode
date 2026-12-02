//! Prune and compact over a history of generations, unencrypted and
//! encrypted, with damage before and after: every remaining generation must
//! keep exactly its contents, and after compaction nothing of a removed
//! generation may remain in the file.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use lode::crypto::{Credential, KdfParams};
use lode::prune::{compact, plan, prune, Retention};
use lode::reader::Archive;
use lode::writer::{append, create, Output, WriteOptions};
use lode::zeroize::Zeroizing;

fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// Path -> contents of every file in a generation.
fn contents(a: &Archive, g: u64) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut m = BTreeMap::new();
    for e in a.view(Some(g)).unwrap() {
        if e.kind() == lode::catalog::Kind::File {
            let mut v = Vec::new();
            a.copy_contents(&e, &mut v).unwrap();
            m.insert(e.path.clone(), v);
        }
    }
    m
}

const SECRET_LEN: usize = 300_000;

/// Four generations. A file only generations 1 and 2 hold (`secret.bin`,
/// incompressible, so it is stored as is), a file that changes in every
/// generation, a file that never changes, a snapshot in generation 3.
fn history(dir: &Path, opts: &WriteOptions, creds: &[Credential]) -> std::path::PathBuf {
    let src = dir.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("same.txt"), "unchanging ".repeat(20_000)).unwrap();
    fs::write(src.join("secret.bin"), noise(SECRET_LEN, 1)).unwrap();
    fs::write(src.join("log.txt"), "generation 1\n".repeat(5_000)).unwrap();
    let arc = dir.join("a.lode");
    create(Output::Path { path: arc.clone(), overwrite: false }, None, std::slice::from_ref(&src), opts).unwrap();
    // 2: incremental, the log changes.
    fs::write(src.join("log.txt"), "generation 2\n".repeat(6_000)).unwrap();
    append(&arc, std::slice::from_ref(&src), opts, creds, false).unwrap();
    // 3: snapshot without the secret.
    fs::remove_file(src.join("secret.bin")).unwrap();
    fs::write(src.join("log.txt"), "generation 3\n".repeat(7_000)).unwrap();
    append(&arc, std::slice::from_ref(&src), opts, creds, true).unwrap();
    // 4: incremental, a new file.
    fs::write(src.join("new.bin"), noise(50_000, 4)).unwrap();
    append(&arc, std::slice::from_ref(&src), opts, creds, false).unwrap();
    arc
}

fn options(password: bool) -> (WriteOptions, Vec<Credential>) {
    let mut o = WriteOptions { recovery_ppm: 50_000, ..Default::default() };
    if password {
        o.passwords = vec![Zeroizing::new(b"prune test".to_vec())];
        o.kdf = KdfParams { m_kib: 1024, t: 1, p: 1 };
        (o, vec![Credential::Password(Zeroizing::new(b"prune test".to_vec()))])
    } else {
        (o, vec![])
    }
}

fn flip(path: &Path, at: usize) {
    let mut d = fs::read(path).unwrap();
    d[at] ^= 0x5A;
    fs::write(path, d).unwrap();
}

fn repair(path: &Path) {
    let f = fs::File::options().read(true).write(true).open(path).unwrap();
    let rep = lode::recovery::check(&f, true).unwrap();
    assert!(rep.fully_repairable(), "{rep:?}");
}

fn run(password: bool) {
    let dir = lode::tmp::tempdir().unwrap();
    let (opts, creds) = options(password);
    let arc = history(dir.path(), &opts, &creds);
    let a = Archive::open(&arc, &creds).unwrap();
    assert_eq!(a.index().generations.len(), 4);
    let want: BTreeMap<u64, _> = (1..=4).map(|g| (g, contents(&a, g))).collect();
    drop(a);
    let secret = noise(SECRET_LEN, 1);
    let needle = &secret[100_000..100_064];
    let present = |p: &Path| fs::read(p).unwrap().windows(needle.len()).any(|w| w == needle);
    if !password {
        assert!(present(&arc), "the stored secret should be visible in an unencrypted archive");
    }

    // Damage before pruning: repaired, then pruned.
    let len = fs::metadata(&arc).unwrap().len() as usize;
    flip(&arc, len / 3);
    repair(&arc);

    // A dry run changes nothing.
    let r = Retention { remove: vec![1, 2], ..Default::default() };
    let before = fs::read(&arc).unwrap();
    let s = prune(&arc, &creds, &r, &opts, true).unwrap();
    assert_eq!((s.kept.clone(), s.removed.clone()), (vec![3, 4], vec![1, 2]));
    assert!(s.reclaimable_bytes >= SECRET_LEN as u64 / 2, "{s:?}");
    assert!(fs::read(&arc).unwrap() == before);

    // Prune 1 and 2. Generation 3 was a snapshot, so nothing needs rewriting.
    let s = prune(&arc, &creds, &r, &opts, false).unwrap();
    assert!(s.rewritten.is_empty(), "{s:?}");
    let a = Archive::open(&arc, &creds).unwrap();
    let nums: Vec<u64> = a.index().generations.iter().map(|g| g.number).collect();
    assert_eq!(nums, vec![3, 4]);
    for g in [3, 4] {
        assert_eq!(contents(&a, g), want[&g], "generation {g} after prune");
    }
    assert!(a.view(Some(1)).is_err());
    assert!(lode::verify::verify(&a, None).unwrap().ok());
    drop(a);

    // Damage after pruning: the recovery data was rebuilt, so it repairs.
    let len = fs::metadata(&arc).unwrap().len() as usize;
    flip(&arc, len / 5);
    repair(&arc);

    // Compact: smaller, same contents, the secret gone from the file.
    let size = fs::metadata(&arc).unwrap().len();
    let c = compact(&arc, &creds, &opts).unwrap();
    assert!(c.bytes_after + SECRET_LEN as u64 / 2 < size, "{c:?} from {size}");
    assert!(c.records_dropped + c.records_rebuilt > 0, "{c:?}");
    assert_eq!(fs::metadata(&arc).unwrap().len(), c.bytes_after);
    if !password {
        assert!(!present(&arc), "compaction left data of a removed generation in the file");
    }
    let a = Archive::open(&arc, &creds).unwrap();
    for g in [3, 4] {
        assert_eq!(contents(&a, g), want[&g], "generation {g} after compact");
    }
    assert!(lode::verify::verify(&a, None).unwrap().ok());
    drop(a);
    // The same recovery setting, and damage after compaction repairs.
    let f = fs::File::open(&arc).unwrap();
    assert_eq!(lode::recovery::ppm(&f).unwrap(), Some(50_000));
    drop(f);
    let len = fs::metadata(&arc).unwrap().len() as usize;
    flip(&arc, len / 2);
    repair(&arc);
    let a = Archive::open(&arc, &creds).unwrap();
    assert_eq!(contents(&a, 4), want[&4]);
    drop(a);

    // Removing generation 3 (the snapshot) makes 4 depend on nothing that is
    // left: 4 is rewritten as a snapshot and still shows the same files.
    let s = prune(&arc, &creds, &Retention { remove: vec![3], ..Default::default() }, &opts, false).unwrap();
    assert_eq!(s.rewritten, vec![4]);
    compact(&arc, &creds, &opts).unwrap();
    let a = Archive::open(&arc, &creds).unwrap();
    assert_eq!(a.index().generations.len(), 1);
    assert!(a.index().generations[0].replace);
    assert_eq!(contents(&a, 4), want[&4]);

    // Compacting a damaged archive (not repaired) fails and changes nothing.
    drop(a);
    let mut d = fs::read(&arc).unwrap();
    let at = 2000.min(d.len() / 4);
    d[at] ^= 0xFF;
    fs::write(&arc, &d).unwrap();
    assert!(compact(&arc, &creds, &opts).is_err());
    assert!(fs::read(&arc).unwrap() == d, "a failed compaction changed the archive");
    let leftovers = fs::read_dir(dir.path())
        .unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with(".lode-compact-"));
    assert_eq!(leftovers.count(), 0, "temporary file left behind");
}

#[test]
fn prune_and_compact_unencrypted() {
    run(false);
}

#[test]
fn prune_and_compact_encrypted() {
    run(true);
}

#[test]
fn incremental_generation_after_a_removed_one_is_rewritten() {
    let dir = lode::tmp::tempdir().unwrap();
    let (opts, creds) = options(false);
    let src = dir.path().join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(src.join("a.txt"), "one").unwrap();
    let arc = dir.path().join("a.lode");
    create(Output::Path { path: arc.clone(), overwrite: false }, None, std::slice::from_ref(&src), &opts).unwrap();
    fs::write(src.join("b.txt"), "two").unwrap();
    append(&arc, std::slice::from_ref(&src), &opts, &creds, false).unwrap();
    fs::write(src.join("c.txt"), "three").unwrap();
    append(&arc, std::slice::from_ref(&src), &opts, &creds, false).unwrap();
    let a = Archive::open(&arc, &creds).unwrap();
    let want = contents(&a, 3);
    let gens = a.index().generations.clone();
    drop(a);
    // Keep only the newest: it was a list of changes, so it becomes a snapshot.
    let p = plan(&gens, &Retention { keep_last: 1, ..Default::default() }).unwrap();
    assert_eq!(p.keep, vec![3]);
    let s = prune(&arc, &creds, &Retention { keep_last: 1, ..Default::default() }, &opts, false).unwrap();
    assert_eq!(s.rewritten, vec![3]);
    let a = Archive::open(&arc, &creds).unwrap();
    assert_eq!(contents(&a, 3), want);
    assert_eq!(want.len(), 3, "a.txt, b.txt and c.txt");
}
