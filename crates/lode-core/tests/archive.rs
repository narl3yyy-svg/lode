//! End-to-end tests: create → corrupt → verify/repair/salvage → extract → compare.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lode::crypto::{Credential, KdfParams, SecretKey};
use lode::extract::{extract, ExtractOptions, Overwrite};
use lode::reader::Archive;
use lode::writer::{append, create, Output, WriteOptions};
use lode::zeroize::Zeroizing;

fn rng(seed: u64) -> impl FnMut() -> u64 {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    }
}

fn random_bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut r = rng(seed);
    (0..n).map(|_| r() as u8).collect()
}

fn text(n: usize, seed: u64) -> Vec<u8> {
    let words = ["alpha", "beta", "gamma", "delta", "lode", "archive", "chunk", "the", "of", "and", "data"];
    let mut r = rng(seed);
    let mut v = Vec::with_capacity(n + 16);
    while v.len() < n {
        v.extend_from_slice(words[(r() % words.len() as u64) as usize].as_bytes());
        v.push(if r() % 9 == 0 { b'\n' } else { b' ' });
    }
    v.truncate(n);
    v
}

/// Build a tree exercising every feature we preserve.
fn make_tree(root: &Path) {
    fs::create_dir_all(root.join("docs/deep/er")).unwrap();
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join("empty")).unwrap();
    fs::write(root.join("docs/readme.txt"), text(300_000, 1)).unwrap();
    fs::write(root.join("docs/deep/er/notes.md"), text(5_000, 2)).unwrap();
    fs::write(root.join("docs/empty.txt"), b"").unwrap();
    fs::write(root.join("noise.bin"), random_bytes(700_000, 3)).unwrap();
    // A fake ELF with call-heavy code, to exercise the x86 filter.
    let mut elf = vec![0u8; 64];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[5] = 1;
    elf[18] = 0x3E;
    let mut r = rng(4);
    for i in 0..60_000u32 {
        elf.push(0xE8);
        let target = (r() % 4000) as i32 * 16;
        elf.extend_from_slice(&(target - (elf.len() as i32 + 4)).to_le_bytes());
        elf.extend_from_slice(&[0x48, 0x89, 0xc7, (i % 7) as u8]);
    }
    fs::write(root.join("bin/tool"), &elf).unwrap();
    fs::set_permissions(root.join("bin/tool"), fs::Permissions::from_mode(0o755)).unwrap();
    // Duplicate content (dedup) and a hard link.
    fs::write(root.join("docs/copy-of-readme.txt"), text(300_000, 1)).unwrap();
    fs::hard_link(root.join("docs/readme.txt"), root.join("hardlink.txt")).unwrap();
    symlink("docs/readme.txt", root.join("link-to-readme")).unwrap();
    symlink("/nonexistent/target", root.join("dangling")).unwrap();
    // Non-UTF-8 and unicode names.
    use std::os::unix::ffi::OsStrExt;
    fs::write(root.join(std::ffi::OsStr::from_bytes(b"weird-\xff\xfe-name")), b"bytes").unwrap();
    fs::write(root.join("ünïcødé 名前.txt"), "hello").unwrap();
    // Sparse file: 32 MiB apparent, a little data in the middle.
    {
        let mut f = fs::File::create(root.join("sparse.img")).unwrap();
        f.set_len(32 << 20).unwrap();
        f.seek(SeekFrom::Start(10 << 20)).unwrap();
        f.write_all(&random_bytes(100_000, 5)).unwrap();
    }
    // Unusual permissions and exact timestamps.
    fs::write(root.join("setuid-ish"), b"x").unwrap();
    fs::set_permissions(root.join("setuid-ish"), fs::Permissions::from_mode(0o4750)).unwrap();
    fs::set_permissions(root.join("empty"), fs::Permissions::from_mode(0o1777)).unwrap();
    // A FIFO.
    let c = std::ffi::CString::new(root.join("fifo").as_os_str().as_bytes()).unwrap();
    // SAFETY: valid NUL-terminated path.
    assert_eq!(unsafe { libc_mkfifo(c.as_ptr(), 0o640) }, 0);
    // An extended attribute, if the filesystem supports user xattrs.
    let _ = xattr_set(&root.join("docs/readme.txt"), "user.lode-test", b"value\0with nul");
    // Distinct nanosecond mtimes.
    for (i, p) in ["docs/readme.txt", "noise.bin", "bin/tool"].iter().enumerate() {
        let f = fs::File::options().write(true).open(root.join(p)).unwrap();
        f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::new(1_600_000_000 + i as u64, 123_456_789))
            .unwrap();
    }
}

extern "C" {
    #[link_name = "mkfifo"]
    fn libc_mkfifo(path: *const std::os::raw::c_char, mode: u32) -> i32;
}

fn xattr_set(p: &Path, k: &str, v: &[u8]) -> std::io::Result<()> {
    lode::sys::xattr_set(p, k.as_bytes(), v)
}

#[derive(Debug, PartialEq, Eq)]
struct Node {
    kind: String,
    mode: u32,
    mtime: (i64, i64),
    content: Option<Vec<u8>>,
    link: Option<PathBuf>,
    xattrs: Vec<(String, Vec<u8>)>,
}

fn snapshot(root: &Path) -> BTreeMap<Vec<u8>, Node> {
    use std::os::unix::ffi::OsStrExt;
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for de in fs::read_dir(&dir).unwrap() {
            let de = de.unwrap();
            let p = de.path();
            let md = fs::symlink_metadata(&p).unwrap();
            let rel = p.strip_prefix(root).unwrap().as_os_str().as_bytes().to_vec();
            let ft = md.file_type();
            let kind = if ft.is_dir() {
                stack.push(p.clone());
                "dir"
            } else if ft.is_symlink() {
                "symlink"
            } else if ft.is_file() {
                "file"
            } else {
                "other"
            };
            let mut xattrs: Vec<(String, Vec<u8>)> = lode::sys::xattr_list(&p)
                .map(|l| {
                    l.into_iter()
                        .filter(|n| n.starts_with(b"user."))
                        .map(|n| {
                            (String::from_utf8_lossy(&n).into_owned(), lode::sys::xattr_get(&p, &n).unwrap().unwrap())
                        })
                        .collect()
                })
                .unwrap_or_default();
            xattrs.sort();
            out.insert(
                rel,
                Node {
                    kind: kind.into(),
                    mode: if ft.is_symlink() { 0 } else { md.mode() & 0o7777 },
                    mtime: if ft.is_dir() { (0, 0) } else { (md.mtime(), md.mtime_nsec()) },
                    content: ft.is_file().then(|| fs::read(&p).unwrap()),
                    link: ft.is_symlink().then(|| fs::read_link(&p).unwrap()),
                    xattrs,
                },
            );
        }
    }
    out
}

fn assert_same_tree(a: &Path, b: &Path) {
    let sa = snapshot(a);
    let sb = snapshot(b);
    assert_eq!(sa.keys().collect::<Vec<_>>(), sb.keys().collect::<Vec<_>>(), "file lists differ");
    for (k, va) in &sa {
        assert_eq!(va, &sb[k], "{}", String::from_utf8_lossy(k));
    }
}

fn fast_kdf() -> KdfParams {
    KdfParams { m_kib: 256, t: 1, p: 1 }
}

fn opts() -> WriteOptions {
    WriteOptions {
        chunk: lode::chunker::ChunkParams::with_avg(64 * 1024).unwrap(),
        block_size: 1 << 20,
        kdf: fast_kdf(),
        ..Default::default()
    }
}

fn make(path: &Path, inputs: &[PathBuf], o: &WriteOptions) -> lode::writer::Summary {
    create(Output::Path { path: path.to_path_buf(), overwrite: false }, None, inputs, o).unwrap()
}

fn extract_all(archive: &Path, creds: &[Credential], dest: &Path) {
    let a = Arc::new(Archive::open(archive, creds).unwrap());
    let all = a.view(None).unwrap();
    extract(&a, &all, &all, dest, &ExtractOptions::new()).unwrap();
}

struct Env {
    _dir: lode::tmp::TempDir,
    root: PathBuf,
    src: PathBuf,
}

fn env() -> Env {
    let dir = lode::tmp::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let src = root.join("tree");
    make_tree(&src);
    Env { _dir: dir, root, src }
}

#[test]
fn roundtrip_preserves_everything() {
    let e = env();
    let arc = e.root.join("t.lode");
    let s = make(&arc, std::slice::from_ref(&e.src), &opts());
    assert!(s.dedup_bytes >= 300_000, "duplicate file must deduplicate: {s:?}");
    let out = e.root.join("out");
    extract_all(&arc, &[], &out);
    assert_same_tree(&e.src, &out.join("tree"));

    // Hard link preserved as a link.
    let a = fs::metadata(out.join("tree/docs/readme.txt")).unwrap();
    let b = fs::metadata(out.join("tree/hardlink.txt")).unwrap();
    assert_eq!(a.ino(), b.ino());
    // Sparse file stayed sparse.
    let sp = fs::metadata(out.join("tree/sparse.img")).unwrap();
    assert_eq!(sp.len(), 32 << 20);
    assert!(sp.blocks() * 512 < 4 << 20, "sparse file was expanded: {} blocks", sp.blocks());

    let archive = Archive::open(&arc, &[]).unwrap();
    let rep = lode::verify::verify(&archive, None).unwrap();
    assert!(rep.ok(), "{:?}", rep.problems);
    let phys = lode::recovery::check(&fs::File::open(&arc).unwrap(), false).unwrap();
    assert!(phys.has_recovery && phys.clean());
}

#[test]
fn refuses_to_overwrite_and_leaves_no_partial_file() {
    let e = env();
    let arc = e.root.join("x.lode");
    make(&arc, std::slice::from_ref(&e.src), &opts());
    let r = create(Output::Path { path: arc.clone(), overwrite: false }, None, std::slice::from_ref(&e.src), &opts());
    assert!(matches!(r, Err(lode::Error::AlreadyExists(_))));
    let r = create(
        Output::Path { path: e.root.join("y.lode"), overwrite: false },
        None,
        &[e.root.join("does-not-exist")],
        &opts(),
    );
    assert!(r.is_err());
    let leftovers: Vec<_> = fs::read_dir(&e.root)
        .unwrap()
        .filter_map(|d| d.ok())
        .filter(|d| d.file_name().to_string_lossy().starts_with(".lode-partial"))
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn password_encryption() {
    let e = env();
    let arc = e.root.join("enc.lode");
    let mut o = opts();
    o.passwords.push(Zeroizing::new(b"correct horse".to_vec()));
    make(&arc, std::slice::from_ref(&e.src), &o);

    // File names must not appear in the archive bytes.
    let raw = fs::read(&arc).unwrap();
    for needle in [&b"readme"[..], b"noise.bin", b"alpha beta"] {
        assert!(!raw.windows(needle.len()).any(|w| w == needle), "plaintext leaked");
    }
    assert!(matches!(Archive::open(&arc, &[]), Err(lode::Error::KeyRequired)));
    let wrong = [Credential::Password(Zeroizing::new(b"wrong".to_vec()))];
    assert!(matches!(Archive::open(&arc, &wrong), Err(lode::Error::WrongKey)));
    let good = [Credential::Password(Zeroizing::new(b"correct horse".to_vec()))];
    let out = e.root.join("out");
    extract_all(&arc, &good, &out);
    assert_same_tree(&e.src, &out.join("tree"));
}

#[test]
fn public_key_encryption() {
    let e = env();
    let sk = SecretKey::generate().unwrap();
    let arc = e.root.join("pk.lode");
    let mut o = opts();
    o.recipients.push(sk.public());
    make(&arc, std::slice::from_ref(&e.src), &o);
    let other = SecretKey::generate().unwrap();
    assert!(Archive::open(&arc, &[Credential::Secret(other)]).is_err());
    let out = e.root.join("out");
    extract_all(&arc, &[Credential::Secret(sk)], &out);
    assert_same_tree(&e.src, &out.join("tree"));
}

/// An ssh-ed25519 public key plus a password: either one opens the archive,
/// and the writer's data key reads it back without either.
#[test]
fn ssh_key_or_password() {
    let e = env();
    let keys = e.root.join("keys");
    fs::create_dir(&keys).unwrap();
    let ok = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-C", "demo", "-N", "", "-f"])
        .arg(keys.join("id_ed25519"))
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        eprintln!("ssh-keygen not available; skipped");
        return;
    }
    let public = fs::read_to_string(keys.join("id_ed25519.pub")).unwrap();
    let private = fs::read_to_string(keys.join("id_ed25519")).unwrap();
    let arc = e.root.join("ssh.lode");
    let mut o = opts();
    o.recipients.push(lode::crypto::PublicKey::parse(&public).unwrap());
    o.passwords.push(Zeroizing::new(b"pw".to_vec()));
    let mut summary = make(&arc, std::slice::from_ref(&e.src), &o);

    let dk = summary.data_key.take().expect("encrypted archive returns its data key");
    let a = Archive::open(&arc, &[Credential::DataKey(dk)]).unwrap();
    assert!(lode::verify::verify(&a, None).unwrap().ok());
    assert!(Archive::open(&arc, &[]).is_err());

    let sk = SecretKey::parse_file(&private).unwrap();
    let out = e.root.join("out-ssh");
    extract_all(&arc, &[Credential::Secret(sk)], &out);
    assert_same_tree(&e.src, &out.join("tree"));
    let out = e.root.join("out-pw");
    extract_all(&arc, &[Credential::Password(Zeroizing::new(b"pw".to_vec()))], &out);
    assert_same_tree(&e.src, &out.join("tree"));
    let other = SecretKey::generate().unwrap();
    assert!(Archive::open(&arc, &[Credential::Secret(other)]).is_err());
}

/// Offset of the first data record in an archive.
fn first_data_record(arc: &Path, creds: &[Credential]) -> (u64, u64) {
    let a = Archive::open(arc, creds).unwrap();
    let r =
        a.index().records.iter().filter(|r| r.rtype == lode::format::RecordType::Data).max_by_key(|r| r.len).unwrap();
    (r.offset, r.len)
}

/// Damage `len` bytes at `offset`. XOR with a non-zero mask so every byte is
/// guaranteed to change (overwriting with random bytes leaves a byte unchanged
/// 1 time in 256, which made damage tests flaky).
fn flip(arc: &Path, offset: u64, len: usize, seed: u64) {
    use std::io::Read;
    let mut f = fs::File::options().read(true).write(true).open(arc).unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    let mut buf = vec![0u8; len];
    let n = f.read(&mut buf).unwrap();
    buf.truncate(n);
    for (b, r) in buf.iter_mut().zip(random_bytes(n, seed)) {
        *b ^= r | 1;
    }
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(&buf).unwrap();
}

#[test]
fn tampering_is_detected_without_recovery() {
    let e = env();
    for encrypted in [false, true] {
        let arc = e.root.join(format!("tamper-{encrypted}.lode"));
        let mut o = opts();
        o.recovery_ppm = 0;
        let creds: Vec<Credential> = if encrypted {
            o.passwords.push(Zeroizing::new(b"pw".to_vec()));
            vec![Credential::Password(Zeroizing::new(b"pw".to_vec()))]
        } else {
            vec![]
        };
        make(&arc, std::slice::from_ref(&e.src), &o);
        let (off, len) = first_data_record(&arc, &creds);
        flip(&arc, off + len / 2, 1, 99);
        let a = Archive::open(&arc, &creds).unwrap();
        let rep = lode::verify::verify(&a, None).unwrap();
        assert!(!rep.ok(), "damage not detected (encrypted={encrypted})");
        let a = Arc::new(a);
        let all = a.view(None).unwrap();
        let out = e.root.join(format!("tout-{encrypted}"));
        assert!(extract(&a, &all, &all, &out, &ExtractOptions::new()).is_err());
    }
}

#[test]
fn reed_solomon_repairs_scattered_and_burst_damage() {
    let e = env();
    let arc = e.root.join("rs.lode");
    let mut o = opts();
    o.recovery_ppm = 60_000; // 6 %
    o.passwords.push(Zeroizing::new(b"pw".to_vec()));
    let creds = vec![Credential::Password(Zeroizing::new(b"pw".to_vec()))];
    make(&arc, std::slice::from_ref(&e.src), &o);
    let len = fs::metadata(&arc).unwrap().len();
    let a = Archive::open(&arc, &creds).unwrap();
    let protected = a.trailer().protected_len;
    drop(a);

    // A contiguous burst of 2% of the archive, the header, and scattered bytes.
    flip(&arc, protected / 3, (protected / 50) as usize, 1);
    flip(&arc, 0, 16, 2);
    let mut r = rng(7);
    for _ in 0..5 {
        flip(&arc, r() % protected, 1, r());
    }
    // And damage inside the recovery section itself.
    flip(&arc, protected + 200, 64, 3);

    let rep = lode::recovery::check(&fs::File::open(&arc).unwrap(), false).unwrap();
    assert!(!rep.clean() && rep.fully_repairable(), "{rep:?}");
    let f = fs::File::options().read(true).write(true).open(&arc).unwrap();
    let rep = lode::recovery::check(&f, true).unwrap();
    assert!(rep.fully_repairable(), "{rep:?}");
    let rep = lode::recovery::check(&f, false).unwrap();
    assert!(rep.clean(), "still damaged after repair: {rep:?}");
    assert_eq!(fs::metadata(&arc).unwrap().len(), len);

    let a = Archive::open(&arc, &creds).unwrap();
    assert!(lode::verify::verify(&a, None).unwrap().ok());
    let out = e.root.join("out");
    extract_all(&arc, &creds, &out);
    assert_same_tree(&e.src, &out.join("tree"));
}

#[test]
fn damaged_trailer_is_repaired() {
    let e = env();
    let arc = e.root.join("tr.lode");
    make(&arc, std::slice::from_ref(&e.src), &opts());
    let len = fs::metadata(&arc).unwrap().len();
    flip(&arc, len - 100, 50, 1);
    // Still opens (falls back to the inner trailer)...
    Archive::open(&arc, &[]).unwrap();
    // ...and repair restores the final trailer.
    let f = fs::File::options().read(true).write(true).open(&arc).unwrap();
    let rep = lode::recovery::check(&f, true).unwrap();
    assert!(rep.metadata_repaired, "{rep:?}");
    assert!(lode::recovery::check(&f, false).unwrap().clean());
}

#[test]
fn salvage_after_truncation_and_lost_index() {
    let e = env();
    let arc = e.root.join("sal.lode");
    let mut o = opts();
    o.recovery_ppm = 0;
    o.block_size = 1 << 20;
    // One worker writes blocks in a fixed order, so what survives the cut
    // below does not depend on which thread finished first.
    o.threads = 1;
    make(&arc, std::slice::from_ref(&e.src), &o);

    // 1. Destroy the index: normal open fails, salvage recovers everything.
    let a = Archive::open(&arc, &[]).unwrap();
    let t = *a.trailer();
    drop(a);
    flip(&arc, t.index_offset + 70, (t.index_len - 70) as usize, 5);
    let (sa, rep) = lode::verify::salvage(&arc, &[]).unwrap();
    assert!(rep.data_blocks > 0 && rep.catalogs > 0);
    let sa = Arc::new(sa);
    let all = sa.view(None).unwrap();
    let out = e.root.join("out1");
    let mut xo = ExtractOptions::new();
    xo.keep_going = true;
    let r = extract(&sa, &all, &all, &out, &xo).unwrap();
    assert_eq!(r.damaged, 0, "{:?}", r.warnings);
    assert_same_tree(&e.src, &out.join("tree"));

    // 2. Cut off the last 40%: what survives is extracted, damage is reported.
    let len = fs::metadata(&arc).unwrap().len();
    fs::File::options().write(true).open(&arc).unwrap().set_len(len * 6 / 10).unwrap();
    assert!(Archive::open(&arc, &[]).is_err());
    let (sa, srep) = lode::verify::salvage(&arc, &[]).unwrap();
    let sa = Arc::new(sa);
    let all = sa.view(None).unwrap();
    let out = e.root.join("out2");
    let r = extract(&sa, &all, &all, &out, &xo).unwrap();
    assert!(
        r.files > 0,
        "{srep:?} {:?} entries={}",
        sa.index().records.iter().map(|r| (r.rtype, r.offset, r.len)).collect::<Vec<_>>(),
        all.len()
    );
    // Every file reported intact must be byte-identical to the source.
    let damaged: Vec<String> = r.warnings.iter().filter(|w| w.contains("DAMAGED")).cloned().collect();
    for (k, node) in snapshot(&out.join("tree")) {
        let name = String::from_utf8_lossy(&k).into_owned();
        if node.kind == "file" && !damaged.iter().any(|w| w.starts_with(&format!("tree/{name}"))) {
            let orig = fs::read(e.src.join(std::ffi::OsStr::new(
                &<std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(k.clone()),
            )))
            .unwrap();
            assert_eq!(node.content.unwrap(), orig, "{name}");
        }
    }
}

#[test]
fn append_snapshot_and_generations() {
    let e = env();
    let arc = e.root.join("gen.lode");
    let work = e.root.join("work");
    fs::create_dir_all(&work).unwrap();
    fs::write(work.join("a.txt"), text(200_000, 10)).unwrap();
    fs::write(work.join("b.txt"), text(200_000, 11)).unwrap();
    let o = opts();
    make(&arc, std::slice::from_ref(&work), &o);
    let size1 = fs::metadata(&arc).unwrap().len();

    // Modify one file, delete one, add one; snapshot.
    let mut a = text(200_000, 10);
    a[1000..1010].copy_from_slice(b"EDITEDEDIT");
    fs::write(work.join("a.txt"), &a).unwrap();
    fs::remove_file(work.join("b.txt")).unwrap();
    fs::write(work.join("c.txt"), text(1000, 12)).unwrap();
    let s = append(&arc, std::slice::from_ref(&work), &o, &[], true).unwrap();
    assert_eq!(s.generation, 2);
    assert!(s.dedup_bytes > 100_000, "edit should dedup most of a.txt: {s:?}");
    let size2 = fs::metadata(&arc).unwrap().len();
    assert!(size2 - size1 < 150_000, "incremental cost too high: {}", size2 - size1);

    // Unchanged files are not even re-read.
    let s = append(&arc, std::slice::from_ref(&work), &o, &[], true).unwrap();
    assert!(s.unchanged_bytes >= 200_000 && s.new_bytes == 0, "{s:?}");

    let ar = Archive::open(&arc, &[]).unwrap();
    assert_eq!(ar.index().generations.len(), 3);
    let names = |g: Option<u64>| -> Vec<String> {
        let mut v: Vec<String> = ar.view(g).unwrap().iter().map(|e| e.path_lossy()).collect();
        v.sort();
        v
    };
    assert_eq!(names(Some(1)), ["work", "work/a.txt", "work/b.txt"]);
    assert_eq!(names(None), ["work", "work/a.txt", "work/c.txt"]);
    let latest = ar.view(None).unwrap();
    let ae = latest.iter().find(|e| e.path == b"work/a.txt").unwrap();
    let mut buf = Vec::new();
    ar.copy_contents(ae, &mut buf).unwrap();
    assert_eq!(buf, a);
    let old = ar.view(Some(1)).unwrap();
    let ao = old.iter().find(|e| e.path == b"work/a.txt").unwrap();
    buf.clear();
    ar.copy_contents(ao, &mut buf).unwrap();
    assert_eq!(buf, text(200_000, 10));
    assert!(lode::verify::verify(&ar, None).unwrap().ok());
    drop(ar);
    // Recovery data was regenerated for the whole archive.
    assert!(lode::recovery::check(&fs::File::open(&arc).unwrap(), false).unwrap().clean());

    // Additive append (not snapshot) keeps earlier entries.
    let extra = e.root.join("extra");
    fs::create_dir_all(&extra).unwrap();
    fs::write(extra.join("z"), b"zzz").unwrap();
    append(&arc, &[extra], &o, &[], false).unwrap();
    let ar = Archive::open(&arc, &[]).unwrap();
    let v: Vec<String> = ar.view(None).unwrap().iter().map(|e| e.path_lossy()).collect();
    assert!(v.contains(&"work/c.txt".to_string()) && v.contains(&"extra/z".to_string()));
}

#[test]
fn interrupted_append_leaves_previous_version_readable() {
    let e = env();
    let arc = e.root.join("crash.lode");
    let mut o = opts();
    o.recovery_ppm = 0;
    make(&arc, std::slice::from_ref(&e.src), &o);
    // Simulate a crash in the middle of an append: half-written records.
    let mut f = fs::File::options().append(true).open(&arc).unwrap();
    f.write_all(b"\xF0LREC\r\n\x00garbage that never got finished").unwrap();
    f.write_all(&random_bytes(300_000, 8)).unwrap();
    drop(f);
    let a = Archive::open(&arc, &[]).unwrap();
    assert!(!a.notes.is_empty());
    let out = e.root.join("out");
    extract_all(&arc, &[], &out);
    assert_same_tree(&e.src, &out.join("tree"));
}

#[test]
fn extraction_never_follows_symlinks_out_of_destination() {
    let e = env();
    let arc = e.root.join("sym.lode");
    let work = e.root.join("w");
    fs::create_dir_all(work.join("a/evil")).unwrap();
    fs::write(work.join("a/evil/pwned"), b"gotcha").unwrap();
    make(&arc, std::slice::from_ref(&work), &opts());

    // The destination already contains a symlink where a directory goes.
    let outside = e.root.join("outside");
    fs::create_dir_all(&outside).unwrap();
    let dest = e.root.join("dest");
    fs::create_dir_all(dest.join("w/a")).unwrap();
    symlink(&outside, dest.join("w/a/evil")).unwrap();
    let a = Arc::new(Archive::open(&arc, &[]).unwrap());
    let all = a.view(None).unwrap();
    let mut xo = ExtractOptions::new();
    xo.overwrite = Overwrite::Skip;
    let _ = extract(&a, &all, &all, &dest, &xo);
    assert!(!outside.join("pwned").exists(), "extraction escaped through a symlink");
}

/// A crafted catalog can name any entries. Links that point outside the
/// destination, followed by entries written "through" them, hard links to
/// files outside, and replacing such links, all twice and under every
/// overwrite policy, must leave everything outside the destination as it was.
#[test]
fn hostile_entry_lists_cannot_escape() {
    use lode::catalog::{Entry, Kind, Segment};
    let e = env();
    let arc = e.root.join("any.lode");
    make(&arc, std::slice::from_ref(&e.src), &opts());
    let a = Arc::new(Archive::open(&arc, &[]).unwrap());

    let outside = e.root.join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("canary"), b"must not change").unwrap();
    fs::set_permissions(outside.join("canary"), fs::Permissions::from_mode(0o600)).unwrap();
    let out = outside.as_os_str().as_encoded_bytes().to_vec();
    let canary = [&out[..], b"/canary"].concat();

    let entry = |path: &[u8], kind: Kind, target: &[u8]| Entry {
        path: path.to_vec(),
        kind: Some(kind),
        mode: 0o7777,
        link_target: target.to_vec(),
        ..Default::default()
    };
    let file = |path: &[u8]| {
        let mut f = entry(path, Kind::File, b"");
        f.mode = 0o4777; // setuid: must not land on a file outside
        f.segments = vec![Segment::Hole(1000)];
        f.size = 1000;
        f
    };
    let lists: Vec<Vec<Entry>> = vec![
        // Through an absolute symlink to a directory outside.
        vec![
            entry(b"pivot", Kind::Symlink, &out),
            file(b"pivot/new"),
            file(b"pivot/canary"),
            entry(b"pivot/dir", Kind::Dir, b""),
            entry(b"pivot/sub/deeper", Kind::Dir, b""),
            entry(b"pivot/fifo", Kind::Fifo, b""),
            entry(b"pivot/link", Kind::Symlink, b"x"),
            entry(b"pivot/hard", Kind::Hardlink, b"pivot/canary"),
        ],
        // Through relative symlinks climbing out, nested.
        vec![
            entry(b"up", Kind::Symlink, b".."),
            entry(b"a", Kind::Dir, b""),
            entry(b"a/up2", Kind::Symlink, b"../../outside"),
            file(b"up/outside/new"),
            file(b"a/up2/canary"),
            entry(b"a/up2/hard", Kind::Hardlink, b"a/up2/canary"),
        ],
        // A symlink to the file itself, then the file written over it.
        vec![entry(b"c", Kind::Symlink, &canary), file(b"c"), entry(b"c", Kind::Dir, b""), file(b"c")],
        // A hard link to a file reached through a link, then written to.
        vec![entry(b"p", Kind::Symlink, &out), file(b"p/canary"), entry(b"h", Kind::Hardlink, b"p/canary"), file(b"h")],
        // A hard link whose target file was replaced by a link to the file outside.
        vec![file(b"t"), entry(b"t", Kind::Symlink, &canary), entry(b"h", Kind::Hardlink, b"t"), file(b"h")],
        // A directory replaced by a link while entries still go below it.
        vec![
            entry(b"d", Kind::Dir, b""),
            entry(b"d", Kind::Symlink, &out),
            file(b"d/canary"),
            entry(b"d/x", Kind::Dir, b""),
        ],
    ];
    let snapshot = || {
        let mut s: Vec<(PathBuf, u32, u64, Vec<u8>)> = Vec::new();
        for ent in fs::read_dir(&outside).unwrap().flatten() {
            let m = fs::symlink_metadata(ent.path()).unwrap();
            let content = if m.is_file() { fs::read(ent.path()).unwrap() } else { Vec::new() };
            s.push((ent.path(), m.mode(), m.nlink(), content));
        }
        s.sort();
        s
    };
    let before = snapshot();
    for (n, list) in lists.iter().enumerate() {
        for policy in [Overwrite::Never, Overwrite::Skip, Overwrite::Replace] {
            let dest = e.root.join(format!("dest{n}-{policy:?}"));
            for keep_going in [false, true] {
                let mut xo = ExtractOptions::new();
                xo.overwrite = policy;
                xo.keep_going = keep_going;
                let _ = extract(&a, list, list, &dest, &xo);
                assert_eq!(snapshot(), before, "list {n}, {policy:?}: something outside the destination changed");
            }
        }
    }
    // Paths that leave the destination by themselves refuse the whole list.
    for bad in [&b"../x"[..], b"/abs", b"a/../../x", b"a//b", b"./a", b"a/", b"a\0b", &canary[..]] {
        let dest = e.root.join("dest-bad");
        let r = extract(&a, &[file(bad)], &[file(bad)], &dest, &ExtractOptions::new());
        assert!(matches!(r, Err(lode::Error::UnsafePath(_))), "{:?}: {r:?}", String::from_utf8_lossy(bad));
    }
    assert_eq!(snapshot(), before);
}

/// Damage to the first bytes of an archive. The file must still be recognised
/// as Lode (through the header copy the trailer names), never be taken for
/// another format, and a failed extraction must leave no half-written file.
#[test]
fn damaged_start_is_still_lode() {
    let e = env();
    let arc = e.root.join("start.lode");
    let mut o = opts();
    o.recovery_ppm = 30_000;
    make(&arc, std::slice::from_ref(&e.src), &o);
    let original = fs::read(&arc).unwrap();

    // One flipped byte in the magic: everything is still readable.
    let mut d = original.clone();
    d[0] ^= 0x41;
    fs::write(&arc, &d).unwrap();
    lode::reader::probe(&arc).expect("a flipped magic byte must not hide the archive");
    let out = e.root.join("out-flip");
    extract_all(&arc, &[], &out);
    assert_same_tree(&e.src, &out.join("tree"));

    // The first 512 bytes zeroed (an empty tar archive, to libarchive).
    let mut d = original.clone();
    d[..512].fill(0);
    fs::write(&arc, &d).unwrap();
    lode::reader::probe(&arc).expect("a zeroed start must not hide the archive");
    assert!(lode::foreign::named_lode(&arc));
    let a = Arc::new(Archive::open(&arc, &[]).unwrap());
    let out = e.root.join("out-zero");
    // Listing may fail too, depending on which record the damage hit.
    let all = a.view(None).unwrap_or_default();
    if extract(&a, &all, &all, &out, &ExtractOptions::new()).is_err() {
        // Whatever was written before the error is complete and correct.
        let got = snapshot(&out.join("tree"));
        let want = snapshot(&e.src);
        for (k, v) in &got {
            assert_eq!(Some(v), want.get(k), "{} is left half-written", String::from_utf8_lossy(k));
        }
    }
    // Repair restores it.
    let f = fs::File::options().read(true).write(true).open(&arc).unwrap();
    assert!(lode::recovery::check(&f, true).unwrap().fully_repairable());
    drop(f);
    let out = e.root.join("out-repaired");
    extract_all(&arc, &[], &out);
    assert_same_tree(&e.src, &out.join("tree"));

    // A file with no Lode trailer either is not Lode.
    let other = e.root.join("zeros.bin");
    fs::write(&other, vec![0u8; 100_000]).unwrap();
    assert!(matches!(lode::reader::probe(&other), Err(lode::Error::NotAnArchive)));
    assert!(!lode::foreign::named_lode(&other));
}

/// The keyless walk of the protected region accepts every intact archive:
/// all golden corpus files, appended generations, compacted, encrypted and
/// streamed archives; and refuses one flipped bit anywhere in it.
#[test]
fn protected_region_walk_accepts_every_layout() {
    use lode::recovery::protected_region_intact;
    let protected = |p: &Path| {
        let f = fs::File::open(p).unwrap();
        let t = lode::reader::latest_trailer(&f).unwrap();
        (f, t.protected_len)
    };
    let mut files: Vec<PathBuf> = fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "lode"))
        .collect();
    assert!(files.len() >= 8);

    let e = env();
    let arc = e.root.join("gens.lode");
    make(&arc, std::slice::from_ref(&e.src), &opts());
    let extra = e.root.join("extra.txt");
    fs::write(&extra, text(50_000, 9)).unwrap();
    append(&arc, &[extra], &opts(), &[], false).unwrap();
    files.push(arc.clone());
    let compacted = e.root.join("compacted.lode");
    fs::copy(&arc, &compacted).unwrap();
    lode::prune::compact(&compacted, &[], &opts()).unwrap();
    files.push(compacted);
    let enc = e.root.join("enc.lode");
    let mut o = opts();
    o.passwords.push(Zeroizing::new(b"pw".to_vec()));
    make(&enc, std::slice::from_ref(&e.src), &o);
    files.push(enc);
    let stream = e.root.join("stream.lode");
    let f = fs::File::create(&stream).unwrap();
    create(Output::Writer, Some(Box::new(f)), std::slice::from_ref(&e.src), &opts()).unwrap();
    files.push(stream);

    for p in &files {
        let (f, len) = protected(p);
        assert!(protected_region_intact(&f, len), "{} rejected", p.display());
    }
    // One flipped bit anywhere in the region is caught.
    let mut d = fs::read(&arc).unwrap();
    let (_, len) = protected(&arc);
    let damaged = e.root.join("flipped.lode");
    for at in [0, 100, len as usize / 3, len as usize / 2, len as usize - 200, len as usize - 1] {
        d[at] ^= 0x10;
        fs::write(&damaged, &d).unwrap();
        let f = fs::File::open(&damaged).unwrap();
        assert!(!protected_region_intact(&f, len), "a flipped bit at {at} went unnoticed");
        d[at] ^= 0x10;
    }
}

#[test]
fn existing_files_policy() {
    let e = env();
    let arc = e.root.join("p.lode");
    make(&arc, std::slice::from_ref(&e.src), &opts());
    let out = e.root.join("out");
    extract_all(&arc, &[], &out);
    fs::write(out.join("tree/noise.bin"), b"local change").unwrap();
    let a = Arc::new(Archive::open(&arc, &[]).unwrap());
    let all = a.view(None).unwrap();
    assert!(matches!(extract(&a, &all, &all, &out, &ExtractOptions::new()), Err(lode::Error::AlreadyExists(_))));
    let mut xo = ExtractOptions::new();
    xo.overwrite = Overwrite::Skip;
    extract(&a, &all, &all, &out, &xo).unwrap();
    assert_eq!(fs::read(out.join("tree/noise.bin")).unwrap(), b"local change");
    xo.overwrite = Overwrite::Replace;
    extract(&a, &all, &all, &out, &xo).unwrap();
    assert_same_tree(&e.src, &out.join("tree"));
}

#[test]
fn streaming_output() {
    let e = env();
    let mut o = opts();
    o.recovery_ppm = 0;
    let path = e.root.join("stream.lode");
    let f = fs::File::create(&path).unwrap();
    create(Output::Writer, Some(Box::new(f)), std::slice::from_ref(&e.src), &o).unwrap();
    let out = e.root.join("out");
    extract_all(&path, &[], &out);
    assert_same_tree(&e.src, &out.join("tree"));
    // Recovery can be added afterwards.
    let mut f = fs::File::options().read(true).write(true).open(&path).unwrap();
    let t = lode::reader::latest_trailer(&f).unwrap();
    let done = std::sync::atomic::AtomicU64::new(0);
    lode::recovery::protect_with_progress(&mut f, &t, 30_000, Some(&done)).unwrap();
    assert_eq!(done.load(std::sync::atomic::Ordering::Relaxed), t.protected_len, "recovery progress reaches the end");
    assert!(lode::recovery::check(&f, false).unwrap().clean());
    let out = e.root.join("out2");
    extract_all(&path, &[], &out);
    assert_same_tree(&e.src, &out.join("tree"));
}

#[test]
fn exclusions() {
    let e = env();
    let arc = e.root.join("ex.lode");
    let mut o = opts();
    o.scan.excludes = vec![lode::scan::Glob::new("*.bin"), lode::scan::Glob::new("tree/docs/deep")];
    make(&arc, std::slice::from_ref(&e.src), &o);
    let a = Archive::open(&arc, &[]).unwrap();
    let v: Vec<String> = a.view(None).unwrap().iter().map(|e| e.path_lossy()).collect();
    assert!(!v.iter().any(|p| p.ends_with(".bin") || p.contains("deep")), "{v:?}");
    assert!(v.contains(&"tree/docs/readme.txt".to_string()));
}

#[test]
fn many_small_files_and_large_file_span_blocks() {
    let dir = lode::tmp::tempdir().unwrap();
    let src = dir.path().join("many");
    fs::create_dir_all(&src).unwrap();
    for i in 0..2000 {
        fs::write(src.join(format!("f{i:05}.txt")), format!("file number {i}\n").repeat(i % 50 + 1)).unwrap();
    }
    fs::write(src.join("big.dat"), random_bytes(6 << 20, 77)).unwrap();
    let arc = dir.path().join("m.lode");
    let mut o = opts();
    o.threads = 4;
    make(&arc, std::slice::from_ref(&src), &o);
    let a = Archive::open(&arc, &[]).unwrap();
    assert!(a.stats().data_records > 4);
    let out = dir.path().join("out");
    extract_all(&arc, &[], &out);
    assert_same_tree(&src, &out.join("many"));
}

#[test]
fn random_corruption_never_panics() {
    let dir = lode::tmp::tempdir().unwrap();
    let src = dir.path().join("small");
    fs::create_dir_all(src.join("d")).unwrap();
    fs::write(src.join("d/a.txt"), text(40_000, 1)).unwrap();
    fs::write(src.join("b.bin"), random_bytes(30_000, 2)).unwrap();
    symlink("d/a.txt", src.join("l")).unwrap();
    for (n, encrypted) in [(0u64, false), (1, true)] {
        let arc = dir.path().join(format!("f{n}.lode"));
        let mut o = opts();
        let creds: Vec<Credential> = if encrypted {
            o.passwords.push(Zeroizing::new(b"pw".to_vec()));
            vec![Credential::Password(Zeroizing::new(b"pw".to_vec()))]
        } else {
            vec![]
        };
        make(&arc, std::slice::from_ref(&src), &o);
        let pristine = fs::read(&arc).unwrap();
        let mut r = rng(1000 + n);
        for iter in 0..150 {
            let mut bytes = pristine.clone();
            match iter % 3 {
                0 => {
                    for _ in 0..(1 + r() % 8) {
                        let i = (r() % bytes.len() as u64) as usize;
                        bytes[i] ^= 1 << (r() % 8);
                    }
                }
                1 => {
                    let i = (r() % bytes.len() as u64) as usize;
                    let l = ((r() % 4096) as usize).min(bytes.len() - i);
                    for b in &mut bytes[i..i + l] {
                        *b = r() as u8;
                    }
                }
                _ => bytes.truncate((r() % bytes.len() as u64) as usize),
            }
            let path = dir.path().join("fuzz.lode");
            fs::write(&path, &bytes).unwrap();
            if let Ok(a) = Archive::open(&path, &creds) {
                let _ = lode::verify::verify(&a, None);
                if let Ok(view) = a.view(None) {
                    let a = Arc::new(a);
                    let out = dir.path().join(format!("fz{n}-{iter}"));
                    let mut xo = ExtractOptions::new();
                    xo.keep_going = true;
                    let _ = extract(&a, &view, &view, &out, &xo);
                }
            }
            let _ = lode::recovery::check(&fs::File::open(&path).unwrap(), false);
            if let Ok((a, _)) = lode::verify::salvage(&path, &creds) {
                let _ = a.view(None);
            }
        }
    }
}

/// Progress counts every byte, then reports the steps after the files
/// (recovery data, saving) instead of sitting at 100 %.
#[test]
fn progress_reports_every_stage() {
    use lode::writer::{Progress, Stage};
    use std::sync::atomic::Ordering;
    let e = env();
    let p = Arc::new(Progress::default());
    let mut o = opts();
    o.recovery_ppm = 30_000;
    o.progress = Some(Arc::clone(&p));
    let path = e.root.join("progress.lode");
    create(Output::Path { path: path.clone(), overwrite: false }, None, std::slice::from_ref(&e.src), &o).unwrap();
    let total = p.total_bytes.load(Ordering::Relaxed);
    assert!(total > 0);
    assert_eq!(p.bytes_read.load(Ordering::Relaxed), total);
    assert_eq!(p.stage(), Stage::Saving, "the last step is saving to disk");

    // A verify reports into any counter, e.g. a check stage.
    let a = lode::reader::Archive::open(&path, &[]).unwrap();
    p.set_stage(Stage::Checking, a.file_len());
    assert_eq!(p.stage_done.load(Ordering::Relaxed), 0);
    assert!(lode::verify::verify(&a, Some(&p.stage_done)).unwrap().ok());
    let checked = p.stage_done.load(Ordering::Relaxed);
    assert!(checked > 0 && checked <= a.file_len(), "{checked} of {}", a.file_len());

    // Extraction counts every byte too, holes of sparse files included.
    let p = Arc::new(Progress::default());
    let all = a.view(None).unwrap();
    let files: u64 = all.iter().filter(|e| e.kind() == lode::catalog::Kind::File).map(|e| e.size).sum();
    let x = lode::extract::ExtractOptions { progress: Some(Arc::clone(&p)), ..Default::default() };
    lode::extract::extract(&Arc::new(a), &all, &all, &e.root.join("progress-out"), &x).unwrap();
    assert_eq!(p.bytes_written.load(Ordering::Relaxed), files);
}
