//! Golden archives: `.lode` files written by earlier Lode releases, which every
//! later release must still read, decrypt, verify and repair exactly.
//!
//! The files in `tests/corpus/` were generated once and are never regenerated:
//! they are the proof that old archives keep working. To add fixtures for a new
//! format feature, add a new name to `generate` and run
//!
//!     cargo test -p lode-archive --test corpus -- --ignored generate
//!
//! which only writes the fixtures that do not exist yet.
//!
//! Each archive has a manifest (`NAME.gG.manifest`) describing exactly what the
//! release that wrote it extracted for generation G: paths, kinds, modes,
//! modification times, sizes, content checksums, link targets and extended
//! attributes. The manifest was taken from an extraction, so it captures that
//! release's behaviour, not just the source files.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lode::crypto::{Credential, KdfParams, PublicKey, SecretKey};
use lode::extract::{extract, ExtractOptions};
use lode::reader::Archive;
use lode::writer::{append, create, Output, WriteOptions};
use lode::zeroize::Zeroizing;

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus")
}

const PASSWORD: &[u8] = b"lode corpus password";
const SSH_PASSPHRASE: &str = "lode corpus passphrase";

// ---------------------------------------------------------------------------
// Deterministic data (only used while generating)

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

const WORDS: &[&str] = &[
    "archive", "lode", "data", "the", "of", "and", "recovery", "block", "chunk", "file", "folder", "a", "to", "is",
    "compress", "verify", "repair", "years", "disk", "backup", "with", "every", "byte", "in", "on", "stream", "index",
    "record", "key", "slot", "password", "header", "trailer", "for", "that", "it", "be",
];

fn text(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut v = Vec::with_capacity(n + 16);
    let mut col = 0;
    while v.len() < n {
        let w = WORDS[(r.next() % WORDS.len() as u64) as usize];
        v.extend_from_slice(w.as_bytes());
        col += w.len() + 1;
        if col > 70 {
            v.push(b'\n');
            col = 0;
        } else {
            v.push(b' ');
        }
    }
    v.truncate(n);
    v
}

fn noise(n: usize, seed: u64) -> Vec<u8> {
    let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 7);
    let mut v = Vec::with_capacity(n + 8);
    while v.len() < n {
        v.extend_from_slice(&r.next().to_le_bytes());
    }
    v.truncate(n);
    v
}

/// An x86-64 ELF-looking file full of relative calls (x86 filter).
fn x86_elf(calls: u32) -> Vec<u8> {
    let mut elf = vec![0u8; 64];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[18] = 0x3E;
    let mut r = Rng(41);
    for i in 0..calls {
        elf.push(0xE8);
        let target = (r.next() % 3000) as i32 * 16;
        elf.extend_from_slice(&(target - (elf.len() as i32 + 4)).to_le_bytes());
        elf.extend_from_slice(&[0x48, 0x89, 0xc7, (i % 5) as u8]);
    }
    elf
}

/// An AArch64 ELF-looking file full of BL instructions (arm64 filter).
fn arm64_elf(calls: u32) -> Vec<u8> {
    let mut elf = vec![0u8; 64];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[18] = 0xB7;
    let mut r = Rng(43);
    for i in 0..calls {
        let pc = elf.len() as i64;
        let target = (r.next() % 2500) as i64 * 64;
        let imm = (((target - pc) >> 2) as u32) & 0x03FF_FFFF;
        elf.extend_from_slice(&(0x9400_0000u32 | imm).to_le_bytes());
        elf.extend_from_slice(&(0xAA00_03E0u32 | (i % 7)).to_le_bytes());
    }
    elf
}

/// Slowly changing 32-bit samples (delta filter).
fn samples(n: usize) -> Vec<u8> {
    let mut r = Rng(47);
    let mut v = Vec::with_capacity(n * 4);
    let mut x: u32 = 100_000;
    for _ in 0..n {
        x = x.wrapping_add((r.next() % 64) as u32);
        v.extend_from_slice(&x.to_le_bytes());
    }
    v
}

/// Over 4 MiB with long-range repeats: zstd long-distance matching.
fn long_repeats() -> Vec<u8> {
    let base = text(256 * 1024, 99);
    let mut v = Vec::new();
    for i in 0..24u8 {
        let mut part = base.clone();
        part[(i as usize) * 997 % base.len()] = b'#';
        v.extend_from_slice(&part);
    }
    v
}

fn set_mtime(p: &Path, secs: u64) {
    let f = fs::File::options().write(true).open(p).unwrap();
    f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::new(secs, 123_456_789)).unwrap();
}

extern "C" {
    fn mkfifo(path: *const std::os::raw::c_char, mode: u32) -> i32;
    fn lsetxattr(
        path: *const std::os::raw::c_char,
        name: *const std::os::raw::c_char,
        value: *const u8,
        size: usize,
        flags: i32,
    ) -> i32;
    fn llistxattr(path: *const std::os::raw::c_char, list: *mut u8, size: usize) -> isize;
    fn lgetxattr(
        path: *const std::os::raw::c_char,
        name: *const std::os::raw::c_char,
        value: *mut u8,
        size: usize,
    ) -> isize;
}

fn cpath(p: &Path) -> CString {
    CString::new(p.as_os_str().as_bytes()).unwrap()
}

/// The full tree: every kind of entry and every codec path.
fn full_tree(root: &Path) {
    fs::create_dir_all(root.join("docs/deep/er")).unwrap();
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join("empty")).unwrap();
    fs::create_dir_all(root.join("data")).unwrap();
    fs::write(root.join("docs/readme.txt"), text(120_000, 1)).unwrap();
    fs::write(root.join("docs/deep/er/notes.md"), text(3_000, 2)).unwrap();
    fs::write(root.join("docs/empty.txt"), b"").unwrap();
    fs::write(root.join("docs/copy-of-readme.txt"), text(120_000, 1)).unwrap();
    fs::write(root.join("data/noise.bin"), noise(80_000, 3)).unwrap();
    fs::write(root.join("data/samples.dat"), samples(40_000)).unwrap();
    fs::write(root.join("bin/tool-x86"), x86_elf(20_000)).unwrap();
    fs::write(root.join("bin/tool-arm64"), arm64_elf(20_000)).unwrap();
    fs::set_permissions(root.join("bin/tool-x86"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(root.join("bin/tool-arm64"), fs::Permissions::from_mode(0o750)).unwrap();
    fs::hard_link(root.join("docs/readme.txt"), root.join("hardlink.txt")).unwrap();
    std::os::unix::fs::symlink("docs/readme.txt", root.join("link-to-readme")).unwrap();
    std::os::unix::fs::symlink("/nonexistent/target", root.join("dangling")).unwrap();
    fs::write(root.join(std::ffi::OsStr::from_bytes(b"weird-\xff\xfe-name")), b"bytes").unwrap();
    fs::write(root.join("ünïcødé 名前.txt"), "hello").unwrap();
    {
        let mut f = fs::File::create(root.join("sparse.img")).unwrap();
        f.set_len(8 << 20).unwrap();
        f.seek(SeekFrom::Start(3 << 20)).unwrap();
        f.write_all(&text(20_000, 5)).unwrap();
    }
    fs::write(root.join("setuid-ish"), b"x").unwrap();
    fs::set_permissions(root.join("setuid-ish"), fs::Permissions::from_mode(0o4750)).unwrap();
    fs::set_permissions(root.join("empty"), fs::Permissions::from_mode(0o1777)).unwrap();
    // SAFETY: valid NUL-terminated path.
    assert_eq!(unsafe { mkfifo(cpath(&root.join("fifo")).as_ptr(), 0o640) }, 0);
    let (p, k, v) = (cpath(&root.join("docs/readme.txt")), CString::new("user.lode-test").unwrap(), b"value\0with nul");
    // SAFETY: valid pointers and length. Fails harmlessly where user xattrs are unsupported.
    unsafe { lsetxattr(p.as_ptr(), k.as_ptr(), v.as_ptr(), v.len(), 0) };
    for (i, f) in
        ["docs/readme.txt", "docs/deep/er/notes.md", "data/noise.bin", "bin/tool-x86", "sparse.img"].iter().enumerate()
    {
        set_mtime(&root.join(f), 1_600_000_000 + i as u64 * 1000);
    }
}

fn small_tree(root: &Path) {
    fs::create_dir_all(root.join("letters")).unwrap();
    fs::write(root.join("letters/one.txt"), text(9_000, 11)).unwrap();
    fs::write(root.join("letters/two.txt"), text(4_000, 12)).unwrap();
    fs::write(root.join("photo.raw"), noise(3_000, 13)).unwrap();
    set_mtime(&root.join("letters/one.txt"), 1_700_000_000);
}

// ---------------------------------------------------------------------------
// Manifests

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn fnv(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

fn xattrs(p: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    let c = cpath(p);
    let mut buf = vec![0u8; 4096];
    // SAFETY: buffer and length match.
    let n = unsafe { llistxattr(c.as_ptr(), buf.as_mut_ptr(), buf.len()) };
    if n <= 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for name in buf[..n as usize].split(|&b| b == 0).filter(|n| n.starts_with(b"user.")) {
        let cn = CString::new(name).unwrap();
        let mut val = vec![0u8; 65536];
        // SAFETY: buffer and length match.
        let m = unsafe { lgetxattr(c.as_ptr(), cn.as_ptr(), val.as_mut_ptr(), val.len()) };
        if m >= 0 {
            val.truncate(m as usize);
            out.push((name.to_vec(), val));
        }
    }
    out.sort();
    out
}

/// One line per entry, sorted by path.
fn manifest(root: &Path) -> String {
    let mut lines = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for de in fs::read_dir(&dir).unwrap() {
            let p = de.unwrap().path();
            let md = fs::symlink_metadata(&p).unwrap();
            let rel = p.strip_prefix(root).unwrap().as_os_str().as_bytes().to_vec();
            let ft = md.file_type();
            let (kind, detail) = if ft.is_dir() {
                stack.push(p.clone());
                ("dir", String::new())
            } else if ft.is_symlink() {
                ("symlink", hex(fs::read_link(&p).unwrap().as_os_str().as_bytes()))
            } else if ft.is_file() {
                let data = fs::read(&p).unwrap();
                ("file", format!("{}:{:016x}", data.len(), fnv(&data)))
            } else {
                ("other", String::new())
            };
            let mode = if ft.is_symlink() { 0 } else { md.mode() & 0o7777 };
            let mtime = if ft.is_dir() || ft.is_symlink() {
                String::from("-")
            } else {
                format!("{}.{:09}", md.mtime(), md.mtime_nsec())
            };
            let xa: Vec<String> = xattrs(&p).iter().map(|(k, v)| format!("{}={}", hex(k), hex(v))).collect();
            lines.insert(rel.clone(), format!("{}\t{kind}\t{mode:o}\t{mtime}\t{detail}\t{}", hex(&rel), xa.join(",")));
        }
    }
    lines.into_values().map(|l| l + "\n").collect()
}

fn extract_view(a: &Arc<Archive>, generation: Option<u64>, dest: &Path) {
    let view = a.view(generation).unwrap();
    extract(a, &view, &view, dest, &ExtractOptions::new()).unwrap();
}

// ---------------------------------------------------------------------------
// The fixtures

struct Fixture {
    name: &'static str,
    /// Credentials that open it (each one alone must work).
    creds: fn() -> Vec<Vec<Credential>>,
}

fn read_fixture(name: &str) -> String {
    fs::read_to_string(corpus().join(name)).unwrap()
}

fn no_creds() -> Vec<Vec<Credential>> {
    vec![vec![]]
}

fn pw() -> Credential {
    Credential::Password(Zeroizing::new(PASSWORD.to_vec()))
}

fn password_creds() -> Vec<Vec<Credential>> {
    vec![vec![pw()]]
}

fn lodekey_creds() -> Vec<Vec<Credential>> {
    vec![vec![Credential::Secret(SecretKey::parse_file(&read_fixture("keys/lode.key")).unwrap())]]
}

fn ssh_creds() -> Vec<Vec<Credential>> {
    let plain = SecretKey::parse_file(&read_fixture("keys/ssh_plain")).unwrap();
    let locked =
        SecretKey::parse_file_with_passphrase(&read_fixture("keys/ssh_locked"), Some(SSH_PASSPHRASE.as_bytes()))
            .unwrap();
    vec![vec![pw()], vec![Credential::Secret(plain)], vec![Credential::Secret(locked)]]
}

const FIXTURES: &[Fixture] = &[
    Fixture { name: "balanced", creds: no_creds },
    Fixture { name: "fast", creds: no_creds },
    Fixture { name: "smallest", creds: no_creds },
    Fixture { name: "long", creds: no_creds },
    Fixture { name: "generations", creds: no_creds },
    Fixture { name: "stream", creds: no_creds },
    Fixture { name: "password", creds: password_creds },
    Fixture { name: "lodekey", creds: lodekey_creds },
    Fixture { name: "ssh", creds: ssh_creds },
];

fn options(recovery_ppm: u32) -> WriteOptions {
    WriteOptions { recovery_ppm, ..Default::default() }
}

fn write_manifests(name: &str, creds: &[Credential]) {
    let a = Arc::new(Archive::open(&corpus().join(format!("{name}.lode")), creds).unwrap());
    let gens = a.index().generations.len() as u64;
    for g in 1..=gens {
        let dir = lode::tmp::tempdir().unwrap();
        extract_view(&a, Some(g), dir.path());
        fs::write(corpus().join(format!("{name}.g{g}.manifest")), manifest(dir.path())).unwrap();
    }
}

#[test]
#[ignore = "writes new fixtures; run by hand"]
fn generate() {
    let dir = corpus();
    fs::create_dir_all(dir.join("keys")).unwrap();
    fs::create_dir_all(dir.join("zstd")).unwrap();
    let src = lode::tmp::tempdir().unwrap();
    let full = src.path().join("full");
    let small = src.path().join("small");
    full_tree(&full);
    small_tree(&small);
    let fast_kdf = KdfParams { m_kib: 1024, t: 1, p: 2 };
    let out = |name: &str| dir.join(format!("{name}.lode"));
    let new = |name: &str| !out(name).exists();
    let mk = |name: &str, inputs: &[PathBuf], o: &WriteOptions| {
        create(Output::Path { path: out(name), overwrite: false }, None, inputs, o).unwrap();
    };

    if !dir.join("keys/lode.key").exists() {
        let sk = SecretKey::generate().unwrap();
        fs::write(dir.join("keys/lode.key"), format!("# test key, not secret\n{}\n", *sk.to_text())).unwrap();
        fs::write(dir.join("keys/lode.pub"), format!("{}\n", sk.public())).unwrap();
        for (name, pass) in [("ssh_plain", ""), ("ssh_locked", SSH_PASSPHRASE)] {
            let ok = std::process::Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-C", "lode-corpus", "-N", pass, "-f"])
                .arg(dir.join("keys").join(name))
                .status()
                .unwrap()
                .success();
            assert!(ok);
        }
    }

    if new("balanced") {
        mk("balanced", std::slice::from_ref(&full), &options(30_000));
        write_manifests("balanced", &[]);
    }
    // "fast" and "smallest" were written by 0.4.1's fast and smallest modes,
    // which later releases no longer offer; they cannot be made again.
    if new("long") {
        let t = src.path().join("long");
        fs::create_dir_all(&t).unwrap();
        fs::write(t.join("repeats.txt"), long_repeats()).unwrap();
        mk("long", &[t], &options(10_000));
        write_manifests("long", &[]);
    }
    if new("generations") {
        let w = src.path().join("work");
        fs::create_dir_all(&w).unwrap();
        fs::write(w.join("a.txt"), text(60_000, 31)).unwrap();
        fs::write(w.join("b.txt"), text(30_000, 32)).unwrap();
        let mut o = options(30_000);
        o.label = "first".into();
        mk("generations", std::slice::from_ref(&w), &o);
        let mut a = text(60_000, 31);
        a[500..510].copy_from_slice(b"EDITEDEDIT");
        fs::write(w.join("a.txt"), &a).unwrap();
        fs::remove_file(w.join("b.txt")).unwrap();
        fs::write(w.join("c.txt"), text(2_000, 33)).unwrap();
        o.label = "second".into();
        append(&out("generations"), std::slice::from_ref(&w), &o, &[], true).unwrap();
        write_manifests("generations", &[]);
    }
    if new("stream") {
        let sink: Box<dyn Write + Send> = Box::new(fs::File::create(out("stream")).unwrap());
        create(Output::Writer, Some(sink), std::slice::from_ref(&small), &options(0)).unwrap();
        write_manifests("stream", &[]);
    }
    if new("password") {
        // Default Argon2id cost (256 MiB, 3 passes, 4 lanes).
        let mut o = options(30_000);
        o.passwords.push(Zeroizing::new(PASSWORD.to_vec()));
        mk("password", std::slice::from_ref(&small), &o);
        write_manifests("password", &[pw()]);
    }
    if new("lodekey") {
        let mut o = options(30_000);
        o.recipients.push(PublicKey::parse(&read_fixture("keys/lode.pub")).unwrap());
        mk("lodekey", std::slice::from_ref(&small), &o);
        write_manifests("lodekey", &lodekey_creds().remove(0));
    }
    if new("ssh") {
        let mut o = options(30_000);
        o.kdf = fast_kdf;
        o.passwords.push(Zeroizing::new(PASSWORD.to_vec()));
        o.recipients.push(PublicKey::parse(&read_fixture("keys/ssh_plain.pub")).unwrap());
        o.recipients.push(PublicKey::parse(&read_fixture("keys/ssh_locked.pub")).unwrap());
        mk("ssh", std::slice::from_ref(&small), &o);
        write_manifests("ssh", &[pw()]);
    }

    // Raw zstd frames from the reference implementation (the zstd command).
    let zdir = dir.join("zstd");
    let inputs: Vec<(&str, Vec<u8>)> = vec![
        ("text", text(200_000, 51)),
        ("binary", samples(30_000)),
        ("noise", noise(40_000, 52)),
        ("zeros", vec![0u8; 300_000]),
        ("tiny", b"a".to_vec()),
        ("empty", Vec::new()),
        ("long", long_repeats()),
    ];
    let mut sums = String::new();
    for (name, data) in &inputs {
        sums += &format!("{name}\t{}\t{:016x}\n", data.len(), fnv(data));
        let variants: &[(&str, &[&str])] = match *name {
            "text" => &[
                ("l1", &["-1"]),
                ("l3", &["-3"]),
                ("l9", &["-9"]),
                ("l12", &["-12"]),
                ("l19", &["-19"]),
                ("l22", &["--ultra", "-22"]),
                ("nocheck", &["-12", "--no-check"]),
            ],
            "long" => &[("l12long", &["-12", "--long=27"]), ("l19long", &["-19", "--long=27"])],
            _ => &[("l3", &["-3"]), ("l19", &["-19"])],
        };
        for (v, args) in variants {
            let path = zdir.join(format!("{name}.{v}.zst"));
            if path.exists() {
                continue;
            }
            let mut child = std::process::Command::new("zstd")
                .args(*args)
                .args(["-q", "-c", "--no-progress"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("the zstd command is needed to generate fixtures");
            let mut stdin = child.stdin.take().unwrap();
            let d = data.clone();
            let t = std::thread::spawn(move || stdin.write_all(&d).unwrap());
            let mut z = Vec::new();
            child.stdout.take().unwrap().read_to_end(&mut z).unwrap();
            t.join().unwrap();
            assert!(child.wait().unwrap().success());
            fs::write(&path, z).unwrap();
        }
    }
    fs::write(zdir.join("SUMS"), sums).unwrap();
    // Several frames back to back, with a skippable frame in between.
    if !zdir.join("multi.zst").exists() {
        let mut m = fs::read(zdir.join("tiny.l3.zst")).unwrap();
        m.extend_from_slice(&[0x50, 0x2A, 0x4D, 0x18, 4, 0, 0, 0, 1, 2, 3, 4]);
        m.extend_from_slice(&fs::read(zdir.join("binary.l3.zst")).unwrap());
        fs::write(zdir.join("multi.zst"), m).unwrap();
    }
}

// ---------------------------------------------------------------------------
// The checks every release must pass

#[test]
fn old_archives_extract_exactly() {
    for f in FIXTURES {
        let path = corpus().join(format!("{}.lode", f.name));
        for creds in (f.creds)() {
            let a = Arc::new(Archive::open(&path, &creds).unwrap_or_else(|e| panic!("{}: {e}", f.name)));
            let rep = lode::verify::verify(&a, None).unwrap();
            assert!(rep.ok(), "{}: {:?}", f.name, rep.problems);
            let gens = a.index().generations.len() as u64;
            for g in 1..=gens {
                let want = fs::read_to_string(corpus().join(format!("{}.g{g}.manifest", f.name))).unwrap();
                let dir = lode::tmp::tempdir().unwrap();
                extract_view(&a, Some(g), dir.path());
                let got = manifest(dir.path());
                compare(f.name, g, &want, &got, xattrs_supported(dir.path()));
            }
        }
    }
}

fn xattrs_supported(dir: &Path) -> bool {
    let p = dir.join(".xattr-probe");
    fs::write(&p, b"").unwrap();
    let (c, k) = (cpath(&p), CString::new("user.probe").unwrap());
    // SAFETY: valid pointers.
    let ok = unsafe { lsetxattr(c.as_ptr(), k.as_ptr(), b"1".as_ptr(), 1, 0) } == 0;
    fs::remove_file(&p).unwrap();
    ok
}

fn compare(name: &str, g: u64, want: &str, got: &str, with_xattrs: bool) {
    let strip = |s: &str| -> Vec<String> {
        s.lines()
            .filter(|l| !l.starts_with(&hex(b".xattr-probe")))
            .map(|l| if with_xattrs { l.to_string() } else { l.rsplit_once('\t').map(|(a, _)| a.to_string()).unwrap() })
            .collect()
    };
    let (w, g2) = (strip(want), strip(got));
    for (a, b) in w.iter().zip(&g2) {
        assert_eq!(a, b, "{name} generation {g}");
    }
    assert_eq!(w.len(), g2.len(), "{name} generation {g}: entry count");
}

#[test]
fn wrong_credentials_are_refused() {
    let bad = Credential::Password(Zeroizing::new(b"wrong".to_vec()));
    for name in ["ssh", "lodekey"] {
        assert!(Archive::open(&corpus().join(format!("{name}.lode")), &[bad.clone_for_test()]).is_err());
    }
}

trait CloneCred {
    fn clone_for_test(&self) -> Credential;
}

impl CloneCred for Credential {
    fn clone_for_test(&self) -> Credential {
        match self {
            Credential::Password(p) => Credential::Password(p.clone()),
            _ => unreachable!(),
        }
    }
}

/// Recovery data written by old releases is still checked and still repairs.
#[test]
fn old_recovery_data_repairs() {
    for name in ["balanced", "fast", "generations", "password"] {
        let orig = fs::read(corpus().join(format!("{name}.lode"))).unwrap();
        let dir = lode::tmp::tempdir().unwrap();
        let p = dir.path().join("damaged.lode");
        fs::write(&p, &orig).unwrap();
        let f = fs::File::options().read(true).write(true).open(&p).unwrap();
        let rep = lode::recovery::check(&f, false).unwrap();
        assert!(rep.has_recovery && rep.clean(), "{name}: {rep:?}");
        // Damage a few scattered bytes inside the protected region.
        let mut data = orig.clone();
        let n = data.len();
        // As many damaged shards as there are parity shards (at most 2).
        let k = rep.parity_shards.min(2) as usize;
        for (i, off) in [n / 7, n / 2][..k].iter().enumerate() {
            data[*off] ^= 0x5A + i as u8;
        }
        fs::write(&p, &data).unwrap();
        let f = fs::File::options().read(true).write(true).open(&p).unwrap();
        let rep = lode::recovery::check(&f, true).unwrap();
        assert!(rep.repaired_shards > 0, "{name}: {rep:?}");
        drop(f);
        assert!(fs::read(&p).unwrap() == orig, "{name}: repair did not restore the original bytes");
    }
}

/// Damage that hits the same group of shard hashes in both table copies
/// leaves those hashes unknown. Found by the `repair` fuzz target: repair
/// then regenerated parity and hashes from unchecked (damaged) data and
/// reported success, which made the damage permanent. Now unchecked data is
/// compared with the stored parity first.
#[test]
fn unknown_hashes_never_bless_damage() {
    let orig = fs::read(corpus().join("smallest.lode")).unwrap();
    let n = orig.len();
    let protected = u64::from_le_bytes(orig[n - 128 + 56..n - 128 + 64].try_into().unwrap()) as usize;
    // Inside the padding of the first table group, in each table copy
    // (FORMAT.md 8): both copies of the group fail their check.
    let table1 = 31_610;
    let table2 = 39_282;
    assert!(protected < table1 && table1 < table2 && table2 + 37 < n);
    let damage = |data: &mut Vec<u8>, with_data: bool| {
        for b in &mut data[table1..table1 + 27] {
            *b ^= 0x40;
        }
        for b in &mut data[table2..table2 + 37] {
            *b = 0xFF;
        }
        if with_data {
            for b in &mut data[3732..3732 + 27] {
                *b = 59;
            }
        }
    };
    let dir = lode::tmp::tempdir().unwrap();
    let p = dir.path().join("damaged.lode");

    // Tables and a data shard: the data cannot be checked, so the stripe is
    // reported as beyond repair and nothing is rewritten.
    let mut data = orig.clone();
    damage(&mut data, true);
    fs::write(&p, &data).unwrap();
    let f = fs::File::options().read(true).write(true).open(&p).unwrap();
    let rep = lode::recovery::check(&f, true).unwrap();
    assert!(!rep.fully_repairable() && !rep.metadata_repaired, "{rep:?}");
    drop(f);
    assert!(fs::read(&p).unwrap() == data, "repair changed a file it could not check");

    // Tables only: the data agrees with the parity, so the tables are rebuilt
    // and the file is exactly the original again.
    let mut data = orig.clone();
    damage(&mut data, false);
    fs::write(&p, &data).unwrap();
    let f = fs::File::options().read(true).write(true).open(&p).unwrap();
    let rep = lode::recovery::check(&f, true).unwrap();
    assert!(rep.fully_repairable() && rep.metadata_repaired, "{rep:?}");
    drop(f);
    assert!(fs::read(&p).unwrap() == orig, "repair did not restore the original bytes");
}

/// Both recovery header copies damaged (and a data shard): the layout is
/// rebuilt from the trailer, and repair restores every byte. Found by the
/// `repair` fuzz target, which saw "no recovery data" here before.
#[test]
fn both_recovery_headers_damaged() {
    let orig = fs::read(corpus().join("smallest.lode")).unwrap();
    let n = orig.len();
    let protected = u64::from_le_bytes(orig[n - 128 + 56..n - 128 + 64].try_into().unwrap()) as usize;
    let magic = b"\xF0LRCV\r\n\x00";
    let second = (protected + 1..n).find(|&i| orig[i..].starts_with(magic)).unwrap();
    assert!(orig[protected..].starts_with(magic));
    let mut data = orig.clone();
    for at in [protected, second] {
        data[at..at + 8].fill(0); // the magic of both copies
    }
    data[5000] ^= 0x77; // and a data shard
    let dir = lode::tmp::tempdir().unwrap();
    let p = dir.path().join("damaged.lode");
    fs::write(&p, &data).unwrap();
    let f = fs::File::options().read(true).write(true).open(&p).unwrap();
    let rep = lode::recovery::check(&f, true).unwrap();
    assert!(rep.has_recovery && rep.fully_repairable() && rep.repaired_shards == 1, "{rep:?}");
    drop(f);
    assert!(fs::read(&p).unwrap() == orig, "repair did not restore the original bytes");
}

/// Prune and compact work on archives written by earlier releases, and every
/// remaining generation still extracts exactly as recorded.
#[test]
fn old_archives_prune_and_compact() {
    use lode::prune::{compact, prune, Retention};
    let opts = WriteOptions::default();
    // Unencrypted, two generations: remove the first, then compact.
    let dir = lode::tmp::tempdir().unwrap();
    let p = dir.path().join("generations.lode");
    fs::copy(corpus().join("generations.lode"), &p).unwrap();
    let r = Retention { remove: vec![1], ..Default::default() };
    let s = prune(&p, &[], &r, &opts, false).unwrap();
    assert_eq!((s.kept, s.removed), (vec![2], vec![1]));
    let before = fs::metadata(&p).unwrap().len();
    let c = compact(&p, &[], &opts).unwrap();
    assert!(c.bytes_after < before, "{c:?}");
    // Encrypted: compact keeps the key slots, so the same password opens it.
    let q = dir.path().join("password.lode");
    fs::copy(corpus().join("password.lode"), &q).unwrap();
    compact(&q, &[pw()], &opts).unwrap();
    assert!(Archive::open(&q, &[]).is_err(), "still encrypted");

    for (path, name, creds, g, n) in [(&p, "generations", vec![], 2, 1), (&q, "password", vec![pw()], 1, 1)] {
        let a = Arc::new(Archive::open(path, &creds).unwrap());
        assert_eq!(a.index().generations.len(), n);
        assert!(lode::verify::verify(&a, None).unwrap().ok());
        assert!(lode::recovery::check(&fs::File::open(path).unwrap(), false).unwrap().clean());
        let want = fs::read_to_string(corpus().join(format!("{name}.g{g}.manifest"))).unwrap();
        let out = lode::tmp::tempdir().unwrap();
        extract_view(&a, Some(g), out.path());
        compare(name, g, &want, &manifest(out.path()), xattrs_supported(out.path()));
    }
}

/// Frames from the reference zstd decode to exactly the original data.
#[test]
fn reference_zstd_frames_decode() {
    let zdir = corpus().join("zstd");
    let sums: BTreeMap<String, (usize, String)> = fs::read_to_string(zdir.join("SUMS"))
        .unwrap()
        .lines()
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            (f[0].to_string(), (f[1].parse().unwrap(), f[2].to_string()))
        })
        .collect();
    let mut seen = 0;
    for de in fs::read_dir(&zdir).unwrap() {
        let p = de.unwrap().path();
        let fname = p.file_name().unwrap().to_string_lossy().into_owned();
        if !fname.ends_with(".zst") || fname == "multi.zst" {
            continue;
        }
        let input = fname.split('.').next().unwrap();
        let (len, sum) = &sums[input];
        let out = lode::codec::zstd_decode_frames(&fs::read(&p).unwrap(), 64 << 20)
            .unwrap_or_else(|e| panic!("{fname}: {e}"));
        assert_eq!(out.len(), *len, "{fname}");
        assert_eq!(format!("{:016x}", fnv(&out)), *sum, "{fname}");
        seen += 1;
    }
    assert!(seen >= 15);
    let multi = lode::codec::zstd_decode_frames(&fs::read(zdir.join("multi.zst")).unwrap(), 1 << 20).unwrap();
    assert_eq!(multi.len(), 1 + 120_000);
}

/// The fixtures exercise every codec and filter the format has.
#[test]
fn corpus_covers_every_codec_and_filter() {
    let mut seen = std::collections::BTreeSet::new();
    for f in FIXTURES {
        let creds = (f.creds)().remove(0);
        let a = Archive::open(&corpus().join(format!("{}.lode", f.name)), &creds).unwrap();
        for r in &a.index().records {
            if let Some(d) = &r.data {
                seen.insert((d.codec, d.filter));
            }
        }
    }
    let codecs: std::collections::BTreeSet<u8> = seen.iter().map(|x| x.0).collect();
    let filters: std::collections::BTreeSet<u8> = seen.iter().map(|x| x.1).collect();
    assert_eq!(codecs, [0, 1, 2].into(), "{seen:?}");
    assert_eq!(filters, [0, 1, 2, 3].into(), "{seen:?}");
}

/// Found by the `repair` fuzzer. Both copies of the recovery data's shard
/// hashes are damaged, and the same bit is flipped at the same place in two
/// data shards of one stripe. With one parity shard per stripe the two flips
/// cancel out in the parity check, so parity alone cannot see them. Repair
/// must not call the archive repaired (or rebuild hashes from the damaged
/// data); the archive's own record checksums show the damage.
#[test]
fn repair_does_not_trust_parity_alone() {
    let original = fs::read(corpus().join("smallest.lode")).unwrap();
    let mut d = original.clone();
    for at in [0usize, 12288, 34272, 39982] {
        d[at] ^= 1;
    }
    let dir = lode::tmp::tempdir().unwrap();
    let path = dir.path().join("damaged.lode");
    fs::write(&path, &d).unwrap();
    let file = fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
    let rep = lode::recovery::check(&file, true).unwrap();
    assert!(rep.metadata_damaged, "{rep:?}");
    let claims_repaired = rep.fully_repairable() && rep.metadata_repaired;
    let now = fs::read(&path).unwrap();
    let t = lode::reader::latest_trailer(&fs::File::open(corpus().join("smallest.lode")).unwrap()).unwrap();
    let p = t.protected_len as usize;
    assert!(!claims_repaired || now[..p] == original[..p], "reported repaired, but the data differs: {rep:?}");
    assert!(!rep.fully_repairable(), "damage parity cannot see must be reported: {rep:?}");
}
