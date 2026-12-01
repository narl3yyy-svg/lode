//! Reading other archive formats through libarchive, including hostile archives.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use lode::extract::Overwrite;
use lode::foreign::{self, ForeignExtract};

fn have(tool: &str) -> bool {
    Command::new("sh").args(["-c", &format!("command -v {tool}")]).output().is_ok_and(|o| o.status.success())
}

fn sh(cwd: &Path, cmd: &str) {
    let ok = Command::new("sh").arg("-c").arg(cmd).current_dir(cwd).status().unwrap().success();
    assert!(ok, "command failed: {cmd}");
}

fn tree(root: &Path) -> PathBuf {
    let src = root.join("src");
    fs::create_dir_all(src.join("sub/deeper")).unwrap();
    fs::write(src.join("hello.txt"), "hello from a foreign archive\n".repeat(200)).unwrap();
    fs::write(
        src.join("sub/data.bin"),
        (0..100_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect::<Vec<_>>(),
    )
    .unwrap();
    fs::write(src.join("sub/deeper/empty"), b"").unwrap();
    std::os::unix::fs::symlink("hello.txt", src.join("link")).unwrap();
    src
}

fn same(a: &Path, b: &Path) {
    let out = Command::new("diff").args(["-r", "--no-dereference"]).arg(a).arg(b).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
}

fn roundtrip(name: &str, make: &str) {
    if !foreign::available() {
        eprintln!("libarchive not available, skipping");
        return;
    }
    let d = lode::tmp::tempdir().unwrap();
    tree(d.path());
    sh(d.path(), make);
    let arc = d.path().join(name);
    let listing = foreign::list(&arc, None).unwrap();
    let paths: Vec<String> = listing.entries.iter().map(|e| String::from_utf8_lossy(&e.path).into_owned()).collect();
    assert!(paths.iter().any(|p| p == "src/hello.txt"), "{paths:?}");
    assert!(paths.iter().any(|p| p == "src/sub/data.bin"), "{paths:?}");
    assert!(foreign::test(&arc, None, None, None).unwrap() > 100_000);
    let out = d.path().join("out");
    let rep = foreign::extract(&arc, &out, &ForeignExtract::default()).unwrap();
    assert!(rep.files >= 3, "{rep:?}");
    same(&d.path().join("src"), &out.join("src"));
    // Existing files are refused unless overwriting was asked for.
    assert!(foreign::extract(&arc, &out, &ForeignExtract::default()).is_err());
    let o = ForeignExtract { overwrite: Overwrite::Replace, ..Default::default() };
    foreign::extract(&arc, &out, &o).unwrap();
    // Selective extraction.
    let only = d.path().join("only");
    let sel = |p: &[u8]| p.starts_with(b"src/sub");
    let o = ForeignExtract { select: Some(&sel), ..Default::default() };
    foreign::extract(&arc, &only, &o).unwrap();
    assert!(only.join("src/sub/data.bin").exists() && !only.join("src/hello.txt").exists());
}

#[test]
fn tar_gz() {
    roundtrip("a.tar.gz", "tar czf a.tar.gz src");
}

#[test]
fn tar_xz() {
    if have("xz") {
        roundtrip("a.tar.xz", "tar cJf a.tar.xz src");
    }
}

#[test]
fn zip() {
    if have("7z") {
        roundtrip("a.zip", "7z a -tzip -snl a.zip src >/dev/null");
    } else if have("zip") {
        roundtrip("a.zip", "zip -qry a.zip src");
    }
}

#[test]
fn seven_zip() {
    if have("7z") {
        roundtrip("a.7z", "7z a -snl a.7z src >/dev/null");
    }
}

#[test]
fn not_an_archive() {
    if !foreign::available() {
        return;
    }
    let d = lode::tmp::tempdir().unwrap();
    let f = d.path().join("plain.txt");
    fs::write(&f, "just some text, not an archive at all\n".repeat(50)).unwrap();
    assert!(foreign::list(&f, None).is_err());
}

#[test]
fn hostile_archives_cannot_escape() {
    if !foreign::available() || !have("python3") {
        return;
    }
    let d = lode::tmp::tempdir().unwrap();
    let outside = d.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    // A tar with ../ traversal, an absolute path, and a symlink pointing
    // outside followed by a file written "through" it.
    let script = format!(
        r#"
import tarfile, io
def add(t, name, data=b"x", kind=tarfile.REGTYPE, link=""):
    i = tarfile.TarInfo(name); i.type = kind; i.linkname = link
    i.size = 0 if kind != tarfile.REGTYPE else len(data)
    t.addfile(i, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
with tarfile.open("evil.tar", "w") as t:
    add(t, "../escape.txt")
    add(t, "safe/../../escape2.txt")
    add(t, "/abs-escape.txt")
    add(t, "pivot", kind=tarfile.SYMTYPE, link="{outside}")
    add(t, "pivot/through-link.txt")
    add(t, "ok.txt", b"fine")
"#,
        outside = outside.display()
    );
    fs::write(d.path().join("mk.py"), script).unwrap();
    sh(d.path(), "python3 mk.py");
    let dest = d.path().join("dest");
    let rep = foreign::extract(&d.path().join("evil.tar"), &dest, &ForeignExtract::default()).unwrap();
    assert!(!d.path().join("escape.txt").exists());
    assert!(!d.path().join("escape2.txt").exists());
    assert!(!outside.join("through-link.txt").exists(), "wrote through a symlink");
    assert!(!Path::new("/abs-escape.txt").exists());
    // The absolute path is made relative (like tar), traversal entries and the
    // write through the symlink are skipped, and everything else arrives.
    assert!(dest.join("abs-escape.txt").exists());
    assert_eq!(fs::read(dest.join("ok.txt")).unwrap(), b"fine");
    assert!(rep.skipped >= 3, "{rep:?}");
    assert!(rep.warnings.iter().any(|w| w.contains("pivot")), "{:?}", rep.warnings);
}

#[test]
fn encrypted_zip_needs_and_uses_the_password() {
    if !foreign::available() || !have("7z") {
        return;
    }
    let d = lode::tmp::tempdir().unwrap();
    tree(d.path());
    sh(d.path(), "7z a -tzip -snl -pS3cret a.zip src >/dev/null");
    let arc = d.path().join("a.zip");
    let listing = foreign::list(&arc, None).unwrap();
    assert!(listing.encrypted);
    assert!(!foreign::check_passphrase(&arc, b"wrong").unwrap());
    assert!(foreign::check_passphrase(&arc, b"S3cret").unwrap());
    let out = d.path().join("out");
    let err = foreign::extract(&arc, &out, &ForeignExtract::default()).unwrap_err();
    assert!(matches!(err, lode::Error::KeyRequired), "{err:?}");
    let o = ForeignExtract { passphrase: Some(b"S3cret"), overwrite: Overwrite::Replace, ..Default::default() };
    let rep = foreign::extract(&arc, &out, &o).unwrap();
    // Every file is decrypted intact. libarchive cannot decrypt symlink
    // targets in encrypted zips, so the link is skipped with a warning
    // rather than created with a garbage target.
    for f in ["src/hello.txt", "src/sub/data.bin", "src/sub/deeper/empty"] {
        assert_eq!(fs::read(d.path().join(f)).unwrap(), fs::read(out.join(f)).unwrap(), "{f}");
    }
    let link = out.join("src/link");
    assert!(
        link.symlink_metadata().is_err() || fs::read_link(&link).unwrap() == Path::new("hello.txt"),
        "garbage link target"
    );
    assert!(rep.warnings.iter().any(|w| w.contains("link")) || link.exists(), "{:?}", rep.warnings);
}

#[test]
fn single_compressed_files() {
    if !foreign::available() {
        return;
    }
    let d = lode::tmp::tempdir().unwrap();
    let text = "a single compressed text file\n".repeat(500);
    fs::write(d.path().join("notes.txt"), &text).unwrap();
    sh(d.path(), "gzip -k notes.txt");
    let l = foreign::list(&d.path().join("notes.txt.gz"), None).unwrap();
    assert_eq!(l.entries.len(), 1);
    assert_eq!(l.entries[0].path, b"notes.txt");
    let out = d.path().join("out");
    foreign::extract(&d.path().join("notes.txt.gz"), &out, &ForeignExtract::default()).unwrap();
    assert_eq!(fs::read_to_string(out.join("notes.txt")).unwrap(), text);
    if have("zstd") {
        sh(d.path(), "zstd -q notes.txt -o notes.txt.zst");
        foreign::extract(&d.path().join("notes.txt.zst"), &d.path().join("z"), &ForeignExtract::default()).unwrap();
        assert_eq!(fs::read_to_string(d.path().join("z/notes.txt")).unwrap(), text);
    }
}

/// A single compressed file has no size in its header, so progress comes
/// from how much of the compressed file has been read.
#[test]
fn single_gz_reports_input_progress() {
    if !foreign::available() || !have("gzip") {
        eprintln!("libarchive or gzip not available, skipping");
        return;
    }
    use std::sync::atomic::{AtomicU64, Ordering};
    let d = lode::tmp::tempdir().unwrap();
    let data: Vec<u8> = (0..3_000_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
    fs::write(d.path().join("big.bin"), &data).unwrap();
    sh(d.path(), "gzip -1 big.bin");
    let arc = d.path().join("big.bin.gz");
    let len = fs::metadata(&arc).unwrap().len();
    let listing = foreign::list(&arc, None).unwrap();
    assert_eq!(listing.entries.iter().map(|e| e.size).sum::<u64>(), 0, "size is unknown up front");

    let (written, input) = (AtomicU64::new(0), AtomicU64::new(0));
    let o = ForeignExtract { progress: Some(&written), input_progress: Some(&input), ..Default::default() };
    foreign::extract(&arc, &d.path().join("out"), &o).unwrap();
    assert_eq!(written.load(Ordering::Relaxed), data.len() as u64);
    let read = input.load(Ordering::Relaxed);
    assert!(read > len / 2 && read <= len, "read {read} of {len}");
    assert_eq!(fs::read(d.path().join("out/big.bin")).unwrap(), data);

    let input = AtomicU64::new(0);
    assert_eq!(foreign::test(&arc, None, None, Some(&input)).unwrap(), data.len() as u64);
    assert!(input.load(Ordering::Relaxed) > len / 2);
}
