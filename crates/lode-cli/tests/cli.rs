//! Drives the real `lode` binary through every command.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn lode() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lode"))
}

fn run(args: &[&str]) -> Output {
    let out = lode().args(args).output().unwrap();
    assert!(
        out.status.success(),
        "lode {args:?} failed: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn tree(root: &Path) -> PathBuf {
    let src = root.join("src");
    fs::create_dir_all(src.join("sub")).unwrap();
    fs::write(src.join("a.txt"), "hello lode\n".repeat(1000)).unwrap();
    fs::write(
        src.join("sub/b.bin"),
        (0..50_000u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect::<Vec<_>>(),
    )
    .unwrap();
    std::os::unix::fs::symlink("a.txt", src.join("link")).unwrap();
    src
}

fn same(a: &Path, b: &Path) {
    let out = Command::new("diff").args(["-r", "--no-dereference", s(a), s(b)]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
}

#[test]
fn create_list_info_extract_verify() {
    let d = lode::tmp::tempdir().unwrap();
    let src = tree(d.path());
    let arc = d.path().join("t.lode");
    run(&["c", "-q", s(&arc), s(&src)]);
    let ls = run(&["l", s(&arc)]);
    let ls = String::from_utf8(ls.stdout).unwrap();
    assert!(ls.contains("src/a.txt") && ls.contains("src/sub/b.bin"), "{ls}");
    let ll = String::from_utf8(run(&["l", "-l", s(&arc)]).stdout).unwrap();
    assert!(ll.contains("src/link -> a.txt"), "{ll}");
    let info = String::from_utf8(run(&["info", s(&arc)]).stdout).unwrap();
    assert!(info.contains("Recovery") && info.contains("Root hash"), "{info}");
    run(&["t", "-q", s(&arc)]);
    let out = d.path().join("out");
    run(&["x", "-q", s(&arc), "-C", s(&out)]);
    same(&src, &out.join("src"));
    // Extracting again must refuse to overwrite.
    assert!(!lode().args(["x", "-q", s(&arc), "-C", s(&out)]).status().unwrap().success());
    run(&["x", "-q", "--overwrite", s(&arc), "-C", s(&out)]);
    // Partial extraction.
    let part = d.path().join("part");
    run(&["x", "-q", s(&arc), "src/sub", "-C", s(&part)]);
    assert!(part.join("src/sub/b.bin").exists() && !part.join("src/a.txt").exists());
    // cat
    let cat = run(&["cat", s(&arc), "src/a.txt"]);
    assert_eq!(cat.stdout, fs::read(src.join("a.txt")).unwrap());
}

#[test]
fn password_and_public_key() {
    let d = lode::tmp::tempdir().unwrap();
    let src = tree(d.path());
    let pw = d.path().join("pw");
    fs::write(&pw, "s3cret pass\n").unwrap();
    let arc = d.path().join("e.lode");
    run(&["c", "-q", "--kdf-memory", "8", "--password-file", s(&pw), s(&arc), s(&src)]);
    let bad = d.path().join("bad");
    fs::write(&bad, "nope\n").unwrap();
    let o = lode().args(["l", "--password-file", s(&bad), s(&arc)]).output().unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("wrong password"));
    run(&["t", "-q", "--password-file", s(&pw), s(&arc)]);

    let key = d.path().join("me.key");
    let pk = String::from_utf8(run(&["keygen", "-o", s(&key)]).stdout).unwrap();
    let pk = pk.trim();
    assert!(pk.starts_with("lodepk1"));
    let arc2 = d.path().join("pk.lode");
    run(&["c", "-q", "-R", pk, s(&arc2), s(&src)]);
    let out = d.path().join("out");
    run(&["x", "-q", "-i", s(&key), s(&arc2), "-C", s(&out)]);
    same(&src, &out.join("src"));
}

#[test]
fn corrupt_repair_salvage() {
    let d = lode::tmp::tempdir().unwrap();
    let src = tree(d.path());
    let arc = d.path().join("r.lode");
    run(&["c", "-q", "-r", "10", s(&arc), s(&src)]);
    let mut bytes = fs::read(&arc).unwrap();
    for i in (200..2000).step_by(7) {
        bytes[i] ^= 0x5a;
    }
    fs::write(&arc, &bytes).unwrap();
    let st = lode().args(["t", "-q", s(&arc)]).stderr(Stdio::null()).status().unwrap();
    assert_eq!(st.code(), Some(2), "verify must report damage");
    run(&["repair", s(&arc)]);
    run(&["t", "-q", s(&arc)]);
    let out = d.path().join("out");
    run(&["x", "-q", s(&arc), "-C", s(&out)]);
    same(&src, &out.join("src"));

    // Salvage from an archive whose end has been cut off.
    let arc2 = d.path().join("s.lode");
    run(&["c", "-q", "-r", "0", s(&arc2), s(&src)]);
    let len = fs::metadata(&arc2).unwrap().len();
    fs::OpenOptions::new().write(true).open(&arc2).unwrap().set_len(len - 300).unwrap();
    let sal = d.path().join("sal");
    let o = lode().args(["salvage", s(&arc2), "-C", s(&sal)]).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stderr).contains("Salvaged"), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(fs::read(sal.join("src/a.txt")).unwrap(), fs::read(src.join("a.txt")).unwrap());
}

#[test]
fn append_snapshot_and_protect() {
    let d = lode::tmp::tempdir().unwrap();
    let src = tree(d.path());
    let arc = d.path().join("g.lode");
    run(&["c", "-q", "-r", "0", s(&arc), s(&src)]);
    fs::write(src.join("new.txt"), "new file").unwrap();
    fs::remove_file(src.join("sub/b.bin")).unwrap();
    run(&["a", "-q", "--snapshot", "--label", "second", s(&arc), s(&src)]);
    let latest = String::from_utf8(run(&["l", s(&arc)]).stdout).unwrap();
    assert!(latest.contains("src/new.txt") && !latest.contains("b.bin"));
    let first = String::from_utf8(run(&["l", "-g", "1", s(&arc)]).stdout).unwrap();
    assert!(first.contains("b.bin") && !first.contains("new.txt"));
    let info = String::from_utf8(run(&["info", s(&arc)]).stdout).unwrap();
    assert!(info.contains("snapshot") && info.contains("second"));
    run(&["protect", "-r", "5", s(&arc)]);
    run(&["t", "-q", s(&arc)]);
}

#[test]
fn stdout_streaming() {
    let d = lode::tmp::tempdir().unwrap();
    let src = tree(d.path());
    let arc = d.path().join("p.lode");
    let o = lode().args(["c", "-q", "-", s(&src)]).output().unwrap();
    assert!(o.status.success());
    fs::write(&arc, &o.stdout).unwrap();
    let out = d.path().join("out");
    run(&["x", "-q", s(&arc), "-C", s(&out)]);
    same(&src, &out.join("src"));
}

#[test]
fn other_formats_list_and_extract() {
    let d = lode::tmp::tempdir().unwrap();
    let src = tree(d.path());
    let ok = Command::new("tar").args(["czf", "a.tar.gz", "src"]).current_dir(d.path()).status().unwrap();
    assert!(ok.success());
    let arc = d.path().join("a.tar.gz");
    let ls = String::from_utf8(run(&["l", s(&arc)]).stdout).unwrap();
    assert!(ls.contains("src/a.txt") && ls.contains("src/sub/b.bin"), "{ls}");
    let out = d.path().join("out");
    run(&["x", "-q", s(&arc), "-C", s(&out)]);
    same(&src, &out.join("src"));
    // Pattern selection works for other formats too.
    let part = d.path().join("part");
    run(&["x", "-q", s(&arc), "src/sub", "-C", s(&part)]);
    assert!(part.join("src/sub/b.bin").exists() && !part.join("src/a.txt").exists());
}

#[test]
fn help_for_each_command() {
    for args in [&["help", "create"][..], &["help", "c"], &["create", "--help"]] {
        let out = lode().args(args).output().unwrap();
        assert!(out.status.success());
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.starts_with("Create a new archive."), "{args:?}: {text}");
        assert!(text.contains("--recovery"));
    }
    let out = lode().args(["help"]).output().unwrap();
    assert!(String::from_utf8(out.stdout).unwrap().contains("Commands:"));
    assert!(!lode().args(["help", "nope"]).output().unwrap().status.success());
    // The compression modes are gone; their options are refused.
    for opt in ["--fast", "--smallest", "--mode=fast", "--level=3"] {
        assert!(!lode().args(["c", opt, "x.lode", "."]).output().unwrap().status.success(), "{opt}");
    }
}
