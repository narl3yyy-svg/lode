//! Extraction of hostile entry lists: what a crafted archive's catalog could
//! hold. Paths with `..`, `.`, empty parts and absolute forms; symlinks that
//! point outside the destination (absolute, or climbing with `..`) followed by
//! entries written "through" them; hard links to such places; duplicate names
//! of different kinds; special files; content referring to real or missing
//! blocks. Everything is extracted twice, the second time over the first
//! result with the fuzzer's choice of overwrite policy.
//!
//! Extraction may fail or skip entries, but it must never panic and never
//! create, change or remove anything outside the destination: the sandbox
//! around it is compared before and after.
#![no_main]
use libfuzzer_sys::fuzz_target;
use lode::catalog::{ChunkRef, Entry, Kind, Segment};
use lode::extract::{extract, ExtractOptions, Overwrite};
use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

static SEED: &[u8] = include_bytes!("../../crates/lode-core/tests/corpus/long.lode");

/// The archive whose blocks file contents refer to (opened once).
fn archive() -> &'static (lode::tmp::TempDir, Arc<lode::reader::Archive>) {
    static A: OnceLock<(lode::tmp::TempDir, Arc<lode::reader::Archive>)> = OnceLock::new();
    A.get_or_init(|| {
        let dir = lode::tmp::tempdir().unwrap();
        let path = dir.path().join("seed.lode");
        std::fs::write(&path, SEED).unwrap();
        let a = lode::reader::Archive::open(&path, &[]).unwrap();
        (dir, Arc::new(a))
    })
}

/// Reads the fuzzer's bytes; zeros once they run out.
struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        match self.0.split_first() {
            Some((&b, rest)) => {
                self.0 = rest;
                b
            }
            None => 0,
        }
    }
    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

/// Names valid in an archive path (the last ones are unusual but legal).
const NAMES: [&[u8]; 9] = [b"a", b"b", b"c", b"link", b"outside", b"d e", b"\xFF", b"...", b"-"];
/// Names that make a path invalid.
const BAD: [&[u8]; 4] = [b"..", b".", b"", b"a\0b"];

/// An entry path. A whole archive is refused when any of its paths is
/// invalid, so invalid ones are kept rare enough for lists of valid entries
/// to reach extraction.
fn path(inp: &mut Input, outside: &[u8]) -> Vec<u8> {
    let hostile = inp.byte().is_multiple_of(16);
    let mut p = Vec::new();
    if hostile {
        match inp.byte() % 3 {
            0 => p.push(b'/'),
            1 => {
                p.extend_from_slice(outside);
                p.push(b'/');
            }
            _ => {}
        }
    }
    let parts = 1 + inp.byte() % 4;
    let bad_at = if hostile { inp.byte() % (parts + 1) } else { u8::MAX };
    for i in 0..parts {
        if i > 0 {
            p.push(b'/');
        }
        if i == bad_at {
            p.extend_from_slice(BAD[inp.byte() as usize % BAD.len()]);
        } else {
            p.extend_from_slice(NAMES[inp.byte() as usize % NAMES.len()]);
        }
    }
    if hostile && bad_at == parts {
        p.push(b'/');
    }
    p
}

/// A symlink target: mostly places outside the destination.
fn target(inp: &mut Input, outside: &[u8]) -> Vec<u8> {
    match inp.byte() % 6 {
        0 => outside.to_vec(),
        1 => [outside, b"/canary"].concat(),
        2 => b"../".repeat(1 + inp.byte() as usize % 6),
        3 => [b"../".repeat(1 + inp.byte() as usize % 6), b"outside".to_vec()].concat(),
        4 => [outside, b"/"].concat(),
        _ => {
            let mut t = NAMES[inp.byte() as usize % NAMES.len()].to_vec();
            if inp.byte().is_multiple_of(2) {
                t.push(b'/');
                t.extend_from_slice(NAMES[inp.byte() as usize % NAMES.len()]);
            }
            t
        }
    }
}

fn entries(inp: &mut Input, outside: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    while !inp.done() && out.len() < 24 {
        let kind = match inp.byte() % 8 {
            0 | 1 => Kind::File,
            2 | 3 => Kind::Dir,
            4 | 5 => Kind::Symlink,
            6 => Kind::Hardlink,
            _ => Kind::Fifo,
        };
        let mut e = Entry { path: path(inp, outside), kind: Some(kind), ..Default::default() };
        // Keep the owner able to read and remove what is made, so the sandbox
        // can be inspected and cleaned; the other bits are the fuzzer's.
        e.mode = (u32::from(inp.byte()) << 4 | u32::from(inp.byte()) & 0xF) & 0o7777 | 0o700;
        e.mtime.sec = i64::from(inp.byte() as i8) << 24;
        match kind {
            Kind::Symlink => e.link_target = target(inp, outside),
            Kind::Hardlink => {
                e.link_target = if inp.byte().is_multiple_of(2) { path(inp, outside) } else { target(inp, outside) }
            }
            Kind::File => {
                for _ in 0..inp.byte() % 3 {
                    let s = if inp.byte().is_multiple_of(2) {
                        Segment::Hole(u64::from(inp.byte()) << (inp.byte() % 12))
                    } else {
                        Segment::Chunk(ChunkRef {
                            block: u64::from(inp.byte() % 4),
                            idx: u32::from(inp.byte() % 8),
                            len: u32::from(inp.byte()) << (inp.byte() % 10),
                        })
                    };
                    e.segments.push(s);
                }
                e.size = e.segments.iter().map(Segment::len).sum();
            }
            _ => {}
        }
        if inp.byte().is_multiple_of(8) {
            e.xattrs.push((b"user.lode".to_vec(), vec![inp.byte()]));
        }
        out.push(e);
    }
    out
}

/// Everything under `root` except `skip`: path -> (kind, size, mode, mtime, content).
type Snapshot = BTreeMap<PathBuf, (u32, u64, u32, i64, Vec<u8>)>;

fn snapshot(root: &Path, skip: &Path, out: &mut Snapshot) {
    let Ok(rd) = std::fs::read_dir(root) else { return };
    for ent in rd.flatten() {
        let p = ent.path();
        if p == skip {
            continue;
        }
        let m = std::fs::symlink_metadata(&p).unwrap();
        let content = if m.file_type().is_file() {
            std::fs::read(&p).unwrap()
        } else if m.file_type().is_symlink() {
            std::os::unix::ffi::OsStrExt::as_bytes(std::fs::read_link(&p).unwrap().as_os_str()).to_vec()
        } else {
            Vec::new()
        };
        out.insert(p.clone(), (m.mode() & 0o170000, m.len(), m.mode() & 0o7777, m.mtime(), content));
        if m.file_type().is_dir() {
            snapshot(&p, skip, out);
        }
    }
}

/// Make everything under `p` removable again (a mode the fuzzer chose may
/// have taken the owner's write bit off a directory).
fn unlock(p: &Path) {
    if let Ok(m) = std::fs::symlink_metadata(p) {
        if m.file_type().is_dir() {
            let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
            if let Ok(rd) = std::fs::read_dir(p) {
                for e in rd.flatten() {
                    unlock(&e.path());
                }
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let (_keep, a) = archive();
    let sandbox = lode::tmp::tempdir().unwrap();
    // sandbox/up1/.../up6/dest: `..` from inside the destination reaches
    // directories of the sandbox, never above it (paths are at most four deep,
    // climbs at most six).
    let mut dest = sandbox.path().to_path_buf();
    for i in 1..=6 {
        dest.push(format!("up{i}"));
    }
    let outside = sandbox.path().join("up1/outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::create_dir_all(&dest).unwrap();
    std::fs::write(outside.join("canary"), b"must not change").unwrap();
    std::fs::write(sandbox.path().join("up1/up2/up3/up4/up5/outside"), b"nor this").unwrap();
    let mut before = Snapshot::new();
    snapshot(sandbox.path(), &dest, &mut before);

    let mut inp = Input(data);
    let policy = inp.byte();
    let outside_b = std::os::unix::ffi::OsStrExt::as_bytes(outside.as_os_str()).to_vec();
    let list = entries(&mut inp, &outside_b);

    let mut opts = ExtractOptions::new();
    opts.same_owner = Some(false);
    opts.threads = 1;
    opts.keep_going = policy & 4 != 0;
    let _ = extract(a, &list, &list, &dest, &opts);
    opts.overwrite = match policy % 3 {
        0 => Overwrite::Never,
        1 => Overwrite::Skip,
        _ => Overwrite::Replace,
    };
    let _ = extract(a, &list, &list, &dest, &opts);

    let mut after = Snapshot::new();
    snapshot(sandbox.path(), &dest, &mut after);
    unlock(sandbox.path());
    assert_eq!(before, after, "extraction changed something outside the destination");
});
