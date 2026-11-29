//! `lode mount`: a read-only FUSE view of an archive.
//!
//! Files are served straight from the archive: a read decodes only the solid
//! blocks that hold the requested range (with an LRU block cache), so large
//! archives can be browsed, searched and copied from without extracting.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::err::{Context, Result};
use crate::fuse::{self, Attr, DirEntry, ReadOnlyFs};

use lode::catalog::{Entry, Kind, Segment, Timestamp};
use lode::reader::Archive;

/// `st_mode` type bits.
type FileType = u32;
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;
const S_IFCHR: u32 = 0o020000;
const S_IFBLK: u32 = 0o060000;
const S_IFIFO: u32 = 0o010000;

struct Node {
    parent: u64,
    /// `None` for directories implied by paths but not stored themselves.
    entry: Option<Entry>,
    kind: FileType,
    children: BTreeMap<Vec<u8>, u64>,
    /// Start offset of each content segment (files only).
    starts: Vec<u64>,
}

pub struct LodeFs {
    archive: Arc<Archive>,
    nodes: Vec<Node>,
    uid: u32,
    gid: u32,
    /// When the mount happened (times of directories not in the archive).
    now: i64,
}

fn time(t: Timestamp) -> (i64, u32) {
    (t.sec, t.nsec)
}

fn file_type(k: Kind) -> FileType {
    match k {
        Kind::File | Kind::Hardlink => S_IFREG,
        Kind::Dir => S_IFDIR,
        Kind::Symlink => S_IFLNK,
        Kind::CharDevice => S_IFCHR,
        Kind::BlockDevice => S_IFBLK,
        Kind::Fifo | Kind::Whiteout => S_IFIFO,
    }
}

impl LodeFs {
    pub fn new(archive: Arc<Archive>, view: Vec<Entry>) -> Self {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        let mut fs = Self {
            archive,
            nodes: vec![Node { parent: 1, entry: None, kind: S_IFDIR, children: BTreeMap::new(), starts: Vec::new() }],
            uid: lode::sys::uid(),
            gid: lode::sys::gid(),
            now,
        };
        // Resolve hard links to their targets' content.
        let by_path: std::collections::HashMap<Vec<u8>, Entry> =
            view.iter().filter(|e| e.kind() == Kind::File).map(|e| (e.path.clone(), e.clone())).collect();
        for mut e in view {
            if e.kind() == Kind::Hardlink {
                let Some(t) = by_path.get(&e.link_target) else { continue };
                let path = std::mem::take(&mut e.path);
                e = t.clone();
                e.path = path;
            }
            let path = e.path.clone();
            let comps: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
            if lode::extract::safe_components(&path).is_err() {
                continue;
            }
            let mut cur = 1u64;
            for (i, c) in comps.iter().enumerate() {
                let last = i + 1 == comps.len();
                let existing = fs.nodes[(cur - 1) as usize].children.get(*c).copied();
                let ino = match existing {
                    Some(ino) => ino,
                    None => {
                        fs.nodes.push(Node {
                            parent: cur,
                            entry: None,
                            kind: S_IFDIR,
                            children: BTreeMap::new(),
                            starts: Vec::new(),
                        });
                        let ino = fs.nodes.len() as u64;
                        fs.nodes[(cur - 1) as usize].children.insert(c.to_vec(), ino);
                        ino
                    }
                };
                if last {
                    let n = &mut fs.nodes[(ino - 1) as usize];
                    n.kind = file_type(e.kind());
                    let mut acc = 0u64;
                    n.starts = e
                        .segments
                        .iter()
                        .map(|s| {
                            let st = acc;
                            acc += s.len();
                            st
                        })
                        .collect();
                    n.entry = Some(e.clone());
                }
                cur = ino;
            }
        }
        fs
    }

    fn node(&self, ino: u64) -> Option<&Node> {
        let i = ino.checked_sub(1)? as usize;
        self.nodes.get(i)
    }

    fn attr(&self, ino: u64, n: &Node) -> Attr {
        let now = (self.now, 0);
        let (size, mode, uid, gid, mtime, atime, ctime, rdev) = match &n.entry {
            Some(e) => (
                if e.kind() == Kind::Symlink { e.link_target.len() as u64 } else { e.size },
                e.mode,
                e.uid,
                e.gid,
                time(e.mtime),
                time(e.atime),
                time(e.ctime),
                e.rdev as u32,
            ),
            None => (0, 0o755, self.uid, self.gid, now, now, now, 0),
        };
        Attr {
            ino,
            size,
            atime,
            mtime,
            ctime,
            mode: n.kind | (mode & 0o7777),
            nlink: if n.kind == S_IFDIR { 2 } else { 1 },
            uid,
            gid,
            rdev,
        }
    }

    fn read_range(&self, n: &Node, offset: u64, size: usize) -> lode::Result<Vec<u8>> {
        let Some(e) = &n.entry else { return Ok(Vec::new()) };
        if offset >= e.size {
            return Ok(Vec::new());
        }
        let end = (offset + size as u64).min(e.size);
        let mut out = Vec::with_capacity((end - offset) as usize);
        let mut i = n.starts.partition_point(|&s| s <= offset).saturating_sub(1);
        let mut pos = offset;
        while pos < end && i < e.segments.len() {
            let seg = &e.segments[i];
            let seg_start = n.starts[i];
            let seg_end = seg_start + seg.len();
            let a = (pos - seg_start) as usize;
            let b = (end.min(seg_end) - seg_start) as usize;
            match seg {
                Segment::Chunk(r) => {
                    let blk = self.archive.block(r.block)?;
                    out.extend_from_slice(&blk.chunk(r.idx, r.len)?[a..b]);
                }
                Segment::Hole(_) => out.resize(out.len() + (b - a), 0),
            }
            pos = seg_start + b as u64;
            i += 1;
        }
        Ok(out)
    }
}

impl ReadOnlyFs for LodeFs {
    fn lookup(&self, parent: u64, name: &[u8]) -> Result<Attr, i32> {
        let p = self.node(parent).ok_or(fuse::ENOENT)?;
        let ino = *p.children.get(name).ok_or(fuse::ENOENT)?;
        Ok(self.attr(ino, &self.nodes[(ino - 1) as usize]))
    }

    fn getattr(&self, ino: u64) -> Result<Attr, i32> {
        self.node(ino).map(|n| self.attr(ino, n)).ok_or(fuse::ENOENT)
    }

    fn readlink(&self, ino: u64) -> Result<Vec<u8>, i32> {
        match self.node(ino).and_then(|n| n.entry.as_ref()) {
            Some(e) if e.kind() == Kind::Symlink => Ok(e.link_target.clone()),
            _ => Err(fuse::EINVAL),
        }
    }

    fn read(&self, ino: u64, offset: u64, size: u32) -> Result<Vec<u8>, i32> {
        let n = self.node(ino).ok_or(fuse::ENOENT)?;
        self.read_range(n, offset, size as usize).map_err(|e| {
            eprintln!("lode mount: read error: {e}");
            fuse::EIO
        })
    }

    fn readdir(&self, ino: u64, f: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<(), i32> {
        let n = self.node(ino).ok_or(fuse::ENOENT)?;
        if !f(DirEntry { ino, mode: S_IFDIR, name: b"." }) || !f(DirEntry { ino: n.parent, mode: S_IFDIR, name: b".." })
        {
            return Ok(());
        }
        for (name, &child) in &n.children {
            if !f(DirEntry { ino: child, mode: self.nodes[(child - 1) as usize].kind, name }) {
                break;
            }
        }
        Ok(())
    }

    fn getxattr(&self, ino: u64, name: &[u8]) -> Result<Vec<u8>, i32> {
        let e = self.node(ino).and_then(|n| n.entry.as_ref()).ok_or(fuse::ENODATA)?;
        e.xattrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone()).ok_or(fuse::ENODATA)
    }

    fn listxattr(&self, ino: u64) -> Result<Vec<u8>, i32> {
        let mut buf = Vec::new();
        if let Some(e) = self.node(ino).and_then(|n| n.entry.as_ref()) {
            for (k, _) in &e.xattrs {
                buf.extend_from_slice(k);
                buf.push(0);
            }
        }
        Ok(buf)
    }
}

/// Mount and serve until unmounted or interrupted.
pub fn run(
    archive: Arc<Archive>,
    view: Vec<Entry>,
    mountpoint: &Path,
    cancel: Arc<AtomicBool>,
    quiet: bool,
) -> Result<()> {
    let fs = LodeFs::new(Arc::clone(&archive), view);
    // fusermount3 splits options at commas.
    let fsname = format!("lode:{}", archive.path().display()).replace([',', '\\'], "_");
    let options = format!("ro,nodev,nosuid,fsname={fsname},subtype=lode");
    let session = fuse::Session::mount(mountpoint, &options)
        .with_context(|| format!("mounting on {} (is fusermount3 installed?)", mountpoint.display()))?;
    if !quiet {
        eprintln!(
            "Mounted {} on {} (read-only). Press Ctrl-C or run `fusermount3 -u {}` to unmount.",
            archive.path().display(),
            mountpoint.display(),
            mountpoint.display()
        );
    }
    let done = AtomicBool::new(false);
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8);
    std::thread::scope(|s| {
        s.spawn(|| {
            // Ctrl-C: unmount, which ends the request loops.
            while !done.load(Ordering::SeqCst) {
                if cancel.load(Ordering::SeqCst) {
                    let _ = fuse::unmount(session.mountpoint());
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        session.serve(&fs, threads);
        done.store(true, Ordering::SeqCst);
    });
    if !quiet {
        eprintln!("Unmounted.");
    }
    Ok(())
}
