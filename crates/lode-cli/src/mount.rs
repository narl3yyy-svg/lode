//! `lode mount`: a read-only FUSE view of an archive.
//!
//! Files are served straight from the archive: a read decodes only the solid
//! blocks that hold the requested range (with an LRU block cache), so large
//! archives can be browsed, searched and copied from without extracting.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, LockOwner, MountOption,
    OpenFlags, ReplyAttr, ReplyData, ReplyDirectory, ReplyEntry, ReplyOpen, ReplyXattr, Request,
};

use lode::catalog::{Entry, Kind, Segment, Timestamp};
use lode::reader::Archive;

const TTL: Duration = Duration::from_secs(3600);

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
    destroyed: Arc<AtomicBool>,
}

fn time(t: Timestamp) -> SystemTime {
    if t.sec >= 0 {
        UNIX_EPOCH + Duration::new(t.sec as u64, t.nsec)
    } else {
        UNIX_EPOCH.checked_sub(Duration::new(t.sec.unsigned_abs(), 0)).unwrap_or(UNIX_EPOCH)
    }
}

fn file_type(k: Kind) -> FileType {
    match k {
        Kind::File | Kind::Hardlink => FileType::RegularFile,
        Kind::Dir => FileType::Directory,
        Kind::Symlink => FileType::Symlink,
        Kind::CharDevice => FileType::CharDevice,
        Kind::BlockDevice => FileType::BlockDevice,
        Kind::Fifo | Kind::Whiteout => FileType::NamedPipe,
    }
}

impl LodeFs {
    pub fn new(archive: Arc<Archive>, view: Vec<Entry>, destroyed: Arc<AtomicBool>) -> Self {
        // SAFETY: getuid/getgid have no preconditions.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let mut fs = Self {
            archive,
            nodes: vec![Node {
                parent: 1,
                entry: None,
                kind: FileType::Directory,
                children: BTreeMap::new(),
                starts: Vec::new(),
            }],
            uid,
            gid,
            destroyed,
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
                            kind: FileType::Directory,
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

    fn node(&self, ino: INodeNo) -> Option<&Node> {
        let i = ino.0.checked_sub(1)? as usize;
        self.nodes.get(i)
    }

    fn attr(&self, ino: u64, n: &Node) -> FileAttr {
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
            None => {
                let now = SystemTime::now();
                (0, 0o755, self.uid, self.gid, now, now, now, 0)
            }
        };
        FileAttr {
            ino: INodeNo(ino),
            size,
            blocks: size.div_ceil(512),
            atime,
            mtime,
            ctime,
            crtime: mtime,
            kind: n.kind,
            perm: (mode & 0o7777) as u16,
            nlink: if n.kind == FileType::Directory { 2 } else { 1 },
            uid,
            gid,
            rdev,
            blksize: 4096,
            flags: 0,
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

impl Filesystem for LodeFs {
    fn destroy(&mut self) {
        self.destroyed.store(true, Ordering::SeqCst);
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(p) = self.node(parent) else { return reply.error(Errno::ENOENT) };
        match p.children.get(name.as_bytes()) {
            Some(&ino) => {
                let n = &self.nodes[(ino - 1) as usize];
                reply.entry(&TTL, &self.attr(ino, n), Generation(0));
            }
            None => reply.error(Errno::ENOENT),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        match self.node(ino) {
            Some(n) => reply.attr(&TTL, &self.attr(ino.0, n)),
            None => reply.error(Errno::ENOENT),
        }
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        match self.node(ino).and_then(|n| n.entry.as_ref()) {
            Some(e) if e.kind() == Kind::Symlink => reply.data(&e.link_target),
            _ => reply.error(Errno::EINVAL),
        }
    }

    fn open(&self, _req: &Request, ino: INodeNo, flags: OpenFlags, _kill: bool, reply: ReplyOpen) {
        if self.node(ino).is_none() {
            return reply.error(Errno::ENOENT);
        }
        if flags.0 & libc::O_ACCMODE != libc::O_RDONLY {
            return reply.error(Errno::EROFS);
        }
        reply.opened(FileHandle(0), FopenFlags::FOPEN_KEEP_CACHE);
    }

    fn read(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let Some(n) = self.node(ino) else { return reply.error(Errno::ENOENT) };
        match self.read_range(n, offset, size as usize) {
            Ok(d) => reply.data(&d),
            Err(e) => {
                eprintln!("lode mount: read error: {e}");
                reply.error(Errno::EIO)
            }
        }
    }

    fn readdir(&self, _req: &Request, ino: INodeNo, _fh: FileHandle, offset: u64, mut reply: ReplyDirectory) {
        let Some(n) = self.node(ino) else { return reply.error(Errno::ENOENT) };
        let mut items: Vec<(u64, FileType, &[u8])> =
            vec![(ino.0, FileType::Directory, b"."), (n.parent, FileType::Directory, b"..")];
        for (name, &child) in &n.children {
            items.push((child, self.nodes[(child - 1) as usize].kind, name));
        }
        for (i, (child, kind, name)) in items.into_iter().enumerate().skip(offset as usize) {
            if reply.add(INodeNo(child), (i + 1) as u64, kind, OsStr::from_bytes(name)) {
                break;
            }
        }
        reply.ok();
    }

    fn getxattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, size: u32, reply: ReplyXattr) {
        let Some(e) = self.node(ino).and_then(|n| n.entry.as_ref()) else {
            return reply.error(Errno::ENODATA);
        };
        match e.xattrs.iter().find(|(k, _)| k == name.as_bytes()) {
            Some((_, v)) if size == 0 => reply.size(v.len() as u32),
            Some((_, v)) if (size as usize) < v.len() => reply.error(Errno::ERANGE),
            Some((_, v)) => reply.data(v),
            None => reply.error(Errno::ENODATA),
        }
    }

    fn listxattr(&self, _req: &Request, ino: INodeNo, size: u32, reply: ReplyXattr) {
        let mut buf = Vec::new();
        if let Some(e) = self.node(ino).and_then(|n| n.entry.as_ref()) {
            for (k, _) in &e.xattrs {
                buf.extend_from_slice(k);
                buf.push(0);
            }
        }
        if size == 0 {
            reply.size(buf.len() as u32)
        } else if (size as usize) < buf.len() {
            reply.error(Errno::ERANGE)
        } else {
            reply.data(&buf)
        }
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
    let destroyed = Arc::new(AtomicBool::new(false));
    let fs = LodeFs::new(Arc::clone(&archive), view, Arc::clone(&destroyed));
    let mut cfg = Config::default();
    cfg.mount_options = vec![
        MountOption::RO,
        MountOption::NoDev,
        MountOption::NoSuid,
        MountOption::FSName(format!("lode:{}", archive.path().display())),
        MountOption::Subtype("lode".into()),
    ];
    cfg.n_threads = Some(std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).min(8));
    let session = fuser::spawn_mount(fs, mountpoint, &cfg)
        .with_context(|| format!("mounting on {} (is fusermount3 installed?)", mountpoint.display()))?;
    if !quiet {
        eprintln!(
            "Mounted {} on {} (read-only). Press Ctrl-C or run `fusermount3 -u {}` to unmount.",
            archive.path().display(),
            mountpoint.display(),
            mountpoint.display()
        );
    }
    loop {
        if destroyed.load(Ordering::SeqCst) {
            session.join()?;
            break;
        }
        if cancel.load(Ordering::SeqCst) {
            session.umount_and_join()?;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !quiet {
        eprintln!("Unmounted.");
    }
    Ok(())
}
