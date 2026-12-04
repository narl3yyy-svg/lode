//! Safe extraction.
//!
//! Archive paths are untrusted. Every entry is created relative to an open
//! directory descriptor of the destination, walking each path component with
//! `openat(O_NOFOLLOW | O_DIRECTORY)`. Absolute paths, `.` and `..` components
//! and NUL bytes are rejected, and existing symlinks are never followed, so an
//! archive cannot write outside the destination (no "zip slip", no symlink
//! tricks). Files are created with `O_EXCL` unless overwriting was requested.
//!
//! Metadata is applied in the order that preserves it: content, owner,
//! permissions, extended attributes (ACLs, SELinux, capabilities), then
//! timestamps. Directory metadata is applied last, deepest first, so
//! read-only directories can still be populated.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver};
use std::sync::Arc;

use crate::catalog::{Entry, Kind, Segment};
use crate::error::{Error, IoContext, Result};
use crate::reader::{Archive, Block};
use crate::sys::{self, NameCache};
use crate::writer::Progress;

/// What to do when a destination path already exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Overwrite {
    /// Stop with an error (default).
    #[default]
    Never,
    /// Leave the existing file alone.
    Skip,
    /// Replace files, links and empty directories.
    Replace,
}

#[derive(Clone, Default)]
pub struct ExtractOptions {
    pub overwrite: Overwrite,
    /// Restore owners. `None`: only when running as root.
    pub same_owner: Option<bool>,
    pub xattrs: bool,
    pub threads: usize,
    /// Continue past damaged files (missing data is left as zeros and
    /// reported) instead of stopping at the first error. Used by salvage.
    pub keep_going: bool,
    pub progress: Option<Arc<Progress>>,
    pub cancel: Option<Arc<AtomicBool>>,
}

impl ExtractOptions {
    pub fn new() -> Self {
        Self { xattrs: true, ..Default::default() }
    }
}

#[derive(Debug, Default, Clone)]
pub struct ExtractReport {
    pub files: u64,
    pub dirs: u64,
    pub links: u64,
    pub others: u64,
    pub skipped: u64,
    pub bytes: u64,
    /// Files restored with missing content (only with `keep_going`).
    pub damaged: u64,
    pub warnings: Vec<String>,
}

/// Split and validate an archive path.
pub fn safe_components(path: &[u8]) -> Result<Vec<&[u8]>> {
    let bad = || Error::UnsafePath(String::from_utf8_lossy(path).into_owned());
    if path.is_empty() || path.contains(&0) {
        return Err(bad());
    }
    let comps: Vec<&[u8]> = path.split(|&b| b == b'/').collect();
    if comps.iter().any(|c| c.is_empty() || *c == b"." || *c == b"..") {
        return Err(bad());
    }
    Ok(comps)
}

/// Decoded blocks for one extraction. A background thread decodes blocks in
/// the order files first need them; each block is kept only while chunks of
/// it remain to be written, so memory stays bounded by the work in flight.
/// The archive's shared block cache is left alone: an extraction must not
/// leave hundreds of megabytes behind in an archive that stays open (the
/// desktop app keeps it open to browse).
struct Prefetch {
    rx: Option<Receiver<(u64, Result<Arc<Block>>)>>,
    /// Blocks received and still needed.
    held: HashMap<u64, Arc<Block>>,
    held_bytes: usize,
    /// Chunk reads each block still has to serve.
    uses: HashMap<u64, usize>,
    /// The thread decoding ahead; joined on drop, so no decoding (and no
    /// memory or open archive) outlives the extraction.
    producer: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Prefetch {
    fn drop(&mut self) {
        // Closing the channel stops the producer after its current window.
        self.rx = None;
        if let Some(h) = self.producer.take() {
            let _ = h.join();
        }
    }
}

impl Prefetch {
    fn start(archive: Arc<Archive>, entries: &[Entry], threads: usize) -> Self {
        let order = Archive::block_order(entries);
        let mut uses: HashMap<u64, usize> = HashMap::new();
        for e in entries.iter().filter(|e| e.kind() == Kind::File) {
            for s in &e.segments {
                if let Segment::Chunk(r) = s {
                    *uses.entry(r.block).or_default() += 1;
                }
            }
        }
        // Decoding needs about two blocks per worker; keep within the read budget.
        let per_block = archive.max_block_raw().max(1);
        let window = crate::par::workers_for(crate::par::READ_MEMORY, 2 * per_block).min(threads.max(1));
        let (tx, rx) = sync_channel(1);
        let producer = std::thread::spawn(move || {
            for w in order.chunks(window) {
                let res: Vec<_> = crate::par::map_with(w, window, |&s| (s, archive.load_block(s).map(Arc::new)));
                for r in res {
                    if tx.send(r).is_err() {
                        return;
                    }
                }
            }
        });
        Self { rx: Some(rx), held: HashMap::new(), held_bytes: 0, uses, producer: Some(producer) }
    }

    fn keep(&mut self, seq: u64, b: &Arc<Block>) {
        if self.uses.get(&seq).copied().unwrap_or(0) > 0 && !self.held.contains_key(&seq) {
            self.held_bytes += b.raw.len();
            self.held.insert(seq, Arc::clone(b));
        }
    }

    fn get(&mut self, archive: &Archive, seq: u64) -> Result<Arc<Block>> {
        if let Some(b) = self.held.get(&seq) {
            return Ok(Arc::clone(b));
        }
        while let Some(rx) = &self.rx {
            match rx.recv() {
                Ok((s, r)) => {
                    if s == seq {
                        let b = r?;
                        self.keep(s, &b);
                        return Ok(b);
                    }
                    if let Ok(b) = r {
                        self.keep(s, &b);
                    }
                }
                Err(_) => self.rx = None,
            }
        }
        // Not prefetched (or dropped to save memory): decode it now.
        let b = Arc::new(archive.load_block(seq)?);
        self.keep(seq, &b);
        Ok(b)
    }

    /// One chunk of `seq` was written: drop the block after its last use.
    fn release(&mut self, seq: u64) {
        let left = self.uses.get_mut(&seq).map(|n| {
            *n = n.saturating_sub(1);
            *n
        });
        if left.unwrap_or(0) == 0 {
            if let Some(b) = self.held.remove(&seq) {
                self.held_bytes -= b.raw.len();
            }
        }
        // Blocks needed again only much later (deduplicated files far apart)
        // are dropped when too many pile up, and decoded again when needed.
        while self.held_bytes > crate::par::READ_MEMORY {
            let Some(&victim) = self.held.keys().next() else { break };
            if let Some(b) = self.held.remove(&victim) {
                self.held_bytes -= b.raw.len();
            }
        }
    }
}

struct Ctx {
    root: OwnedFd,
    dirs: HashMap<Vec<u8>, OwnedFd>,
    opts: ExtractOptions,
    owner: bool,
    names: NameCache,
    report: ExtractReport,
    xattr_warned: bool,
    damaged: u64,
    damaged_paths: std::collections::HashSet<Vec<u8>>,
}

const O_FILE: i32 = sys::c::O_WRONLY | sys::c::O_CREAT | sys::c::O_EXCL | sys::c::O_NOFOLLOW;

impl Ctx {
    /// Open (creating as needed) the directory holding `comps[..n]`.
    fn parent(&mut self, comps: &[&[u8]]) -> Result<BorrowedFd<'_>> {
        let key = comps.join(&b'/');
        if !self.dirs.contains_key(&key) {
            if self.dirs.len() > 512 {
                self.dirs.clear();
            }
            let mut cur: Option<OwnedFd> = None;
            for c in comps {
                let base = cur.as_ref().map(|f| f.as_fd()).unwrap_or(self.root.as_fd());
                let fd = match sys::open_dir_at(base, c) {
                    Ok(fd) => fd,
                    Err(e) if e.raw_os_error() == Some(sys::c::ENOENT) => {
                        match sys::mkdirat(base, c, 0o755) {
                            Ok(()) => {}
                            Err(e) if e.raw_os_error() == Some(sys::c::EEXIST) => {}
                            Err(e) => return Err(Error::path(String::from_utf8_lossy(&key).into_owned(), e)),
                        }
                        sys::open_dir_at(base, c)
                            .map_err(|e| Error::path(String::from_utf8_lossy(&key).into_owned(), e))?
                    }
                    Err(e) if e.raw_os_error() == Some(sys::c::ELOOP) || e.raw_os_error() == Some(sys::c::ENOTDIR) => {
                        return Err(Error::UnsafePath(format!(
                            "{}: a path component is a symlink or not a directory",
                            String::from_utf8_lossy(&key)
                        )))
                    }
                    Err(e) => return Err(Error::path(String::from_utf8_lossy(&key).into_owned(), e)),
                };
                cur = Some(fd);
            }
            match cur {
                Some(fd) => {
                    self.dirs.insert(key.clone(), fd);
                }
                None => return Ok(self.root.as_fd()),
            }
        }
        Ok(self.dirs[&key].as_fd())
    }

    /// Handle an existing destination. Returns false to skip the entry.
    fn make_room(&mut self, comps: &[&[u8]], name: &[u8], display: &[u8], want_dir: bool) -> Result<bool> {
        let policy = self.opts.overwrite;
        let parent = self.parent(comps)?;
        let Some(mode) = sys::lstat_mode_at(parent, name).at(String::from_utf8_lossy(display).into_owned())? else {
            return Ok(true);
        };
        let is_dir = mode & sys::c::S_IFMT == sys::c::S_IFDIR;
        if want_dir && is_dir {
            return Ok(true);
        }
        match policy {
            Overwrite::Never => Err(Error::AlreadyExists(String::from_utf8_lossy(display).into_owned().into())),
            Overwrite::Skip => {
                self.report.skipped += 1;
                Ok(false)
            }
            Overwrite::Replace => {
                sys::unlinkat(parent, name, is_dir)
                    .map_err(|e| Error::path(String::from_utf8_lossy(display).into_owned(), e))?;
                self.dirs.clear(); // a cached directory may have been replaced
                Ok(true)
            }
        }
    }

    fn ids(&mut self, e: &Entry) -> (u32, u32) {
        let uid = self.names.uid_of(&e.user).unwrap_or(e.uid);
        let gid = self.names.gid_of(&e.group).unwrap_or(e.gid);
        (uid, gid)
    }

    fn warn(&mut self, msg: String) {
        if self.report.warnings.len() < 1000 {
            self.report.warnings.push(msg);
        }
    }

    fn apply_fd_meta(&mut self, fd: BorrowedFd<'_>, e: &Entry) {
        let p = e.path_lossy();
        if self.owner {
            let (u, g) = self.ids(e);
            if let Err(err) = sys::fchown(fd, u, g) {
                self.warn(format!("{p}: cannot set owner: {err}"));
            }
        }
        if let Err(err) = sys::fchmod(fd, e.mode) {
            self.warn(format!("{p}: cannot set permissions: {err}"));
        }
        if self.opts.xattrs {
            for (k, v) in &e.xattrs {
                if let Err(err) = sys::set_xattr_fd(fd, k, v) {
                    if !self.xattr_warned {
                        self.xattr_warned = true;
                        self.warn(format!(
                            "{p}: cannot restore extended attribute {} ({err}); further xattr errors are not shown",
                            String::from_utf8_lossy(k)
                        ));
                    }
                }
            }
        }
        if let Err(err) = sys::futimens(fd, (e.atime.sec, e.atime.nsec), (e.mtime.sec, e.mtime.nsec)) {
            self.warn(format!("{p}: cannot set times: {err}"));
        }
    }

    fn write_file(&mut self, e: &Entry, archive: &Archive, pf: &mut Prefetch) -> Result<()> {
        let comps = safe_components(&e.path)?;
        let (name, dirs) = comps.split_last().expect("non-empty");
        if !self.make_room(dirs, name, &e.path, false)? {
            return Ok(());
        }
        let parent = self.parent(dirs)?;
        let fd = sys::openat(parent, name, O_FILE, 0o600).at(e.path_lossy())?;
        let file = File::from(fd);
        if let Err(err) = self.fill_file(&file, e, archive, pf) {
            // Leave no half-written file that could pass for the real one.
            drop(file);
            if let Ok(parent) = self.parent(dirs) {
                let _ = sys::unlinkat(parent, name, false);
            }
            return Err(err);
        }
        Ok(())
    }

    /// Write the content and metadata of a file just created.
    fn fill_file(&mut self, file: &File, e: &Entry, archive: &Archive, pf: &mut Prefetch) -> Result<()> {
        let mut off = 0u64;
        let mut missing = 0u64;
        let mut first_err: Option<String> = None;
        for s in &e.segments {
            match s {
                Segment::Chunk(r) => {
                    let got = pf.get(archive, r.block).and_then(|b| {
                        b.chunk(r.idx, r.len)?;
                        Ok(b)
                    });
                    match got {
                        Ok(b) => {
                            let data = b.chunk(r.idx, r.len)?;
                            file.write_all_at(data, off).at(e.path_lossy())?;
                            if let Some(p) = &self.opts.progress {
                                p.bytes_written.fetch_add(data.len() as u64, Ordering::Relaxed);
                            }
                            drop(b);
                            pf.release(r.block);
                        }
                        Err(err) if self.opts.keep_going => {
                            missing += u64::from(r.len);
                            first_err.get_or_insert(err.to_string());
                        }
                        Err(err) => return Err(err),
                    }
                }
                Segment::Hole(len) => {
                    // Nothing to write, but it counts towards the file's size.
                    if let Some(p) = &self.opts.progress {
                        p.bytes_written.fetch_add(*len, Ordering::Relaxed);
                    }
                }
            }
            off += s.len();
        }
        sys::ftruncate(file.as_fd(), e.size).at(e.path_lossy())?;
        self.apply_fd_meta(file.as_fd(), e);
        if missing > 0 {
            self.damaged += 1;
            self.damaged_paths.insert(e.path.clone());
            self.warn(format!(
                "{}: DAMAGED, {missing} of {} bytes could not be recovered and are zero-filled ({})",
                e.path_lossy(),
                e.size,
                first_err.unwrap_or_default()
            ));
        }
        self.report.files += 1;
        self.report.bytes += e.size;
        Ok(())
    }

    fn make_dir(&mut self, e: &Entry) -> Result<()> {
        let comps = safe_components(&e.path)?;
        let (name, dirs) = comps.split_last().expect("non-empty");
        if !self.make_room(dirs, name, &e.path, true)? {
            return Ok(());
        }
        let parent = self.parent(dirs)?;
        match sys::mkdirat(parent, name, 0o700) {
            Ok(()) => {}
            Err(err) if err.raw_os_error() == Some(sys::c::EEXIST) => {}
            Err(err) => return Err(Error::path(e.path_lossy(), err)),
        }
        self.report.dirs += 1;
        Ok(())
    }

    fn finish_dir(&mut self, e: &Entry) -> Result<()> {
        let comps = safe_components(&e.path)?;
        let fd = {
            let (name, dirs) = comps.split_last().expect("non-empty");
            let parent = self.parent(dirs)?;
            sys::open_dir_at(parent, name).at(e.path_lossy())?
        };
        self.apply_fd_meta(fd.as_fd(), e);
        Ok(())
    }

    fn make_symlink(&mut self, e: &Entry) -> Result<()> {
        let comps = safe_components(&e.path)?;
        let (name, dirs) = comps.split_last().expect("non-empty");
        if !self.make_room(dirs, name, &e.path, false)? {
            return Ok(());
        }
        let parent_raw;
        {
            let parent = self.parent(dirs)?;
            parent_raw = parent.as_raw_fd();
            sys::symlinkat(&e.link_target, parent, name).at(e.path_lossy())?;
        }
        let owner = self.owner.then(|| self.ids(e));
        let want_xattrs = self.opts.xattrs;
        let parent = self.parent(dirs)?;
        let mut warns = Vec::new();
        if let Some((u, g)) = owner {
            if let Err(err) = sys::lchownat(parent, name, u, g) {
                warns.push(format!("{}: cannot set owner: {err}", e.path_lossy()));
            }
        }
        if want_xattrs && !e.xattrs.is_empty() {
            let p = sys::proc_path(parent_raw, name);
            for (k, v) in &e.xattrs {
                let _ = sys::xattr_set(&p, k, v);
            }
        }
        if let Err(err) = sys::lutimensat(parent, name, (e.atime.sec, e.atime.nsec), (e.mtime.sec, e.mtime.nsec)) {
            warns.push(format!("{}: cannot set times: {err}", e.path_lossy()));
        }
        for w in warns {
            self.warn(w);
        }
        self.report.links += 1;
        Ok(())
    }

    fn make_special(&mut self, e: &Entry) -> Result<()> {
        let comps = safe_components(&e.path)?;
        let (name, dirs) = comps.split_last().expect("non-empty");
        if !self.make_room(dirs, name, &e.path, false)? {
            return Ok(());
        }
        let ftype = match e.kind() {
            Kind::CharDevice => sys::c::S_IFCHR,
            Kind::BlockDevice => sys::c::S_IFBLK,
            _ => sys::c::S_IFIFO,
        };
        let parent = self.parent(dirs)?;
        if let Err(err) = sys::mknodat(parent, name, ftype | (e.mode & 0o777), e.rdev) {
            self.warn(format!("{}: cannot create special file: {err}", e.path_lossy()));
            return Ok(());
        }
        let owner = self.owner.then(|| self.ids(e));
        let parent = self.parent(dirs)?;
        if let Some((u, g)) = owner {
            let _ = sys::lchownat(parent, name, u, g);
        }
        let _ = sys::fchmodat(parent, name, e.mode);
        let _ = sys::lutimensat(parent, name, (e.atime.sec, e.atime.nsec), (e.mtime.sec, e.mtime.nsec));
        self.report.others += 1;
        Ok(())
    }

    fn make_hardlink(
        &mut self,
        e: &Entry,
        target: &Entry,
        extracted: bool,
        archive: &Archive,
        pf: &mut Prefetch,
    ) -> Result<()> {
        if !extracted {
            // Target was not extracted: restore the content as a regular file.
            let mut copy = target.clone();
            copy.path = e.path.clone();
            return self.write_file(&copy, archive, pf);
        }
        let comps = safe_components(&e.path)?;
        let (name, dirs) = comps.split_last().expect("non-empty");
        if !self.make_room(dirs, name, &e.path, false)? {
            return Ok(());
        }
        let tcomps = safe_components(&target.path)?;
        let (tname, tdirs) = tcomps.split_last().expect("non-empty");
        let tparent = self.parent(tdirs)?.try_clone_to_owned()?;
        let parent = self.parent(dirs)?;
        sys::linkat(tparent.as_fd(), tname, parent, name).at(e.path_lossy())?;
        self.report.links += 1;
        if self.damaged_paths.contains(&target.path) {
            self.damaged += 1;
            self.warn(format!("{}: DAMAGED, hard link to damaged file {}", e.path_lossy(), target.path_lossy()));
        }
        Ok(())
    }
}

/// Extract `entries` (normally from [`Archive::view`]) into `dest`.
/// `all` is the full view, used to resolve hard links whose target was not
/// selected.
pub fn extract(
    archive: &Arc<Archive>,
    entries: &[Entry],
    all: &[Entry],
    dest: &Path,
    opts: &ExtractOptions,
) -> Result<ExtractReport> {
    std::fs::create_dir_all(dest).at(dest)?;
    let root = sys::open_dir(dest).at(dest)?;
    let threads = if opts.threads == 0 {
        std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
    } else {
        opts.threads
    };
    for e in entries {
        safe_components(&e.path)?;
    }
    let mut ctx = Ctx {
        root,
        dirs: HashMap::new(),
        opts: opts.clone(),
        owner: opts.same_owner.unwrap_or_else(sys::is_root),
        names: NameCache::default(),
        report: ExtractReport::default(),
        xattr_warned: false,
        damaged: 0,
        damaged_paths: Default::default(),
    };
    let mut pf = Prefetch::start(Arc::clone(archive), entries, threads);
    let cancelled = || opts.cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed));

    // Pass 1: directories, files, symlinks and special files in archive order.
    let mut dirs = Vec::new();
    let mut links = Vec::new();
    let mut done_files: std::collections::HashSet<&[u8]> = std::collections::HashSet::new();
    for e in entries {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let r = match e.kind() {
            Kind::Dir => {
                dirs.push(e);
                ctx.make_dir(e)
            }
            Kind::File => {
                let before = ctx.report.files;
                let r = ctx.write_file(e, archive, &mut pf);
                if ctx.report.files > before {
                    done_files.insert(&e.path);
                }
                r
            }
            Kind::Symlink => ctx.make_symlink(e),
            Kind::Hardlink => {
                links.push(e);
                Ok(())
            }
            Kind::CharDevice | Kind::BlockDevice | Kind::Fifo => ctx.make_special(e),
            Kind::Whiteout => Ok(()),
        };
        if let Err(err) = r {
            if !opts.keep_going || matches!(err, Error::AlreadyExists(_)) {
                return Err(err);
            }
            ctx.warn(format!("{}: {err}", e.path_lossy()));
        }
        if let Some(p) = &opts.progress {
            p.files_done.fetch_add(1, Ordering::Relaxed);
        }
    }
    // Pass 2: hard links (their targets now exist).
    if !links.is_empty() {
        let by_path: HashMap<&[u8], &Entry> = all.iter().map(|e| (e.path.as_slice(), e)).collect();
        for e in links {
            match by_path.get(e.link_target.as_slice()) {
                Some(t) if t.kind() == Kind::File => {
                    let extracted = done_files.contains(t.path.as_slice());
                    if let Err(err) = ctx.make_hardlink(e, t, extracted, archive, &mut pf) {
                        if !opts.keep_going {
                            return Err(err);
                        }
                        ctx.warn(format!("{}: {err}", e.path_lossy()));
                    }
                }
                _ => ctx.warn(format!(
                    "{}: hard link target {} is not in the archive",
                    e.path_lossy(),
                    String::from_utf8_lossy(&e.link_target)
                )),
            }
        }
    }
    // Pass 3: directory metadata, deepest first.
    dirs.sort_by_key(|e| std::cmp::Reverse(e.path.iter().filter(|&&b| b == b'/').count()));
    for e in dirs {
        if let Err(err) = ctx.finish_dir(e) {
            ctx.warn(format!("{}: {err}", e.path_lossy()));
        }
    }
    ctx.report.damaged = ctx.damaged;
    Ok(ctx.report)
}

/// Write files into a destination with the same protections as [`extract`]
/// (no `..`, absolute paths or NUL bytes, never following symlinks, explicit
/// overwrite policy). Used for archives in other formats.
pub struct SafeWriter {
    ctx: Ctx,
    dirs: Vec<Entry>,
}

fn simple_entry(path: &[u8], kind: Kind, mode: u32, mtime: i64) -> Entry {
    let t = crate::catalog::Timestamp { sec: mtime, nsec: 0 };
    Entry { path: path.to_vec(), kind: Some(kind), mode, mtime: t, atime: t, ..Default::default() }
}

impl SafeWriter {
    pub fn new(dest: &Path, overwrite: Overwrite) -> Result<Self> {
        std::fs::create_dir_all(dest).at(dest)?;
        let root = sys::open_dir(dest).at(dest)?;
        let opts = ExtractOptions { overwrite, same_owner: Some(false), xattrs: false, ..Default::default() };
        Ok(Self {
            ctx: Ctx {
                root,
                dirs: HashMap::new(),
                opts,
                owner: false,
                names: NameCache::default(),
                report: ExtractReport::default(),
                xattr_warned: false,
                damaged: 0,
                damaged_paths: Default::default(),
            },
            dirs: Vec::new(),
        })
    }

    /// Create a directory; its permissions and time are applied in [`finish`](Self::finish).
    pub fn dir(&mut self, path: &[u8], mode: u32, mtime: i64) -> Result<()> {
        let e = simple_entry(path, Kind::Dir, mode & 0o777, mtime);
        self.ctx.make_dir(&e)?;
        self.dirs.push(e);
        Ok(())
    }

    /// Create a regular file for writing. `None` means it already existed and
    /// the policy is to skip it.
    pub fn file(&mut self, path: &[u8]) -> Result<Option<File>> {
        let comps = safe_components(path)?;
        let (name, dirs) = comps.split_last().expect("non-empty");
        if !self.ctx.make_room(dirs, name, path, false)? {
            return Ok(None);
        }
        let parent = self.ctx.parent(dirs)?;
        let fd = sys::openat(parent, name, O_FILE, 0o600).at(String::from_utf8_lossy(path).into_owned())?;
        Ok(Some(File::from(fd)))
    }

    /// Apply permissions and modification time to a file written with [`file`](Self::file).
    pub fn finish_file(&mut self, f: &File, path: &[u8], mode: u32, mtime: i64, size: u64) {
        let mode = if mode & 0o777 == 0 { 0o644 } else { mode & 0o777 };
        let e = simple_entry(path, Kind::File, mode, mtime);
        self.ctx.apply_fd_meta(f.as_fd(), &e);
        self.ctx.report.files += 1;
        self.ctx.report.bytes += size;
    }

    pub fn symlink(&mut self, path: &[u8], target: &[u8], mtime: i64) -> Result<()> {
        let mut e = simple_entry(path, Kind::Symlink, 0o777, mtime);
        e.link_target = target.to_vec();
        self.ctx.make_symlink(&e)
    }

    /// Hard link `path` to an already extracted `target` (both archive paths).
    pub fn hardlink(&mut self, path: &[u8], target: &[u8]) -> Result<()> {
        let comps = safe_components(path)?;
        let (name, dirs) = comps.split_last().expect("non-empty");
        if !self.ctx.make_room(dirs, name, path, false)? {
            return Ok(());
        }
        let tcomps = safe_components(target)?;
        let (tname, tdirs) = tcomps.split_last().expect("non-empty");
        let tparent = self.ctx.parent(tdirs)?.try_clone_to_owned()?;
        let parent = self.ctx.parent(dirs)?;
        sys::linkat(tparent.as_fd(), tname, parent, name).at(String::from_utf8_lossy(path).into_owned())?;
        self.ctx.report.links += 1;
        Ok(())
    }

    pub fn warn(&mut self, msg: String) {
        self.ctx.warn(msg);
    }

    /// Apply directory metadata (deepest first) and return the report.
    pub fn finish(mut self) -> ExtractReport {
        let mut dirs = std::mem::take(&mut self.dirs);
        dirs.sort_by_key(|e| std::cmp::Reverse(e.path.iter().filter(|&&b| b == b'/').count()));
        for e in &dirs {
            if let Err(err) = self.ctx.finish_dir(e) {
                self.ctx.warn(format!("{}: {err}", e.path_lossy()));
            }
        }
        self.ctx.report
    }
}

/// Stream one file's contents to a writer.
pub fn cat(archive: &Archive, e: &Entry, out: &mut dyn io::Write) -> Result<()> {
    match e.kind() {
        Kind::File => archive.copy_contents(e, out),
        _ => Err(Error::InvalidArgument(format!("{} is not a regular file", e.path_lossy()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_paths() {
        for p in [&b""[..], b"/etc/passwd", b"a/../b", b"..", b"a//b", b"./a", b"a/", b"a\0b"] {
            assert!(safe_components(p).is_err(), "{:?}", String::from_utf8_lossy(p));
        }
        assert_eq!(safe_components(b"a/b c/d.txt").unwrap(), vec![&b"a"[..], b"b c", b"d.txt"]);
        assert!(safe_components(b"...").is_ok());
    }
}
