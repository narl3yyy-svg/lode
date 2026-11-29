//! Walking the filesystem and capturing metadata.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use crate::catalog::{Entry, Kind, Timestamp};
use crate::error::{Error, Result};
use crate::sys::NameCache;

/// Options controlling what is collected.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Do not descend into other filesystems (like `tar --one-file-system`).
    pub one_file_system: bool,
    /// Store extended attributes (ACLs, SELinux labels, capabilities...).
    pub xattrs: bool,
    /// Exclude patterns (see [`Glob`]).
    pub excludes: Vec<Glob>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self { one_file_system: false, xattrs: true, excludes: Vec::new() }
    }
}

/// A scanned filesystem object.
#[derive(Debug, Clone)]
pub struct ScanItem {
    pub source: PathBuf,
    pub entry: Entry,
    /// Allocated size is smaller than the apparent size: probably sparse.
    pub sparse_hint: bool,
}

/// Non-fatal problems met while scanning (unreadable directories, sockets...).
pub type Warnings = Vec<String>;

/// Shell-style pattern: `*` (any run except `/`), `**` (anything), `?`.
/// A pattern without `/` matches the final path component at any depth;
/// with `/` it matches the whole archive path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Glob {
    pattern: Vec<u8>,
    anchored: bool,
}

impl Glob {
    pub fn new(p: &str) -> Self {
        let p = p.trim_end_matches('/');
        let anchored = p.contains('/');
        Self { pattern: p.trim_start_matches('/').as_bytes().to_vec(), anchored }
    }

    pub fn matches(&self, path: &[u8]) -> bool {
        if self.anchored {
            glob_match(&self.pattern, path)
        } else {
            let name = path.rsplit(|&b| b == b'/').next().unwrap_or(path);
            glob_match(&self.pattern, name)
        }
    }
}

fn glob_match(p: &[u8], s: &[u8]) -> bool {
    // Iterative matcher with backtracking for `*` and `**`.
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star: Option<(usize, usize, bool)> = None;
    while si < s.len() {
        if pi < p.len() {
            if p[pi] == b'*' {
                let double = pi + 1 < p.len() && p[pi + 1] == b'*';
                let skip = if double { 2 } else { 1 };
                star = Some((pi + skip, si, double));
                pi += skip;
                continue;
            }
            if p[pi] == b'?' && s[si] != b'/' || p[pi] == s[si] {
                pi += 1;
                si += 1;
                continue;
            }
        }
        match star {
            Some((sp, ss, double)) if double || s[ss] != b'/' => {
                star = Some((sp, ss + 1, double));
                pi = sp;
                si = ss + 1;
            }
            _ => return false,
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn ts(sec: i64, nsec: i64) -> Timestamp {
    Timestamp { sec, nsec: nsec.clamp(0, 999_999_999) as u32 }
}

/// Collect metadata for one object at `source`, to be stored as `path`.
pub fn stat_entry(
    source: &Path,
    path: Vec<u8>,
    md: &fs::Metadata,
    names: &mut NameCache,
    xattrs: bool,
) -> Option<Entry> {
    let ft = md.file_type();
    let kind = if ft.is_file() {
        Kind::File
    } else if ft.is_dir() {
        Kind::Dir
    } else if ft.is_symlink() {
        Kind::Symlink
    } else if ft.is_char_device() {
        Kind::CharDevice
    } else if ft.is_block_device() {
        Kind::BlockDevice
    } else if ft.is_fifo() {
        Kind::Fifo
    } else {
        return None; // sockets are not archivable
    };
    let mut e = Entry {
        path,
        kind: Some(kind),
        mode: md.mode() & 0o7777,
        uid: md.uid(),
        gid: md.gid(),
        user: names.user_name(md.uid()),
        group: names.group_name(md.gid()),
        mtime: ts(md.mtime(), md.mtime_nsec()),
        atime: ts(md.atime(), md.atime_nsec()),
        ctime: ts(md.ctime(), md.ctime_nsec()),
        dev: md.dev(),
        ino: md.ino(),
        size: if kind == Kind::File { md.size() } else { 0 },
        rdev: md.rdev(),
        ..Default::default()
    };
    if kind == Kind::Symlink {
        if let Ok(t) = fs::read_link(source) {
            e.link_target = t.as_os_str().as_bytes().to_vec();
        }
    }
    if xattrs {
        if let Ok(list) = crate::sys::xattr_list(source) {
            let mut v: Vec<(Vec<u8>, Vec<u8>)> = list
                .into_iter()
                .filter_map(|name| {
                    let value = crate::sys::xattr_get(source, &name).ok()??;
                    Some((name, value))
                })
                .collect();
            v.sort();
            e.xattrs = v;
        }
    }
    Some(e)
}

fn archive_root_name(input: &Path) -> Result<Vec<u8>> {
    let s = input.as_os_str().as_bytes();
    // "dir/." or "." means "the contents of dir".
    if s == b"." || s.ends_with(b"/.") {
        return Ok(Vec::new());
    }
    match input.file_name() {
        Some(n) => Ok(n.as_bytes().to_vec()),
        None => {
            // "/" or "..": store contents relative to it.
            Ok(Vec::new())
        }
    }
}

fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    if prefix.is_empty() {
        name.to_vec()
    } else {
        let mut p = Vec::with_capacity(prefix.len() + 1 + name.len());
        p.extend_from_slice(prefix);
        p.push(b'/');
        p.extend_from_slice(name);
        p
    }
}

/// Scan the inputs. Directories are walked recursively without following
/// symlinks. Returns items in walk order (parents before children).
pub fn scan(inputs: &[PathBuf], opts: &ScanOptions) -> Result<(Vec<ScanItem>, Warnings)> {
    let mut names = NameCache::default();
    let mut items = Vec::new();
    let mut warnings = Vec::new();
    let mut roots_seen = HashSet::new();
    let mut hardlinks: HashMap<(u64, u64), Vec<u8>> = HashMap::new();

    for input in inputs {
        let md = fs::symlink_metadata(input).map_err(|e| Error::path(input, e))?;
        let root = archive_root_name(input)?;
        if !roots_seen.insert(root.clone()) {
            return Err(Error::InvalidArgument(format!(
                "two inputs would be stored under the same name '{}'",
                String::from_utf8_lossy(&root)
            )));
        }
        let root_dev = md.dev();
        // Stack of (source path, archive path, metadata).
        let mut stack = vec![(input.clone(), root, md)];
        while let Some((src, apath, md)) = stack.pop() {
            if !apath.is_empty() && opts.excludes.iter().any(|g| g.matches(&apath)) {
                continue;
            }
            let is_dir = md.is_dir();
            if !apath.is_empty() {
                let Some(mut entry) = stat_entry(&src, apath.clone(), &md, &mut names, opts.xattrs) else {
                    warnings.push(format!("{}: sockets are skipped", src.display()));
                    continue;
                };
                if !is_dir && md.nlink() > 1 {
                    let key = (md.dev(), md.ino());
                    if let Some(first) = hardlinks.get(&key) {
                        entry.kind = Some(Kind::Hardlink);
                        entry.link_target = first.clone();
                        entry.size = 0;
                    } else {
                        hardlinks.insert(key, apath.clone());
                    }
                }
                let sparse_hint = entry.kind() == Kind::File && md.blocks() * 512 < md.size();
                items.push(ScanItem { source: src.clone(), entry, sparse_hint });
            }
            if is_dir {
                if opts.one_file_system && md.dev() != root_dev {
                    continue;
                }
                let rd = match fs::read_dir(&src) {
                    Ok(rd) => rd,
                    Err(e) => {
                        warnings.push(format!("{}: cannot read directory: {e}", src.display()));
                        continue;
                    }
                };
                let mut children = Vec::new();
                for de in rd {
                    match de {
                        Ok(de) => {
                            let p = de.path();
                            match fs::symlink_metadata(&p) {
                                Ok(m) => children.push((p, join(&apath, de.file_name().as_bytes()), m)),
                                Err(e) => warnings.push(format!("{}: {e}", p.display())),
                            }
                        }
                        Err(e) => warnings.push(format!("{}: {e}", src.display())),
                    }
                }
                // Reverse-sorted push gives sorted pop order: deterministic output.
                children.sort_by(|a, b| b.1.cmp(&a.1));
                stack.extend(children);
            }
        }
    }
    Ok((items, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_basics() {
        assert!(Glob::new("*.o").matches(b"src/a/main.o"));
        assert!(!Glob::new("*.o").matches(b"src/a/main.c"));
        assert!(Glob::new("target").matches(b"proj/target"));
        assert!(Glob::new("proj/*/x").matches(b"proj/a/x"));
        assert!(!Glob::new("proj/*/x").matches(b"proj/a/b/x"));
        assert!(Glob::new("proj/**/x").matches(b"proj/a/b/x"));
        assert!(Glob::new("a?c").matches(b"abc"));
        assert!(!Glob::new("a?c").matches(b"ac"));
        assert!(Glob::new("*").matches(b"anything"));
        assert!(Glob::new("**").matches(b"a/b/c"));
        assert!(Glob::new(".git/").matches(b"repo/.git"));
    }

    #[test]
    fn root_names() {
        assert_eq!(archive_root_name(Path::new("/home/u/docs")).unwrap(), b"docs");
        assert_eq!(archive_root_name(Path::new("docs/")).unwrap(), b"docs");
        assert_eq!(archive_root_name(Path::new(".")).unwrap(), b"");
        assert_eq!(archive_root_name(Path::new("docs/.")).unwrap(), b"");
        assert_eq!(archive_root_name(Path::new("/")).unwrap(), b"");
    }
}
