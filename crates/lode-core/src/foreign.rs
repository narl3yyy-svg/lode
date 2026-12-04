//! Reading archives in other formats (zip, 7z, rar, tar.*, iso, cpio, cab,
//! deb, lha, ...) through the system's libarchive, the library KDE's Ark
//! uses. It is loaded at run time (`libarchive.so.13`), so Lode builds without
//! it and still works for `.lode` archives if it is missing.
//!
//! Extraction goes through [`crate::extract::SafeWriter`], so these archives
//! get the same protections as `.lode` archives: no absolute paths or `..`,
//! symlinks in the destination are never followed, and existing files are
//! never overwritten unless asked.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;

use crate::error::{Error, Result};
use crate::extract::{safe_components, ExtractReport, Overwrite, SafeWriter};

type Archive = c_void;
type ArchiveEntry = c_void;

const ARCHIVE_EOF: c_int = 1;
const ARCHIVE_WARN: c_int = -20;
const AE_IFMT: u32 = 0o170000;
const AE_IFREG: u32 = 0o100000;
const AE_IFDIR: u32 = 0o040000;
const AE_IFLNK: u32 = 0o120000;

struct Lib {
    _lib: crate::sys::Library,
    read_new: unsafe extern "C" fn() -> *mut Archive,
    support_filter_all: unsafe extern "C" fn(*mut Archive) -> c_int,
    support_format_all: unsafe extern "C" fn(*mut Archive) -> c_int,
    support_format_raw: unsafe extern "C" fn(*mut Archive) -> c_int,
    filter_count: unsafe extern "C" fn(*mut Archive) -> c_int,
    filter_bytes: unsafe extern "C" fn(*mut Archive, c_int) -> i64,
    add_passphrase: unsafe extern "C" fn(*mut Archive, *const c_char) -> c_int,
    open_filename: unsafe extern "C" fn(*mut Archive, *const c_char, usize) -> c_int,
    next_header: unsafe extern "C" fn(*mut Archive, *mut *mut ArchiveEntry) -> c_int,
    read_data: unsafe extern "C" fn(*mut Archive, *mut c_void, usize) -> isize,
    data_skip: unsafe extern "C" fn(*mut Archive) -> c_int,
    read_free: unsafe extern "C" fn(*mut Archive) -> c_int,
    error_string: unsafe extern "C" fn(*mut Archive) -> *const c_char,
    format_name: unsafe extern "C" fn(*mut Archive) -> *const c_char,
    entry_pathname: unsafe extern "C" fn(*mut ArchiveEntry) -> *const c_char,
    entry_size: unsafe extern "C" fn(*mut ArchiveEntry) -> i64,
    entry_filetype: unsafe extern "C" fn(*mut ArchiveEntry) -> u32,
    entry_perm: unsafe extern "C" fn(*mut ArchiveEntry) -> u32,
    entry_mtime: unsafe extern "C" fn(*mut ArchiveEntry) -> i64,
    entry_symlink: unsafe extern "C" fn(*mut ArchiveEntry) -> *const c_char,
    entry_hardlink: unsafe extern "C" fn(*mut ArchiveEntry) -> *const c_char,
    entry_is_encrypted: unsafe extern "C" fn(*mut ArchiveEntry) -> c_int,
}

fn lib() -> Option<&'static Lib> {
    static LIB: OnceLock<Option<Lib>> = OnceLock::new();
    LIB.get_or_init(|| {
        // SAFETY: loading the system libarchive; its initialisers are benign.
        let lib = crate::sys::Library::open("libarchive.so.13")?;
        macro_rules! sym {
            ($name:literal) => {
                // SAFETY: the symbol has the C signature of the field it is
                // stored in (libarchive 3.x stable ABI).
                unsafe { lib.sym($name) }?
            };
        }
        Some(Lib {
            read_new: sym!("archive_read_new"),
            support_filter_all: sym!("archive_read_support_filter_all"),
            support_format_all: sym!("archive_read_support_format_all"),
            support_format_raw: sym!("archive_read_support_format_raw"),
            filter_count: sym!("archive_filter_count"),
            filter_bytes: sym!("archive_filter_bytes"),
            add_passphrase: sym!("archive_read_add_passphrase"),
            open_filename: sym!("archive_read_open_filename"),
            next_header: sym!("archive_read_next_header"),
            read_data: sym!("archive_read_data"),
            data_skip: sym!("archive_read_data_skip"),
            read_free: sym!("archive_read_free"),
            error_string: sym!("archive_error_string"),
            format_name: sym!("archive_format_name"),
            entry_pathname: sym!("archive_entry_pathname"),
            entry_size: sym!("archive_entry_size"),
            entry_filetype: sym!("archive_entry_filetype"),
            entry_perm: sym!("archive_entry_perm"),
            entry_mtime: sym!("archive_entry_mtime"),
            entry_symlink: sym!("archive_entry_symlink"),
            entry_hardlink: sym!("archive_entry_hardlink"),
            entry_is_encrypted: sym!("archive_entry_is_encrypted"),
            _lib: lib,
        })
    })
    .as_ref()
}

/// Whether the file is named as a Lode archive (`.lode`, any case). Such a
/// file is never handed to libarchive, even when damaged beyond recognition:
/// libarchive could take what is left for something else (512 zero bytes
/// are an empty tar archive) and report a successful extraction of nothing.
pub fn named_lode(path: &Path) -> bool {
    path.extension().is_some_and(|e| e.eq_ignore_ascii_case("lode"))
}

/// Whether other archive formats can be read on this system.
pub fn available() -> bool {
    lib().is_some()
}

/// File type of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForeignKind {
    File,
    Dir,
    Symlink,
    Hardlink,
    Other,
}

#[derive(Debug, Clone)]
pub struct ForeignEntry {
    /// Normalised relative path (no leading `/` or `./`, no trailing `/`).
    pub path: Vec<u8>,
    pub kind: ForeignKind,
    pub size: u64,
    pub mode: u32,
    pub mtime: i64,
    pub link_target: Vec<u8>,
    pub encrypted: bool,
}

/// What [`list`] found.
#[derive(Debug, Clone)]
pub struct Listing {
    pub format: String,
    pub entries: Vec<ForeignEntry>,
    pub encrypted: bool,
}

/// Normalise an archive path: strip leading `/` and `./`, trailing `/`, and
/// collapse empty or `.` components. Returns `None` for entries that name the
/// archive root itself. `..` components are kept (and rejected later).
pub fn normalize(p: &[u8]) -> Option<Vec<u8>> {
    let parts: Vec<&[u8]> = p.split(|&b| b == b'/').filter(|c| !c.is_empty() && *c != b".").collect();
    if parts.is_empty() {
        return None;
    }
    Some(parts.join(&b'/'))
}

struct Reader {
    lib: &'static Lib,
    a: *mut Archive,
    /// Single compressed file (e.g. `notes.txt.gz`): its entry gets this name.
    raw_name: Option<Vec<u8>>,
}

impl Drop for Reader {
    fn drop(&mut self) {
        // SAFETY: `a` came from archive_read_new and is freed exactly once.
        unsafe { (self.lib.read_free)(self.a) };
    }
}

fn cstr_bytes(p: *const c_char) -> Option<Vec<u8>> {
    // SAFETY: libarchive returns NUL-terminated strings or NULL.
    (!p.is_null()).then(|| unsafe { CStr::from_ptr(p) }.to_bytes().to_vec())
}

impl Reader {
    /// Open as an archive; if that fails, as a single compressed file.
    fn open(path: &Path, passphrase: Option<&[u8]>) -> Result<Self> {
        match Self::open_mode(path, passphrase, false) {
            Err(Error::NotAnArchive) => {
                let mut r = Self::open_mode(path, passphrase, true)?;
                // Raw mode accepts any file; only take it if a decompression
                // filter (gzip, xz, zstd, ...) was actually detected.
                let mut e: *mut ArchiveEntry = std::ptr::null_mut();
                // SAFETY: valid handle and out-pointer.
                let rc = unsafe { (r.lib.next_header)(r.a, &mut e) };
                // SAFETY: valid handle.
                let filters = unsafe { (r.lib.filter_count)(r.a) };
                drop(r);
                if rc < ARCHIVE_WARN || filters < 2 {
                    return Err(Error::NotAnArchive);
                }
                r = Self::open_mode(path, passphrase, true)?;
                let name = path.file_name().map(|n| n.as_bytes().to_vec()).unwrap_or_else(|| b"data".to_vec());
                let stem = match name.iter().rposition(|&b| b == b'.') {
                    Some(i) if i > 0 => name[..i].to_vec(),
                    _ => [name.as_slice(), b".out"].concat(),
                };
                r.raw_name = Some(stem);
                Ok(r)
            }
            other => other,
        }
    }

    fn open_mode(path: &Path, passphrase: Option<&[u8]>, raw: bool) -> Result<Self> {
        let lib = lib().ok_or_else(|| {
            Error::InvalidArgument("reading this archive format needs libarchive (package libarchive13)".into())
        })?;
        // SAFETY: plain libarchive API calls on a fresh handle.
        let a = unsafe { (lib.read_new)() };
        if a.is_null() {
            return Err(Error::Io(std::io::Error::other("libarchive: out of memory")));
        }
        let r = Self { lib, a, raw_name: None };
        // SAFETY: valid handle; strings are NUL-terminated and outlive the calls.
        unsafe {
            (lib.support_filter_all)(a);
            if raw {
                (lib.support_format_raw)(a);
            } else {
                (lib.support_format_all)(a);
            }
            if let Some(pw) = passphrase {
                let c = CString::new(pw).map_err(|_| Error::InvalidArgument("password contains NUL".into()))?;
                (lib.add_passphrase)(a, c.as_ptr());
            }
            let c = CString::new(path.as_os_str().as_bytes())
                .map_err(|_| Error::InvalidArgument("path contains NUL".into()))?;
            if (lib.open_filename)(a, c.as_ptr(), 1 << 16) < ARCHIVE_WARN {
                return Err(r.error(path));
            }
        }
        Ok(r)
    }

    fn error(&self, path: &Path) -> Error {
        // SAFETY: valid handle.
        let msg = cstr_bytes(unsafe { (self.lib.error_string)(self.a) })
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|| "unknown error".into());
        let lower = msg.to_lowercase();
        if lower.contains("passphrase") || lower.contains("password") || lower.contains("decrypt") {
            return Error::KeyRequired;
        }
        if lower.contains("unrecognized archive format") {
            return Error::NotAnArchive;
        }
        Error::Corrupt(format!("{}: {msg}", path.display()))
    }

    /// Next entry, or `None` at the end.
    fn next(&mut self, path: &Path) -> Result<Option<ForeignEntry>> {
        let mut e: *mut ArchiveEntry = std::ptr::null_mut();
        // SAFETY: valid handle and out-pointer.
        let rc = unsafe { (self.lib.next_header)(self.a, &mut e) };
        if rc == ARCHIVE_EOF {
            return Ok(None);
        }
        if rc < ARCHIVE_WARN || e.is_null() {
            return Err(self.error(path));
        }
        // SAFETY: `e` is valid until the next call to next_header.
        unsafe {
            let raw = match &self.raw_name {
                Some(n) => n.clone(),
                None => cstr_bytes((self.lib.entry_pathname)(e)).unwrap_or_default(),
            };
            let ft = (self.lib.entry_filetype)(e) & AE_IFMT;
            let hard = cstr_bytes((self.lib.entry_hardlink)(e));
            let ft = if self.raw_name.is_some() { AE_IFREG } else { ft };
            let kind = if hard.is_some() {
                ForeignKind::Hardlink
            } else {
                match ft {
                    AE_IFREG => ForeignKind::File,
                    AE_IFDIR => ForeignKind::Dir,
                    AE_IFLNK => ForeignKind::Symlink,
                    0 if raw.ends_with(b"/") => ForeignKind::Dir,
                    0 => ForeignKind::File,
                    _ => ForeignKind::Other,
                }
            };
            let link = match kind {
                ForeignKind::Symlink => cstr_bytes((self.lib.entry_symlink)(e)).unwrap_or_default(),
                ForeignKind::Hardlink => hard.and_then(|h| normalize(&h)).unwrap_or_default(),
                _ => Vec::new(),
            };
            Ok(Some(ForeignEntry {
                path: normalize(&raw).unwrap_or_default(),
                kind,
                size: (self.lib.entry_size)(e).max(0) as u64,
                mode: (self.lib.entry_perm)(e),
                mtime: (self.lib.entry_mtime)(e),
                link_target: link,
                encrypted: (self.lib.entry_is_encrypted)(e) > 0,
            }))
        }
    }

    fn format(&self) -> String {
        // SAFETY: valid handle.
        cstr_bytes(unsafe { (self.lib.format_name)(self.a) })
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|| "archive".into())
    }

    /// Bytes of the archive file read so far (before decompression).
    fn bytes_in(&self) -> u64 {
        // SAFETY: valid handle; -1 is the last filter, which reads the file.
        unsafe { (self.lib.filter_bytes)(self.a, -1) }.max(0) as u64
    }

    /// Copy the current entry's data to `out`; returns bytes copied.
    /// `progress` counts the bytes copied, `input` is set to [`Self::bytes_in`].
    fn copy_data(
        &mut self,
        path: &Path,
        out: &mut dyn Write,
        progress: Option<&AtomicU64>,
        input: Option<&AtomicU64>,
    ) -> Result<u64> {
        let mut buf = vec![0u8; 1 << 16];
        let mut total = 0u64;
        loop {
            // SAFETY: valid handle; buf is writable for its length.
            let n = unsafe { (self.lib.read_data)(self.a, buf.as_mut_ptr().cast(), buf.len()) };
            if n == 0 {
                return Ok(total);
            }
            if n < 0 {
                return Err(self.error(path));
            }
            out.write_all(&buf[..n as usize])?;
            total += n as u64;
            if let Some(p) = progress {
                p.fetch_add(n as u64, Ordering::Relaxed);
            }
            if let Some(i) = input {
                i.store(self.bytes_in(), Ordering::Relaxed);
            }
        }
    }

    fn skip(&mut self) {
        // SAFETY: valid handle.
        unsafe { (self.lib.data_skip)(self.a) };
    }
}

/// List an archive's contents.
pub fn list(path: &Path, passphrase: Option<&[u8]>) -> Result<Listing> {
    list_with_progress(path, passphrase, None)
}

/// [`list`], setting `input` to the bytes of the archive file read so far
/// (listing a compressed tar or a single `.gz` reads all of it).
pub fn list_with_progress(path: &Path, passphrase: Option<&[u8]>, input: Option<&AtomicU64>) -> Result<Listing> {
    let mut r = Reader::open(path, passphrase)?;
    let mut entries = Vec::new();
    let mut encrypted = false;
    while let Some(e) = r.next(path)? {
        encrypted |= e.encrypted;
        r.skip();
        if let Some(i) = input {
            i.store(r.bytes_in(), Ordering::Relaxed);
        }
        if !e.path.is_empty() {
            entries.push(e);
        }
    }
    if entries.is_empty() {
        // libarchive accepts any file as "raw"; an empty listing of a file
        // that is not an archive is reported as such.
        let fmt = r.format();
        if fmt.contains("raw") || fmt.is_empty() {
            return Err(Error::NotAnArchive);
        }
    }
    Ok(Listing { format: r.format(), entries, encrypted })
}

/// Read every byte of every entry, so the format's own checksums (zip CRC,
/// 7z CRC, ...) are checked. Returns the number of bytes read.
///
/// `progress` counts the bytes of the files; `input` is set to the bytes of
/// the archive file read so far (useful when the files' sizes are unknown,
/// as for a single `.gz` or `.xz` file).
pub fn test(
    path: &Path,
    passphrase: Option<&[u8]>,
    progress: Option<&AtomicU64>,
    input: Option<&AtomicU64>,
) -> Result<u64> {
    let mut r = Reader::open(path, passphrase)?;
    let mut total = 0;
    while let Some(e) = r.next(path)? {
        if e.kind == ForeignKind::File {
            total += r.copy_data(path, &mut std::io::sink(), progress, input)?;
        }
    }
    Ok(total)
}

/// Check a password by decrypting the first encrypted file. Cheap: it stops
/// as soon as one file has been read successfully.
pub fn check_passphrase(path: &Path, passphrase: &[u8]) -> Result<bool> {
    let mut r = Reader::open(path, Some(passphrase))?;
    while let Some(e) = r.next(path)? {
        if e.encrypted && e.kind == ForeignKind::File {
            return match r.copy_data(path, &mut std::io::sink(), None, None) {
                Ok(_) => Ok(true),
                Err(Error::KeyRequired) | Err(Error::Corrupt(_)) => Ok(false),
                Err(e) => Err(e),
            };
        }
    }
    Ok(true)
}

/// Chooses which archive paths to extract.
pub type Selector<'a> = &'a dyn Fn(&[u8]) -> bool;

/// Options for [`extract`].
#[derive(Default)]
pub struct ForeignExtract<'a> {
    pub passphrase: Option<&'a [u8]>,
    pub overwrite: Overwrite,
    /// Only entries for which this returns true (default: all).
    pub select: Option<Selector<'a>>,
    /// Counts the bytes of the files written.
    pub progress: Option<&'a AtomicU64>,
    /// Set to the bytes of the archive file read so far (useful when the
    /// files' sizes are unknown, as for a single `.gz` or `.xz` file).
    pub input_progress: Option<&'a AtomicU64>,
    pub cancel: Option<&'a AtomicBool>,
}

/// Extract an archive into `dest` safely.
pub fn extract(path: &Path, dest: &Path, opts: &ForeignExtract<'_>) -> Result<ExtractReport> {
    let mut r = Reader::open(path, opts.passphrase)?;
    let mut w = SafeWriter::new(dest, opts.overwrite)?;
    let mut done: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
    let mut deferred_links: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut unsafe_paths = 0u64;
    while let Some(e) = r.next(path)? {
        if opts.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(Error::Cancelled);
        }
        if let Some(i) = opts.input_progress {
            i.store(r.bytes_in(), Ordering::Relaxed);
        }
        if e.path.is_empty() || !opts.select.is_none_or(|f| f(&e.path)) {
            r.skip();
            continue;
        }
        if safe_components(&e.path).is_err() {
            unsafe_paths += 1;
            w.warn(format!("{}: unsafe path, skipped", String::from_utf8_lossy(&e.path)));
            r.skip();
            continue;
        }
        // A path that would go through a symlink (an attack, or a clash with
        // an existing link) is skipped, the rest is still extracted.
        let skip_unsafe = |res: Result<()>, w: &mut SafeWriter, n: &mut u64| -> Result<()> {
            match res {
                Err(Error::UnsafePath(msg)) => {
                    *n += 1;
                    w.warn(format!("{msg}, skipped"));
                    Ok(())
                }
                other => other,
            }
        };
        match e.kind {
            ForeignKind::Dir => {
                let res = w.dir(&e.path, e.mode, e.mtime);
                skip_unsafe(res, &mut w, &mut unsafe_paths)?;
            }
            ForeignKind::File => match w.file(&e.path) {
                Ok(Some(mut f)) => {
                    let n = r.copy_data(path, &mut f, opts.progress, opts.input_progress)?;
                    w.finish_file(&f, &e.path, e.mode, e.mtime, n);
                    done.insert(e.path.clone());
                }
                Ok(None) => r.skip(),
                Err(err) => {
                    r.skip();
                    skip_unsafe(Err(err), &mut w, &mut unsafe_paths)?;
                }
            },
            ForeignKind::Symlink => {
                // In encrypted zips the link target is stored encrypted as the
                // entry's data; libarchive reports the raw bytes as the target.
                let mut target = e.link_target.clone();
                if e.encrypted {
                    let mut data = Vec::new();
                    r.copy_data(path, &mut data, None, None)?;
                    target = data;
                }
                if target.is_empty() || target.contains(&0) {
                    w.warn(format!("{}: unreadable link target, skipped", String::from_utf8_lossy(&e.path)));
                    continue;
                }
                let res = w.symlink(&e.path, &target, e.mtime);
                skip_unsafe(res, &mut w, &mut unsafe_paths)?;
            }
            ForeignKind::Hardlink => deferred_links.push((e.path.clone(), e.link_target.clone())),
            ForeignKind::Other => {
                w.warn(format!("{}: special file skipped", String::from_utf8_lossy(&e.path)));
                r.skip();
            }
        }
    }
    for (p, t) in deferred_links {
        if done.contains(&t) && safe_components(&t).is_ok() {
            w.hardlink(&p, &t)?;
        } else {
            w.warn(format!("{}: hard link target is missing, skipped", String::from_utf8_lossy(&p)));
        }
    }
    let mut report = w.finish();
    report.skipped += unsafe_paths;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_paths() {
        assert_eq!(normalize(b"./a/b/"), Some(b"a/b".to_vec()));
        assert_eq!(normalize(b"/etc/passwd"), Some(b"etc/passwd".to_vec()));
        assert_eq!(normalize(b"a//./b"), Some(b"a/b".to_vec()));
        assert_eq!(normalize(b"./"), None);
        assert_eq!(normalize(b"../x"), Some(b"../x".to_vec()));
    }
}
