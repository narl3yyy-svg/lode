//! Lode's interface to the operating system: the few POSIX calls the
//! standard library lacks, declared here directly so Lode needs no binding
//! crates. Linux only (glibc or musl), 64-bit.
//!
//! The C library is linked by Rust's standard library anyway; these are plain
//! `extern "C"` declarations of functions that have been stable in it for
//! decades. Constants and structure layouts are the Linux ones.

#[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
compile_error!("Lode supports 64-bit Linux only");

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_long, c_uint, c_void, CStr, CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Linux constants (identical on x86-64 and AArch64 unless noted).
pub mod c {
    use std::ffi::c_int;
    pub const O_RDONLY: c_int = 0;
    pub const O_WRONLY: c_int = 1;
    pub const O_ACCMODE: c_int = 3;
    pub const O_CREAT: c_int = 0o100;
    pub const O_EXCL: c_int = 0o200;
    pub const O_NOATIME: c_int = 0o1000000;
    pub const O_CLOEXEC: c_int = 0o2000000;
    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    pub const O_DIRECTORY: c_int = 0o40000;
    #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
    pub const O_NOFOLLOW: c_int = 0o100000;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
    pub const O_DIRECTORY: c_int = 0o200000;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
    pub const O_NOFOLLOW: c_int = 0o400000;

    pub const EINTR: i32 = 4;
    pub const ENOENT: i32 = 2;
    pub const ENXIO: i32 = 6;
    pub const EAGAIN: i32 = 11;
    pub const EWOULDBLOCK: i32 = EAGAIN;
    pub const EEXIST: i32 = 17;
    pub const ENOTDIR: i32 = 20;
    pub const ERANGE: i32 = 34;
    pub const ENOSYS: i32 = 38;
    pub const ELOOP: i32 = 40;
    pub const ENODATA: i32 = 61;

    pub const S_IFMT: u32 = 0o170000;
    pub const S_IFDIR: u32 = 0o040000;
    pub const S_IFCHR: u32 = 0o020000;
    pub const S_IFBLK: u32 = 0o060000;
    pub const S_IFIFO: u32 = 0o010000;

    pub const AT_SYMLINK_NOFOLLOW: c_int = 0x100;
    pub const AT_REMOVEDIR: c_int = 0x200;
    pub const SEEK_SET: c_int = 0;
    pub const SEEK_DATA: c_int = 3;
    pub const SEEK_HOLE: c_int = 4;
    pub const LOCK_EX: c_int = 2;
    pub const LOCK_NB: c_int = 4;
    pub const SIGINT: c_int = 2;
    pub const SIGTERM: c_int = 15;
    pub const RTLD_NOW: c_int = 2;
}

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: c_long,
}

#[repr(C)]
struct Passwd {
    pw_name: *mut c_char,
    pw_passwd: *mut c_char,
    pw_uid: u32,
    pw_gid: u32,
    pw_gecos: *mut c_char,
    pw_dir: *mut c_char,
    pw_shell: *mut c_char,
}

#[repr(C)]
struct Group {
    gr_name: *mut c_char,
    gr_passwd: *mut c_char,
    gr_gid: u32,
    gr_mem: *mut *mut c_char,
}

#[repr(C)]
struct Tm {
    tm_sec: c_int,
    tm_min: c_int,
    tm_hour: c_int,
    tm_mday: c_int,
    tm_mon: c_int,
    tm_year: c_int,
    tm_wday: c_int,
    tm_yday: c_int,
    tm_isdst: c_int,
    tm_gmtoff: c_long,
    tm_zone: *const c_char,
}

extern "C" {
    fn geteuid() -> u32;
    fn getuid() -> u32;
    fn getgid() -> u32;
    #[link_name = "umask"]
    fn c_umask(mask: u32) -> u32;
    fn getpwuid_r(uid: u32, pwd: *mut Passwd, buf: *mut c_char, len: usize, res: *mut *mut Passwd) -> c_int;
    fn getpwnam_r(name: *const c_char, pwd: *mut Passwd, buf: *mut c_char, len: usize, res: *mut *mut Passwd) -> c_int;
    fn getgrgid_r(gid: u32, grp: *mut Group, buf: *mut c_char, len: usize, res: *mut *mut Group) -> c_int;
    fn getgrnam_r(name: *const c_char, grp: *mut Group, buf: *mut c_char, len: usize, res: *mut *mut Group) -> c_int;
    fn lseek(fd: c_int, off: i64, whence: c_int) -> i64;
    #[link_name = "openat"]
    fn c_openat(dir: c_int, path: *const c_char, flags: c_int, ...) -> c_int;
    fn open(path: *const c_char, flags: c_int, ...) -> c_int;
    #[link_name = "mkdirat"]
    fn c_mkdirat(dir: c_int, path: *const c_char, mode: u32) -> c_int;
    #[link_name = "symlinkat"]
    fn c_symlinkat(target: *const c_char, dir: c_int, path: *const c_char) -> c_int;
    #[link_name = "linkat"]
    fn c_linkat(odir: c_int, opath: *const c_char, ndir: c_int, npath: *const c_char, flags: c_int) -> c_int;
    #[link_name = "mknodat"]
    fn c_mknodat(dir: c_int, path: *const c_char, mode: u32, dev: u64) -> c_int;
    #[link_name = "unlinkat"]
    fn c_unlinkat(dir: c_int, path: *const c_char, flags: c_int) -> c_int;
    fn fstatat(dir: c_int, path: *const c_char, st: *mut u8, flags: c_int) -> c_int;
    #[link_name = "fchown"]
    fn c_fchown(fd: c_int, uid: u32, gid: u32) -> c_int;
    #[link_name = "fchmod"]
    fn c_fchmod(fd: c_int, mode: u32) -> c_int;
    #[link_name = "fchownat"]
    fn c_fchownat(dir: c_int, path: *const c_char, uid: u32, gid: u32, flags: c_int) -> c_int;
    #[link_name = "fchmodat"]
    fn c_fchmodat(dir: c_int, path: *const c_char, mode: u32, flags: c_int) -> c_int;
    #[link_name = "futimens"]
    fn c_futimens(fd: c_int, times: *const Timespec) -> c_int;
    fn utimensat(dir: c_int, path: *const c_char, times: *const Timespec, flags: c_int) -> c_int;
    fn fsetxattr(fd: c_int, name: *const c_char, value: *const c_void, size: usize, flags: c_int) -> c_int;
    fn lsetxattr(path: *const c_char, name: *const c_char, value: *const c_void, size: usize, flags: c_int) -> c_int;
    fn lgetxattr(path: *const c_char, name: *const c_char, value: *mut c_void, size: usize) -> isize;
    fn llistxattr(path: *const c_char, list: *mut c_char, size: usize) -> isize;
    #[link_name = "ftruncate"]
    fn c_ftruncate(fd: c_int, len: i64) -> c_int;
    #[link_name = "flock"]
    fn c_flock(fd: c_int, op: c_int) -> c_int;
    #[link_name = "getrandom"]
    fn c_getrandom(buf: *mut c_void, len: usize, flags: c_uint) -> isize;
    fn localtime_r(t: *const i64, tm: *mut Tm) -> *mut Tm;
    fn signal(sig: c_int, handler: usize) -> usize;
    fn _exit(code: c_int) -> !;
    fn dlopen(name: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void;
}

fn cstr(b: &[u8]) -> io::Result<CString> {
    CString::new(b).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
}

fn check(rc: c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Is the process running with root privileges (can restore ownership)?
pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { geteuid() == 0 }
}

/// Current umask (read without changing it permanently).
pub fn umask() -> u32 {
    // SAFETY: umask is always safe; we restore the previous value immediately.
    unsafe {
        let m = c_umask(0o022);
        c_umask(m);
        m
    }
}

// ---------------------------------------------------------------------------
// Users and groups

#[derive(Default)]
pub struct NameCache {
    users: HashMap<u32, Vec<u8>>,
    groups: HashMap<u32, Vec<u8>>,
    uids: HashMap<Vec<u8>, Option<u32>>,
    gids: HashMap<Vec<u8>, Option<u32>>,
}

fn lookup_loop<T>(mut f: impl FnMut(&mut Vec<u8>) -> Result<Option<T>, c_int>) -> Option<T> {
    let mut buf = vec![0u8; 1024];
    loop {
        match f(&mut buf) {
            Ok(v) => return v,
            Err(c::ERANGE) if buf.len() < (1 << 20) => {
                let n = buf.len() * 2;
                buf.resize(n, 0);
            }
            Err(_) => return None,
        }
    }
}

impl NameCache {
    pub fn user_name(&mut self, uid: u32) -> Vec<u8> {
        self.users
            .entry(uid)
            .or_insert_with(|| {
                lookup_loop(|buf| {
                    // SAFETY: all pointers are valid for the duration of the
                    // call and `buf` is large enough per the passed length.
                    unsafe {
                        let mut pwd: Passwd = std::mem::zeroed();
                        let mut res = std::ptr::null_mut();
                        let rc = getpwuid_r(uid, &mut pwd, buf.as_mut_ptr().cast(), buf.len(), &mut res);
                        if rc != 0 {
                            return Err(rc);
                        }
                        Ok(if res.is_null() { None } else { Some(CStr::from_ptr(pwd.pw_name).to_bytes().to_vec()) })
                    }
                })
                .unwrap_or_default()
            })
            .clone()
    }

    pub fn group_name(&mut self, gid: u32) -> Vec<u8> {
        self.groups
            .entry(gid)
            .or_insert_with(|| {
                lookup_loop(|buf| {
                    // SAFETY: as above.
                    unsafe {
                        let mut grp: Group = std::mem::zeroed();
                        let mut res = std::ptr::null_mut();
                        let rc = getgrgid_r(gid, &mut grp, buf.as_mut_ptr().cast(), buf.len(), &mut res);
                        if rc != 0 {
                            return Err(rc);
                        }
                        Ok(if res.is_null() { None } else { Some(CStr::from_ptr(grp.gr_name).to_bytes().to_vec()) })
                    }
                })
                .unwrap_or_default()
            })
            .clone()
    }

    pub fn uid_of(&mut self, name: &[u8]) -> Option<u32> {
        if name.is_empty() {
            return None;
        }
        *self.uids.entry(name.to_vec()).or_insert_with(|| {
            let c = CString::new(name).ok()?;
            lookup_loop(|buf| {
                // SAFETY: as above; `c` outlives the call.
                unsafe {
                    let mut pwd: Passwd = std::mem::zeroed();
                    let mut res = std::ptr::null_mut();
                    let rc = getpwnam_r(c.as_ptr(), &mut pwd, buf.as_mut_ptr().cast(), buf.len(), &mut res);
                    if rc != 0 {
                        return Err(rc);
                    }
                    Ok(if res.is_null() { None } else { Some(pwd.pw_uid) })
                }
            })
        })
    }

    pub fn gid_of(&mut self, name: &[u8]) -> Option<u32> {
        if name.is_empty() {
            return None;
        }
        *self.gids.entry(name.to_vec()).or_insert_with(|| {
            let c = CString::new(name).ok()?;
            lookup_loop(|buf| {
                // SAFETY: as above.
                unsafe {
                    let mut grp: Group = std::mem::zeroed();
                    let mut res = std::ptr::null_mut();
                    let rc = getgrnam_r(c.as_ptr(), &mut grp, buf.as_mut_ptr().cast(), buf.len(), &mut res);
                    if rc != 0 {
                        return Err(rc);
                    }
                    Ok(if res.is_null() { None } else { Some(grp.gr_gid) })
                }
            })
        })
    }
}

// ---------------------------------------------------------------------------
// Sparse files

/// Data extents `(offset, len)` of a file, found with SEEK_DATA/SEEK_HOLE.
/// Returns `None` if the filesystem does not support it.
pub fn data_extents(fd: BorrowedFd<'_>, size: u64) -> Option<Vec<(u64, u64)>> {
    let raw = fd.as_raw_fd();
    let mut out = Vec::new();
    let mut pos: i64 = 0;
    let size = size as i64;
    while pos < size {
        // SAFETY: lseek on a valid descriptor has no memory-safety concerns.
        let data = unsafe { lseek(raw, pos, c::SEEK_DATA) };
        if data < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(c::ENXIO) {
                break; // only a hole remains
            }
            return None;
        }
        if data >= size {
            break;
        }
        // SAFETY: as above.
        let hole = unsafe { lseek(raw, data, c::SEEK_HOLE) };
        if hole < 0 {
            return None;
        }
        let end = hole.min(size);
        out.push((data as u64, (end - data) as u64));
        pos = end;
    }
    // SAFETY: as above; restore the offset for ordinary reads.
    unsafe { lseek(raw, 0, c::SEEK_SET) };
    Some(out)
}

// ---------------------------------------------------------------------------
// *at() helpers used by the safe extractor

pub fn openat(dir: BorrowedFd<'_>, name: &[u8], flags: c_int, mode: u32) -> io::Result<OwnedFd> {
    let c = cstr(name)?;
    // SAFETY: valid dirfd and NUL-terminated path.
    let fd = unsafe { c_openat(dir.as_raw_fd(), c.as_ptr(), flags | c::O_CLOEXEC, mode as c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Open a directory component without following symlinks.
pub fn open_dir_at(dir: BorrowedFd<'_>, name: &[u8]) -> io::Result<OwnedFd> {
    openat(dir, name, c::O_RDONLY | c::O_DIRECTORY | c::O_NOFOLLOW, 0)
}

pub fn open_dir(path: &std::path::Path) -> io::Result<OwnedFd> {
    let c = cstr(path.as_os_str().as_bytes())?;
    // SAFETY: NUL-terminated path.
    let fd = unsafe { open(c.as_ptr(), c::O_RDONLY | c::O_DIRECTORY | c::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn mkdirat(dir: BorrowedFd<'_>, name: &[u8], mode: u32) -> io::Result<()> {
    let c = cstr(name)?;
    // SAFETY: valid dirfd and path.
    check(unsafe { c_mkdirat(dir.as_raw_fd(), c.as_ptr(), mode) })
}

pub fn symlinkat(target: &[u8], dir: BorrowedFd<'_>, name: &[u8]) -> io::Result<()> {
    let t = cstr(target)?;
    let c = cstr(name)?;
    // SAFETY: valid pointers.
    check(unsafe { c_symlinkat(t.as_ptr(), dir.as_raw_fd(), c.as_ptr()) })
}

pub fn linkat(odir: BorrowedFd<'_>, oname: &[u8], ndir: BorrowedFd<'_>, nname: &[u8]) -> io::Result<()> {
    let o = cstr(oname)?;
    let n = cstr(nname)?;
    // SAFETY: valid pointers; flags 0 means do not follow a final symlink.
    check(unsafe { c_linkat(odir.as_raw_fd(), o.as_ptr(), ndir.as_raw_fd(), n.as_ptr(), 0) })
}

pub fn mknodat(dir: BorrowedFd<'_>, name: &[u8], mode: u32, dev: u64) -> io::Result<()> {
    let c = cstr(name)?;
    // SAFETY: valid pointers.
    check(unsafe { c_mknodat(dir.as_raw_fd(), c.as_ptr(), mode, dev) })
}

pub fn unlinkat(dir: BorrowedFd<'_>, name: &[u8], is_dir: bool) -> io::Result<()> {
    let c = cstr(name)?;
    let flags = if is_dir { c::AT_REMOVEDIR } else { 0 };
    // SAFETY: valid pointers.
    check(unsafe { c_unlinkat(dir.as_raw_fd(), c.as_ptr(), flags) })
}

/// Offset of `st_mode` in the kernel's `struct stat`.
#[cfg(target_arch = "x86_64")]
const ST_MODE_OFFSET: usize = 24;
#[cfg(not(target_arch = "x86_64"))]
const ST_MODE_OFFSET: usize = 16; // the generic layout (AArch64, RISC-V, ...)

/// lstat relative to a directory: returns `st_mode` or `None` if absent.
pub fn lstat_mode_at(dir: BorrowedFd<'_>, name: &[u8]) -> io::Result<Option<u32>> {
    let c = cstr(name)?;
    // `struct stat` is 128 or 144 bytes; this aligned buffer is larger.
    let mut st = [0u64; 32];
    // SAFETY: the buffer is larger than `struct stat`; pointers are valid.
    if unsafe { fstatat(dir.as_raw_fd(), c.as_ptr(), st.as_mut_ptr().cast(), c::AT_SYMLINK_NOFOLLOW) } < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(c::ENOENT) {
            return Ok(None);
        }
        return Err(e);
    }
    let w = st[ST_MODE_OFFSET / 8];
    let shift = (ST_MODE_OFFSET % 8) * 8;
    Ok(Some(if cfg!(target_endian = "little") { (w >> shift) as u32 } else { (w >> (32 - shift)) as u32 }))
}

pub fn fchown(fd: BorrowedFd<'_>, uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: valid descriptor.
    check(unsafe { c_fchown(fd.as_raw_fd(), uid, gid) })
}

pub fn fchmod(fd: BorrowedFd<'_>, mode: u32) -> io::Result<()> {
    // SAFETY: valid descriptor.
    check(unsafe { c_fchmod(fd.as_raw_fd(), mode) })
}

/// chown a path relative to `dir` without following a final symlink.
pub fn lchownat(dir: BorrowedFd<'_>, name: &[u8], uid: u32, gid: u32) -> io::Result<()> {
    let c = cstr(name)?;
    // SAFETY: valid pointers.
    check(unsafe { c_fchownat(dir.as_raw_fd(), c.as_ptr(), uid, gid, c::AT_SYMLINK_NOFOLLOW) })
}

/// chmod a path relative to `dir` (not used for symlinks).
pub fn fchmodat(dir: BorrowedFd<'_>, name: &[u8], mode: u32) -> io::Result<()> {
    let c = cstr(name)?;
    // SAFETY: valid pointers.
    check(unsafe { c_fchmodat(dir.as_raw_fd(), c.as_ptr(), mode, 0) })
}

fn timespec(sec: i64, nsec: u32) -> Timespec {
    Timespec { tv_sec: sec, tv_nsec: nsec as c_long }
}

pub fn futimens(fd: BorrowedFd<'_>, atime: (i64, u32), mtime: (i64, u32)) -> io::Result<()> {
    let ts = [timespec(atime.0, atime.1), timespec(mtime.0, mtime.1)];
    // SAFETY: valid descriptor and array of two timespecs.
    check(unsafe { c_futimens(fd.as_raw_fd(), ts.as_ptr()) })
}

pub fn lutimensat(dir: BorrowedFd<'_>, name: &[u8], atime: (i64, u32), mtime: (i64, u32)) -> io::Result<()> {
    let c = cstr(name)?;
    let ts = [timespec(atime.0, atime.1), timespec(mtime.0, mtime.1)];
    // SAFETY: valid pointers.
    check(unsafe { utimensat(dir.as_raw_fd(), c.as_ptr(), ts.as_ptr(), c::AT_SYMLINK_NOFOLLOW) })
}

/// Path that refers to `name` inside an open directory, for APIs that only
/// take paths (e.g. `lsetxattr` on a symlink).
pub fn proc_path(dir: RawFd, name: &[u8]) -> std::path::PathBuf {
    let mut p = format!("/proc/self/fd/{dir}/").into_bytes();
    p.extend_from_slice(name);
    std::path::PathBuf::from(OsStr::from_bytes(&p))
}

pub fn set_xattr_fd(fd: BorrowedFd<'_>, name: &[u8], value: &[u8]) -> io::Result<()> {
    let c = cstr(name)?;
    // SAFETY: valid descriptor and buffers.
    let rc = unsafe { fsetxattr(fd.as_raw_fd(), c.as_ptr(), value.as_ptr().cast(), value.len(), 0) };
    check(rc)
}

pub fn ftruncate(fd: BorrowedFd<'_>, len: u64) -> io::Result<()> {
    // SAFETY: valid descriptor.
    check(unsafe { c_ftruncate(fd.as_raw_fd(), len as i64) })
}

// ---------------------------------------------------------------------------
// Extended attributes (never following a final symlink)

fn path_c(p: &Path) -> io::Result<CString> {
    cstr(p.as_os_str().as_bytes())
}

/// Names of a file's extended attributes.
pub fn xattr_list(path: &Path) -> io::Result<Vec<Vec<u8>>> {
    let p = path_c(path)?;
    loop {
        // SAFETY: a null buffer with size 0 asks for the needed size.
        let n = unsafe { llistxattr(p.as_ptr(), std::ptr::null_mut(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u8; n as usize];
        // SAFETY: buffer and length match.
        let m = unsafe { llistxattr(p.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if m < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(c::ERANGE) {
                continue; // grew in between
            }
            return Err(e);
        }
        buf.truncate(m as usize);
        return Ok(buf.split(|&b| b == 0).filter(|n| !n.is_empty()).map(<[u8]>::to_vec).collect());
    }
}

/// One extended attribute's value, `None` if the file does not have it.
pub fn xattr_get(path: &Path, name: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let (p, n) = (path_c(path)?, cstr(name)?);
    loop {
        // SAFETY: as above.
        let len = unsafe { lgetxattr(p.as_ptr(), n.as_ptr(), std::ptr::null_mut(), 0) };
        if len < 0 {
            let e = io::Error::last_os_error();
            return if e.raw_os_error() == Some(c::ENODATA) { Ok(None) } else { Err(e) };
        }
        let mut buf = vec![0u8; len as usize];
        // SAFETY: buffer and length match.
        let m = unsafe { lgetxattr(p.as_ptr(), n.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if m < 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(c::ERANGE) => continue,
                Some(c::ENODATA) => return Ok(None),
                _ => return Err(e),
            }
        }
        buf.truncate(m as usize);
        return Ok(Some(buf));
    }
}

pub fn xattr_set(path: &Path, name: &[u8], value: &[u8]) -> io::Result<()> {
    let (p, n) = (path_c(path)?, cstr(name)?);
    // SAFETY: valid pointers and length.
    check(unsafe { lsetxattr(p.as_ptr(), n.as_ptr(), value.as_ptr().cast(), value.len(), 0) })
}

// ---------------------------------------------------------------------------
// Miscellaneous

/// Fill `buf` from the kernel's random number generator.
pub fn random(buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        // SAFETY: the pointer and length describe the unfilled part of `buf`.
        let n = unsafe { c_getrandom(buf[done..].as_mut_ptr().cast(), buf.len() - done, 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(c::EINTR) => continue,
                Some(c::ENOSYS) => {
                    // Kernels before 3.17.
                    use std::io::Read;
                    return std::fs::File::open("/dev/urandom")?.read_exact(&mut buf[done..]);
                }
                _ => return Err(e),
            }
        }
        done += n as usize;
    }
    Ok(())
}

/// Take an exclusive lock without waiting; `Ok(false)` if someone holds it.
pub fn try_lock_exclusive(fd: BorrowedFd<'_>) -> io::Result<bool> {
    // SAFETY: valid descriptor.
    if unsafe { c_flock(fd.as_raw_fd(), c::LOCK_EX | c::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(c::EWOULDBLOCK) {
        Ok(false)
    } else {
        Err(e)
    }
}

pub fn uid() -> u32 {
    // SAFETY: no preconditions.
    unsafe { getuid() }
}

pub fn gid() -> u32 {
    // SAFETY: no preconditions.
    unsafe { getgid() }
}

/// Major and minor numbers of a device (glibc and musl encoding).
pub fn major(dev: u64) -> u32 {
    (((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0xfff)) as u32
}

pub fn minor(dev: u64) -> u32 {
    (((dev >> 12) & 0xffff_ff00) | (dev & 0xff)) as u32
}

/// Broken-down local time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalTime {
    pub year: i32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

/// Seconds since the epoch in the local time zone.
pub fn local_time(secs: i64) -> Option<LocalTime> {
    // SAFETY: `tm` is written by localtime_r; both pointers are valid.
    unsafe {
        let mut tm: Tm = std::mem::zeroed();
        if localtime_r(&secs, &mut tm).is_null() {
            return None;
        }
        Some(LocalTime {
            year: tm.tm_year + 1900,
            month: tm.tm_mon as u32 + 1,
            day: tm.tm_mday as u32,
            hour: tm.tm_hour as u32,
            minute: tm.tm_min as u32,
            second: tm.tm_sec as u32,
        })
    }
}

/// Call `handler` on Ctrl-C and on termination requests.
pub fn on_interrupt(handler: extern "C" fn(c_int)) {
    // SAFETY: installing a plain function as a signal handler.
    unsafe {
        signal(c::SIGINT, handler as usize);
        signal(c::SIGTERM, handler as usize);
    }
}

/// Exit immediately, without unwinding or running destructors
/// (async-signal-safe, for signal handlers).
pub fn exit_now(code: i32) -> ! {
    // SAFETY: _exit is async-signal-safe and never returns.
    unsafe { _exit(code) }
}

/// Have the C library's allocator hand buffers of 4 MiB and more straight
/// back to the system when they are freed. By default glibc raises this
/// threshold as a program frees large buffers, and then keeps that memory in
/// its per-thread pools: with Lode's 16 MiB blocks decoded and compressed on
/// many threads, that was a quarter or more of the peak memory. Call once at
/// start, before other threads exist. Does nothing where `mallopt` does not
/// exist (musl), or when `MALLOC_MMAP_THRESHOLD_` is set.
pub fn tune_allocator() {
    const M_MMAP_THRESHOLD: c_int = -3;
    // A threshold the user set for glibc wins.
    if std::env::var_os("MALLOC_MMAP_THRESHOLD_").is_some() {
        return;
    }
    // SAFETY: RTLD_DEFAULT (a null handle) searches the loaded program; the
    // name is NUL-terminated.
    let p = unsafe { dlsym(std::ptr::null_mut(), c"mallopt".as_ptr()) };
    if !p.is_null() {
        // SAFETY: glibc's `int mallopt(int param, int value)`.
        let mallopt = unsafe { std::mem::transmute::<*mut c_void, unsafe extern "C" fn(c_int, c_int) -> c_int>(p) };
        // SAFETY: a documented parameter with a valid value.
        unsafe { mallopt(M_MMAP_THRESHOLD, 4 << 20) };
    }
}

/// Give memory the C library's allocator keeps after a large job back to
/// the system. glibc holds on to freed memory for reuse (hundreds of MiB
/// after extracting or creating a big archive); a long-running program such
/// as the desktop app calls this when a job ends. Does nothing where
/// `malloc_trim` does not exist (musl).
pub fn release_free_memory() {
    type Trim = unsafe extern "C" fn(usize) -> c_int;
    static TRIM: std::sync::OnceLock<Option<Trim>> = std::sync::OnceLock::new();
    let trim = TRIM.get_or_init(|| {
        // SAFETY: RTLD_DEFAULT (a null handle) searches the loaded program;
        // the name is NUL-terminated.
        let p = unsafe { dlsym(std::ptr::null_mut(), c"malloc_trim".as_ptr()) };
        // SAFETY: glibc's `int malloc_trim(size_t pad)`.
        (!p.is_null()).then(|| unsafe { std::mem::transmute::<*mut c_void, Trim>(p) })
    });
    if let Some(f) = trim {
        // SAFETY: malloc_trim is thread-safe and only releases free pages.
        unsafe { f(0) };
    }
}

/// A shared library loaded at run time.
pub struct Library(*mut c_void);

// SAFETY: a dlopen handle may be used from any thread.
unsafe impl Send for Library {}
// SAFETY: as above; dlsym is thread-safe.
unsafe impl Sync for Library {}

impl Library {
    /// Load a library. Its initialisers run; only load trusted system
    /// libraries.
    pub fn open(name: &str) -> Option<Self> {
        let c = CString::new(name).ok()?;
        // SAFETY: NUL-terminated name.
        let h = unsafe { dlopen(c.as_ptr(), c::RTLD_NOW) };
        (!h.is_null()).then_some(Self(h))
    }

    /// Look up a function.
    ///
    /// # Safety
    /// `T` must be a function pointer type matching the symbol's real
    /// signature.
    pub unsafe fn sym<T: Copy>(&self, name: &str) -> Option<T> {
        assert_eq!(std::mem::size_of::<T>(), std::mem::size_of::<*mut c_void>());
        let c = CString::new(name).ok()?;
        // SAFETY: `self.0` is a handle from dlopen that stays open while
        // `self` lives; the name is NUL-terminated.
        let p = unsafe { dlsym(self.0, c.as_ptr()) };
        // SAFETY: `T` is a function pointer of the symbol's signature (this
        // function's contract), and has the size of a pointer (asserted).
        (!p.is_null()).then(|| unsafe { std::mem::transmute_copy(&p) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn release_free_memory_runs() {
        let v = vec![1u8; 64 << 20];
        drop(std::hint::black_box(v));
        release_free_memory();
        release_free_memory();
        tune_allocator();
        drop(std::hint::black_box(vec![1u8; 8 << 20]));
    }

    #[test]
    fn stat_mode_matches_std() {
        let d = crate::tmp::TempDir::new().unwrap();
        std::fs::write(d.path().join("f"), b"x").unwrap();
        std::os::unix::fs::symlink("f", d.path().join("l")).unwrap();
        let fd = open_dir(d.path()).unwrap();
        for n in ["f", "l", "."] {
            let want = std::fs::symlink_metadata(d.path().join(n)).unwrap().mode();
            assert_eq!(lstat_mode_at(fd.as_fd(), n.as_bytes()).unwrap(), Some(want), "{n}");
        }
        assert_eq!(lstat_mode_at(fd.as_fd(), b"missing").unwrap(), None);
    }

    #[test]
    fn xattrs_roundtrip_where_supported() {
        let d = crate::tmp::TempDir::new().unwrap();
        let f = d.path().join("f");
        std::fs::write(&f, b"x").unwrap();
        if xattr_set(&f, b"user.lode", b"v\0w").is_err() {
            return; // filesystem without user xattrs
        }
        assert_eq!(xattr_list(&f).unwrap(), vec![b"user.lode".to_vec()]);
        assert_eq!(xattr_get(&f, b"user.lode").unwrap(), Some(b"v\0w".to_vec()));
        assert_eq!(xattr_get(&f, b"user.none").unwrap(), None);
    }

    #[test]
    fn random_time_devices_and_dlopen() {
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        random(&mut a).unwrap();
        random(&mut b).unwrap();
        assert_ne!(a, b);
        let t = local_time(86_400 * 365).unwrap();
        assert!(t.year == 1971 || t.year == 1970);
        let dev = (8u64 << 8) | 1;
        assert_eq!((major(dev), minor(dev)), (8, 1));
        let dev = ((0x123u64 & 0xfff) << 8) | ((0x456u64 & !0xff) << 12) | (0x456 & 0xff) | ((0x12345u64 >> 12) << 44);
        assert_eq!(minor(dev), 0x456);
        if !cfg!(target_env = "musl") {
            let lib = Library::open("libc.so.6").expect("dlopen libc");
            // SAFETY: getpid takes nothing and returns an int.
            let getpid: extern "C" fn() -> c_int = unsafe { lib.sym("getpid") }.unwrap();
            assert_eq!(getpid() as u32, std::process::id());
        }
    }
}
