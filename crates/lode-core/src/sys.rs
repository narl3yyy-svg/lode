//! Thin, safe wrappers over the few POSIX calls the standard library lacks.

use std::collections::HashMap;
use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;

fn cstr(b: &[u8]) -> io::Result<CString> {
    CString::new(b).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
}

fn check(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Is the process running with root privileges (can restore ownership)?
pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// Current umask (read without changing it permanently).
pub fn umask() -> u32 {
    // SAFETY: umask is always safe; we restore the previous value immediately.
    unsafe {
        let m = libc::umask(0o022);
        libc::umask(m);
        m as u32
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

fn lookup_loop<T>(mut f: impl FnMut(&mut Vec<u8>) -> Result<Option<T>, libc::c_int>) -> Option<T> {
    let mut buf = vec![0u8; 1024];
    loop {
        match f(&mut buf) {
            Ok(v) => return v,
            Err(libc::ERANGE) if buf.len() < (1 << 20) => {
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
                        let mut pwd: libc::passwd = std::mem::zeroed();
                        let mut res = std::ptr::null_mut();
                        let rc = libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr().cast(), buf.len(), &mut res);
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
                        let mut grp: libc::group = std::mem::zeroed();
                        let mut res = std::ptr::null_mut();
                        let rc = libc::getgrgid_r(gid, &mut grp, buf.as_mut_ptr().cast(), buf.len(), &mut res);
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
                    let mut pwd: libc::passwd = std::mem::zeroed();
                    let mut res = std::ptr::null_mut();
                    let rc = libc::getpwnam_r(c.as_ptr(), &mut pwd, buf.as_mut_ptr().cast(), buf.len(), &mut res);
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
                    let mut grp: libc::group = std::mem::zeroed();
                    let mut res = std::ptr::null_mut();
                    let rc = libc::getgrnam_r(c.as_ptr(), &mut grp, buf.as_mut_ptr().cast(), buf.len(), &mut res);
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
        let data = unsafe { libc::lseek(raw, pos, libc::SEEK_DATA) };
        if data < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENXIO) {
                break; // only a hole remains
            }
            return None;
        }
        if data >= size {
            break;
        }
        // SAFETY: as above.
        let hole = unsafe { libc::lseek(raw, data, libc::SEEK_HOLE) };
        if hole < 0 {
            return None;
        }
        let end = hole.min(size);
        out.push((data as u64, (end - data) as u64));
        pos = end;
    }
    // SAFETY: as above; restore the offset for ordinary reads.
    unsafe { libc::lseek(raw, 0, libc::SEEK_SET) };
    Some(out)
}

// ---------------------------------------------------------------------------
// *at() helpers used by the safe extractor

pub fn openat(dir: BorrowedFd<'_>, name: &[u8], flags: libc::c_int, mode: u32) -> io::Result<OwnedFd> {
    let c = cstr(name)?;
    // SAFETY: valid dirfd and NUL-terminated path.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), c.as_ptr(), flags | libc::O_CLOEXEC, mode as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Open a directory component without following symlinks.
pub fn open_dir_at(dir: BorrowedFd<'_>, name: &[u8]) -> io::Result<OwnedFd> {
    openat(dir, name, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW, 0)
}

pub fn open_dir(path: &std::path::Path) -> io::Result<OwnedFd> {
    let c = cstr(path.as_os_str().as_bytes())?;
    // SAFETY: NUL-terminated path.
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn mkdirat(dir: BorrowedFd<'_>, name: &[u8], mode: u32) -> io::Result<()> {
    let c = cstr(name)?;
    // SAFETY: valid dirfd and path.
    check(unsafe { libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), mode as libc::mode_t) })
}

pub fn symlinkat(target: &[u8], dir: BorrowedFd<'_>, name: &[u8]) -> io::Result<()> {
    let t = cstr(target)?;
    let c = cstr(name)?;
    // SAFETY: valid pointers.
    check(unsafe { libc::symlinkat(t.as_ptr(), dir.as_raw_fd(), c.as_ptr()) })
}

pub fn linkat(odir: BorrowedFd<'_>, oname: &[u8], ndir: BorrowedFd<'_>, nname: &[u8]) -> io::Result<()> {
    let o = cstr(oname)?;
    let n = cstr(nname)?;
    // SAFETY: valid pointers; flags 0 means do not follow a final symlink.
    check(unsafe { libc::linkat(odir.as_raw_fd(), o.as_ptr(), ndir.as_raw_fd(), n.as_ptr(), 0) })
}

pub fn mknodat(dir: BorrowedFd<'_>, name: &[u8], mode: u32, dev: u64) -> io::Result<()> {
    let c = cstr(name)?;
    // SAFETY: valid pointers.
    check(unsafe { libc::mknodat(dir.as_raw_fd(), c.as_ptr(), mode as libc::mode_t, dev as libc::dev_t) })
}

pub fn unlinkat(dir: BorrowedFd<'_>, name: &[u8], is_dir: bool) -> io::Result<()> {
    let c = cstr(name)?;
    let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: valid pointers.
    check(unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), flags) })
}

/// lstat relative to a directory: returns `st_mode` or `None` if absent.
pub fn lstat_mode_at(dir: BorrowedFd<'_>, name: &[u8]) -> io::Result<Option<u32>> {
    let c = cstr(name)?;
    // SAFETY: `st` is written by the kernel; pointers valid.
    unsafe {
        let mut st: libc::stat = std::mem::zeroed();
        if libc::fstatat(dir.as_raw_fd(), c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(e);
        }
        Ok(Some(st.st_mode))
    }
}

pub fn fchown(fd: BorrowedFd<'_>, uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: valid descriptor.
    check(unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) })
}

pub fn fchmod(fd: BorrowedFd<'_>, mode: u32) -> io::Result<()> {
    // SAFETY: valid descriptor.
    check(unsafe { libc::fchmod(fd.as_raw_fd(), mode as libc::mode_t) })
}

/// chown a path relative to `dir` without following a final symlink.
pub fn lchownat(dir: BorrowedFd<'_>, name: &[u8], uid: u32, gid: u32) -> io::Result<()> {
    let c = cstr(name)?;
    // SAFETY: valid pointers.
    check(unsafe { libc::fchownat(dir.as_raw_fd(), c.as_ptr(), uid, gid, libc::AT_SYMLINK_NOFOLLOW) })
}

/// chmod a path relative to `dir` (not used for symlinks).
pub fn fchmodat(dir: BorrowedFd<'_>, name: &[u8], mode: u32) -> io::Result<()> {
    let c = cstr(name)?;
    // SAFETY: valid pointers.
    check(unsafe { libc::fchmodat(dir.as_raw_fd(), c.as_ptr(), mode as libc::mode_t, 0) })
}

fn timespec(sec: i64, nsec: u32) -> libc::timespec {
    libc::timespec { tv_sec: sec as libc::time_t, tv_nsec: nsec as libc::c_long }
}

pub fn futimens(fd: BorrowedFd<'_>, atime: (i64, u32), mtime: (i64, u32)) -> io::Result<()> {
    let ts = [timespec(atime.0, atime.1), timespec(mtime.0, mtime.1)];
    // SAFETY: valid descriptor and array of two timespecs.
    check(unsafe { libc::futimens(fd.as_raw_fd(), ts.as_ptr()) })
}

pub fn lutimensat(dir: BorrowedFd<'_>, name: &[u8], atime: (i64, u32), mtime: (i64, u32)) -> io::Result<()> {
    let c = cstr(name)?;
    let ts = [timespec(atime.0, atime.1), timespec(mtime.0, mtime.1)];
    // SAFETY: valid pointers.
    check(unsafe { libc::utimensat(dir.as_raw_fd(), c.as_ptr(), ts.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) })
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
    let rc = unsafe { libc::fsetxattr(fd.as_raw_fd(), c.as_ptr(), value.as_ptr().cast(), value.len(), 0) };
    check(rc)
}

pub fn ftruncate(fd: BorrowedFd<'_>, len: u64) -> io::Result<()> {
    // SAFETY: valid descriptor.
    check(unsafe { libc::ftruncate(fd.as_raw_fd(), len as libc::off_t) })
}
