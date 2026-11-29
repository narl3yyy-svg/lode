//! A small read-only FUSE server, speaking the kernel's FUSE protocol
//! (`linux/fuse.h`, version 7) directly. The mount itself is done by the
//! system's `fusermount3` helper, which passes the `/dev/fuse` descriptor
//! back over a socket, exactly as libfuse does.

use std::ffi::{c_int, c_void};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};

// Kernel errno values used in replies.
pub const ENOENT: i32 = 2;
pub const EIO: i32 = 5;
pub const EINVAL: i32 = 22;
pub const EROFS: i32 = 30;
pub const ERANGE: i32 = 34;
pub const ENOSYS: i32 = 38;
pub const ENODATA: i32 = 61;

/// File attributes, as the kernel wants them.
#[derive(Clone, Copy, Default)]
pub struct Attr {
    pub ino: u64,
    pub size: u64,
    pub atime: (i64, u32),
    pub mtime: (i64, u32),
    pub ctime: (i64, u32),
    /// Type bits and permissions (`st_mode`).
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
}

/// One directory entry for `readdir`.
pub struct DirEntry<'a> {
    pub ino: u64,
    /// `st_mode` type bits.
    pub mode: u32,
    pub name: &'a [u8],
}

/// What a read-only file system answers. Errors are positive errno values.
pub trait ReadOnlyFs: Sync {
    fn lookup(&self, parent: u64, name: &[u8]) -> Result<Attr, i32>;
    fn getattr(&self, ino: u64) -> Result<Attr, i32>;
    fn readlink(&self, ino: u64) -> Result<Vec<u8>, i32>;
    fn read(&self, ino: u64, offset: u64, size: u32) -> Result<Vec<u8>, i32>;
    /// All entries of a directory, including "." and "..".
    fn readdir(&self, ino: u64, f: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<(), i32>;
    fn getxattr(&self, ino: u64, name: &[u8]) -> Result<Vec<u8>, i32>;
    /// Attribute names, each followed by a NUL byte.
    fn listxattr(&self, ino: u64) -> Result<Vec<u8>, i32>;
}

// ---------------------------------------------------------------------------
// Mounting

#[repr(C)]
struct Iovec {
    base: *mut c_void,
    len: usize,
}

#[repr(C)]
struct Msghdr {
    name: *mut c_void,
    namelen: u32,
    iov: *mut Iovec,
    iovlen: usize,
    control: *mut c_void,
    controllen: usize,
    flags: c_int,
}

extern "C" {
    fn socketpair(domain: c_int, kind: c_int, protocol: c_int, fds: *mut c_int) -> c_int;
    fn recvmsg(fd: c_int, msg: *mut Msghdr, flags: c_int) -> isize;
}

const AF_UNIX: c_int = 1;
const SOCK_STREAM: c_int = 1;
const SOL_SOCKET: i32 = 1;
const SCM_RIGHTS: i32 = 1;

/// A mounted FUSE file system.
pub struct Session {
    dev: File,
    mountpoint: PathBuf,
}

impl Session {
    /// Mount on `mountpoint` with `fusermount3` and the given `-o` options.
    pub fn mount(mountpoint: &Path, options: &str) -> io::Result<Self> {
        let mut fds = [0 as c_int; 2];
        // SAFETY: `fds` has room for the two descriptors.
        if unsafe { socketpair(AF_UNIX, SOCK_STREAM, 0, fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fresh descriptors we own.
        let (theirs, ours) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        let their_fd = fds[0];
        let mut cmd = std::process::Command::new("fusermount3");
        cmd.arg("-o").arg(options).arg("--").arg(mountpoint).env("_FUSE_COMMFD", their_fd.to_string());
        // SAFETY: only async-signal-safe work in the child: clear close-on-exec
        // on the descriptor fusermount3 must inherit.
        unsafe {
            cmd.pre_exec(move || {
                extern "C" {
                    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
                }
                fcntl(their_fd, 2, 0); // F_SETFD: clear FD_CLOEXEC
                Ok(())
            });
        }
        let status = cmd.status().map_err(|e| io::Error::other(format!("running fusermount3: {e}")))?;
        drop(theirs);
        if !status.success() {
            return Err(io::Error::other("fusermount3 could not mount (is FUSE available?)"));
        }
        let dev = receive_fd(&ours)?;
        Ok(Self { dev, mountpoint: mountpoint.to_path_buf() })
    }

    /// Answer requests on `threads` threads until the file system is unmounted.
    pub fn serve(&self, fs: &dyn ReadOnlyFs, threads: usize) {
        std::thread::scope(|s| {
            for _ in 0..threads.max(1) {
                s.spawn(|| serve_loop(&self.dev, fs));
            }
        });
    }

    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }
}

/// Lazily unmount (`fusermount3 -u -z`).
pub fn unmount(mountpoint: &Path) -> io::Result<()> {
    let ok = std::process::Command::new("fusermount3").arg("-u").arg("-z").arg("--").arg(mountpoint).status()?;
    if ok.success() {
        Ok(())
    } else {
        Err(io::Error::other("fusermount3 -u failed"))
    }
}

/// Receive the `/dev/fuse` descriptor fusermount3 sends (SCM_RIGHTS).
fn receive_fd(sock: &OwnedFd) -> io::Result<File> {
    use std::os::fd::AsRawFd;
    let mut byte = [0u8; 1];
    let mut iov = Iovec { base: byte.as_mut_ptr().cast(), len: 1 };
    let mut control = [0u64; 8]; // aligned room for one cmsghdr with an int
    let mut msg = Msghdr {
        name: std::ptr::null_mut(),
        namelen: 0,
        iov: &mut iov,
        iovlen: 1,
        control: control.as_mut_ptr().cast(),
        controllen: std::mem::size_of_val(&control),
        flags: 0,
    };
    loop {
        // SAFETY: all pointers refer to live buffers of the stated sizes.
        let n = unsafe { recvmsg(sock.as_raw_fd(), &mut msg, 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        break;
    }
    // struct cmsghdr { size_t len; int level; int type; unsigned char data[]; }
    let bytes: &[u8] = unsafe { std::slice::from_raw_parts(control.as_ptr().cast(), 64) };
    let len = usize::from_ne_bytes(bytes[0..8].try_into().unwrap());
    let level = i32::from_ne_bytes(bytes[8..12].try_into().unwrap());
    let kind = i32::from_ne_bytes(bytes[12..16].try_into().unwrap());
    if msg.controllen < 20 || len < 20 || level != SOL_SOCKET || kind != SCM_RIGHTS {
        return Err(io::Error::other("fusermount3 did not send a /dev/fuse descriptor"));
    }
    let fd = i32::from_ne_bytes(bytes[16..20].try_into().unwrap());
    // SAFETY: the kernel just gave us this descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

// ---------------------------------------------------------------------------
// The protocol

const IN_HEADER: usize = 40;
const BUF_SIZE: usize = (1 << 20) + 4096;

const LOOKUP: u32 = 1;
const FORGET: u32 = 2;
const GETATTR: u32 = 3;
const READLINK: u32 = 5;
const OPEN: u32 = 14;
const READ: u32 = 15;
const STATFS: u32 = 17;
const RELEASE: u32 = 18;
const GETXATTR: u32 = 22;
const LISTXATTR: u32 = 23;
const FLUSH: u32 = 25;
const INIT: u32 = 26;
const OPENDIR: u32 = 27;
const READDIR: u32 = 28;
const RELEASEDIR: u32 = 29;
const INTERRUPT: u32 = 36;
const DESTROY: u32 = 38;
const BATCH_FORGET: u32 = 42;
// Operations that would change something.
const WRITE_OPS: &[u32] = &[4, 6, 8, 9, 10, 11, 12, 13, 16, 21, 24, 35, 43, 45, 47];

const TTL_SECS: u64 = 3600;
const FOPEN_KEEP_CACHE: u32 = 1 << 1;
const FUSE_ASYNC_READ: u32 = 1;

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}

fn name_of(b: &[u8]) -> &[u8] {
    b.split(|&c| c == 0).next().unwrap_or_default()
}

fn reply(dev: &File, unique: u64, err: i32, payload: &[u8]) {
    let mut msg = Vec::with_capacity(16 + payload.len());
    msg.extend_from_slice(&((16 + payload.len()) as u32).to_le_bytes());
    msg.extend_from_slice(&(-err).to_le_bytes());
    msg.extend_from_slice(&unique.to_le_bytes());
    msg.extend_from_slice(payload);
    // A failed reply (e.g. the request was interrupted) needs no handling.
    let _ = (&*dev).write_all(&msg);
}

fn attr_bytes(a: &Attr, out: &mut Vec<u8>) {
    let mut put64 = |v: u64| out.extend_from_slice(&v.to_le_bytes());
    put64(a.ino);
    put64(a.size);
    put64(a.size.div_ceil(512));
    put64(a.atime.0 as u64);
    put64(a.mtime.0 as u64);
    put64(a.ctime.0 as u64);
    for v in [a.atime.1, a.mtime.1, a.ctime.1, a.mode, a.nlink, a.uid, a.gid, a.rdev, 4096, 0] {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn entry_out(a: &Attr) -> Vec<u8> {
    let mut o = Vec::with_capacity(128);
    for v in [a.ino, 0, TTL_SECS, TTL_SECS] {
        o.extend_from_slice(&v.to_le_bytes());
    }
    o.extend_from_slice(&[0u8; 8]); // nanoseconds of the two timeouts
    attr_bytes(a, &mut o);
    o
}

fn serve_loop(dev: &File, fs: &dyn ReadOnlyFs) {
    let mut buf = vec![0u8; BUF_SIZE];
    loop {
        let n = match (&*dev).read(&mut buf) {
            Ok(n) => n,
            Err(e) => match e.raw_os_error() {
                // Interrupted, or the request went away while we waited.
                Some(4) | Some(2) | Some(11) => continue,
                // ENODEV: unmounted.
                _ => return,
            },
        };
        if n < IN_HEADER {
            continue;
        }
        let req = &buf[..n];
        let opcode = u32_at(req, 4);
        let unique = u64_at(req, 8);
        let ino = u64_at(req, 16);
        let body = &req[IN_HEADER..];
        match opcode {
            INIT => {
                let major = u32_at(body, 0);
                let minor = u32_at(body, 4);
                let max_readahead = u32_at(body, 8);
                let flags = u32_at(body, 12);
                let mut o = Vec::with_capacity(64);
                if major != 7 {
                    // Tell the kernel which major version we speak.
                    o.extend_from_slice(&7u32.to_le_bytes());
                    o.extend_from_slice(&0u32.to_le_bytes());
                    o.resize(24, 0);
                    reply(dev, unique, 0, &o);
                    continue;
                }
                let minor = minor.min(31);
                for v in [7, minor, max_readahead, flags & FUSE_ASYNC_READ] {
                    o.extend_from_slice(&v.to_le_bytes());
                }
                o.extend_from_slice(&16u16.to_le_bytes()); // max_background
                o.extend_from_slice(&12u16.to_le_bytes()); // congestion_threshold
                o.extend_from_slice(&(128u32 << 10).to_le_bytes()); // max_write
                o.extend_from_slice(&1u32.to_le_bytes()); // time_gran
                if minor >= 23 {
                    o.resize(64, 0);
                } else {
                    o.truncate(24);
                }
                reply(dev, unique, 0, &o);
            }
            LOOKUP => match fs.lookup(ino, name_of(body)) {
                Ok(a) => reply(dev, unique, 0, &entry_out(&a)),
                Err(e) => reply(dev, unique, e, &[]),
            },
            GETATTR => match fs.getattr(ino) {
                Ok(a) => {
                    let mut o = Vec::with_capacity(104);
                    o.extend_from_slice(&TTL_SECS.to_le_bytes());
                    o.extend_from_slice(&[0u8; 8]);
                    attr_bytes(&a, &mut o);
                    reply(dev, unique, 0, &o);
                }
                Err(e) => reply(dev, unique, e, &[]),
            },
            READLINK => match fs.readlink(ino) {
                Ok(t) => reply(dev, unique, 0, &t),
                Err(e) => reply(dev, unique, e, &[]),
            },
            OPEN | OPENDIR => {
                let flags = u32_at(body, 0);
                if opcode == OPEN && flags & 3 != 0 {
                    reply(dev, unique, EROFS, &[]);
                    continue;
                }
                let mut o = vec![0u8; 16];
                o[8..12].copy_from_slice(&(if opcode == OPEN { FOPEN_KEEP_CACHE } else { 0 }).to_le_bytes());
                reply(dev, unique, 0, &o);
            }
            READ => {
                let offset = u64_at(body, 8);
                let size = u32_at(body, 16);
                match fs.read(ino, offset, size) {
                    Ok(d) => reply(dev, unique, 0, &d),
                    Err(e) => reply(dev, unique, e, &[]),
                }
            }
            READDIR => {
                let offset = u64_at(body, 8) as usize;
                let size = u32_at(body, 16) as usize;
                let mut o = Vec::with_capacity(size.min(1 << 16));
                let mut i = 0usize;
                let res = fs.readdir(ino, &mut |e| {
                    i += 1;
                    if i <= offset {
                        return true;
                    }
                    let rec = (24 + e.name.len()).next_multiple_of(8);
                    if o.len() + rec > size {
                        return false;
                    }
                    o.extend_from_slice(&e.ino.to_le_bytes());
                    o.extend_from_slice(&(i as u64).to_le_bytes()); // offset of the next entry
                    o.extend_from_slice(&(e.name.len() as u32).to_le_bytes());
                    o.extend_from_slice(&((e.mode >> 12) & 15).to_le_bytes());
                    o.extend_from_slice(e.name);
                    o.resize(o.len().next_multiple_of(8), 0);
                    true
                });
                match res {
                    Ok(()) => reply(dev, unique, 0, &o),
                    Err(e) => reply(dev, unique, e, &[]),
                }
            }
            GETXATTR | LISTXATTR => {
                let size = u32_at(body, 0) as usize;
                let res = if opcode == GETXATTR { fs.getxattr(ino, name_of(&body[8..])) } else { fs.listxattr(ino) };
                match res {
                    Ok(v) if size == 0 => {
                        let mut o = (v.len() as u32).to_le_bytes().to_vec();
                        o.extend_from_slice(&[0u8; 4]);
                        reply(dev, unique, 0, &o);
                    }
                    Ok(v) if v.len() > size => reply(dev, unique, ERANGE, &[]),
                    Ok(v) => reply(dev, unique, 0, &v),
                    Err(e) => reply(dev, unique, e, &[]),
                }
            }
            STATFS => {
                let mut o = Vec::with_capacity(80);
                for v in [0u64, 0, 0, 0, 0] {
                    o.extend_from_slice(&v.to_le_bytes()); // blocks, bfree, bavail, files, ffree
                }
                for v in [4096u32, 255, 4096, 0] {
                    o.extend_from_slice(&v.to_le_bytes()); // bsize, namelen, frsize, padding
                }
                o.resize(80, 0);
                reply(dev, unique, 0, &o);
            }
            RELEASE | RELEASEDIR | FLUSH => reply(dev, unique, 0, &[]),
            FORGET | BATCH_FORGET | INTERRUPT => {}
            DESTROY => {
                reply(dev, unique, 0, &[]);
                return;
            }
            op if WRITE_OPS.contains(&op) => reply(dev, unique, EROFS, &[]),
            _ => reply(dev, unique, ENOSYS, &[]),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn struct_sizes_match_the_kernel() {
        let a = Attr { ino: 5, size: 1000, mode: 0o100644, ..Default::default() };
        let mut v = Vec::new();
        attr_bytes(&a, &mut v);
        assert_eq!(v.len(), 88); // struct fuse_attr
        assert_eq!(entry_out(&a).len(), 128); // struct fuse_entry_out
        assert_eq!(std::mem::size_of::<Msghdr>(), 56);
    }
}
