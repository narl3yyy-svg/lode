//! Error type shared by the whole library.

use std::io;
use std::path::PathBuf;

/// Convenient result alias.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong while reading or writing an archive.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    PathIo {
        path: PathBuf,
        err: io::Error,
    },
    NotAnArchive,
    /// Format version found, and the newest this build reads.
    UnsupportedVersion(u16, u16),
    Corrupt(String),
    KeyRequired,
    WrongKey,
    KeyLocked,
    AuthFailed(String),
    InvalidArgument(String),
    UnsafePath(String),
    AlreadyExists(PathBuf),
    NotFound(String),
    Cancelled,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::PathIo { path, err } => write!(f, "{}: {err}", path.display()),
            Error::NotAnArchive => f.write_str("not a Lode archive (bad magic)"),
            Error::UnsupportedVersion(v, max) => {
                write!(f, "unsupported archive format version {v} (this build reads up to {max})")
            }
            Error::Corrupt(m) => write!(f, "archive is corrupt: {m}"),
            Error::KeyRequired => f.write_str("archive is encrypted: a password or key is required"),
            Error::WrongKey => f.write_str("wrong password or key"),
            Error::KeyLocked => f.write_str("the SSH key is protected with a passphrase"),
            Error::AuthFailed(m) => write!(f, "authentication failed: data was modified or damaged ({m})"),
            Error::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Error::UnsafePath(m) => write!(f, "unsafe path in archive: {m}"),
            Error::AlreadyExists(p) => write!(f, "{} already exists (use --overwrite or --skip-existing)", p.display()),
            Error::NotFound(m) => write!(f, "not found in archive: {m}"),
            Error::Cancelled => f.write_str("operation cancelled"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) | Error::PathIo { err: e, .. } => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl Error {
    pub(crate) fn corrupt(msg: impl Into<String>) -> Self {
        Error::Corrupt(msg.into())
    }

    pub(crate) fn path(path: impl Into<PathBuf>, source: io::Error) -> Self {
        Error::PathIo { path: path.into(), err: source }
    }
}

/// Attach a path to an `io::Result`.
pub(crate) trait IoContext<T> {
    fn at(self, path: impl Into<PathBuf>) -> Result<T>;
}

impl<T> IoContext<T> for io::Result<T> {
    fn at(self, path: impl Into<PathBuf>) -> Result<T> {
        self.map_err(|e| Error::path(path, e))
    }
}
