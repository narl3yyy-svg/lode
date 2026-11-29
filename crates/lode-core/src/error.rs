//! Error type shared by the whole library.

use std::io;
use std::path::PathBuf;

/// Convenient result alias.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong while reading or writing an archive.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),

    #[error("{}: {err}", path.display())]
    PathIo { path: PathBuf, err: io::Error },

    #[error("not a Lode archive (bad magic)")]
    NotAnArchive,

    #[error("unsupported archive format version {0} (this build reads up to {1})")]
    UnsupportedVersion(u16, u16),

    #[error("archive is corrupt: {0}")]
    Corrupt(String),

    #[error("archive is encrypted: a password or key is required")]
    KeyRequired,

    #[error("wrong password or key")]
    WrongKey,

    #[error("the SSH key is protected with a passphrase")]
    KeyLocked,

    #[error("authentication failed: data was modified or damaged ({0})")]
    AuthFailed(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("unsafe path in archive: {0}")]
    UnsafePath(String),

    #[error("{0} already exists (use --overwrite or --skip-existing)")]
    AlreadyExists(PathBuf),

    #[error("not found in archive: {0}")]
    NotFound(String),

    #[error("operation cancelled")]
    Cancelled,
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
