//! Temporary files and directories that clean up after themselves.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

fn random_suffix() -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut b = [0u8; 10];
    if crate::sys::random(&mut b).is_err() {
        // Fall back to something unique within this process.
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        let x = t.as_nanos() as u64 ^ ((std::process::id() as u64) << 32);
        b.copy_from_slice(&x.to_le_bytes().repeat(2)[..10]);
    }
    b.iter().map(|&x| ALPHABET[x as usize % ALPHABET.len()] as char).collect()
}

/// A new file with a unique name, removed on drop unless persisted.
pub struct NamedTempFile {
    path: PathBuf,
    file: File,
    keep: bool,
}

impl NamedTempFile {
    /// Create `DIR/PREFIXxxxxxxxxxx` (mode 0600), failing rather than ever
    /// opening an existing file.
    pub fn new_in(dir: &Path, prefix: &str) -> io::Result<Self> {
        let mut last = None;
        for _ in 0..64 {
            let path = dir.join(format!("{prefix}{}", random_suffix()));
            match OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(&path) {
                Ok(file) => return Ok(Self { path, file, keep: false }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::other("no unique temporary name")))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn as_file(&self) -> &File {
        &self.file
    }

    /// Move the file to `to`, replacing what is there.
    pub fn persist(mut self, to: &Path) -> io::Result<()> {
        std::fs::rename(&self.path, to)?;
        self.keep = true;
        Ok(())
    }

    /// Move the file to `to`, failing if `to` exists (never replacing it,
    /// even when another process creates it at the same moment).
    pub fn persist_noclobber(mut self, to: &Path) -> io::Result<()> {
        std::fs::hard_link(&self.path, to)?;
        self.keep = true;
        let _ = std::fs::remove_file(&self.path);
        Ok(())
    }
}

impl Drop for NamedTempFile {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// A new directory with a unique name, removed with its contents on drop.
pub struct TempDir {
    path: PathBuf,
    keep: bool,
}

impl TempDir {
    /// In the system's temporary directory (`$TMPDIR` or `/tmp`).
    pub fn new() -> io::Result<Self> {
        Self::new_in(&std::env::temp_dir(), ".lode-tmp-")
    }

    /// `DIR/PREFIXxxxxxxxxxx`, mode 0700.
    pub fn new_in(dir: &Path, prefix: &str) -> io::Result<Self> {
        let mut last = None;
        for _ in 0..64 {
            let path = dir.join(format!("{prefix}{}", random_suffix()));
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self { path, keep: false }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or_else(|| io::Error::other("no unique temporary name")))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Keep the directory: it is no longer removed on drop.
    pub fn keep(mut self) -> PathBuf {
        self.keep = true;
        std::mem::take(&mut self.path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Shorthand for [`TempDir::new`].
pub fn tempdir() -> io::Result<TempDir> {
    TempDir::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_and_dirs_clean_up() {
        let d = tempdir().unwrap();
        let p = d.path().to_path_buf();
        assert!(p.is_dir());
        let f = NamedTempFile::new_in(&p, ".x-").unwrap();
        let fp = f.path().to_path_buf();
        assert!(fp.exists());
        drop(f);
        assert!(!fp.exists());

        let f = NamedTempFile::new_in(&p, ".x-").unwrap();
        std::fs::write(p.join("taken"), b"old").unwrap();
        // persist_noclobber refuses to replace; the temp file is then removed on drop.
        let f2 = NamedTempFile::new_in(&p, ".x-").unwrap();
        assert!(f2.persist_noclobber(&p.join("taken")).is_err());
        assert_eq!(std::fs::read(p.join("taken")).unwrap(), b"old");
        f.persist_noclobber(&p.join("new")).unwrap();
        assert!(p.join("new").exists());
        let names: Vec<_> = std::fs::read_dir(&p).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names.len(), 2, "{names:?}");
        drop(d);
        assert!(!p.exists());
    }
}
