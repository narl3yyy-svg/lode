//! # Lode
//!
//! A deduplicating, self-healing, encrypted archive format and toolkit for
//! Linux. See the repository README for an overview and `docs/FORMAT.md` for
//! the on-disk specification.
//!
//! The main entry points are:
//!
//! * [`writer::create`] and [`writer::append`] to build archives,
//! * [`reader::Archive`] to open and read them,
//! * [`extract::extract`] to restore files safely,
//! * [`verify::verify`], [`recovery::check`] and [`verify::salvage`] for
//!   integrity checking and repair.

// Every `unsafe` block states why it is sound, and unsafe functions spell out
// each unsafe operation in its own block.
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

pub mod blake3;
pub mod bytes;
pub mod catalog;
pub mod chunker;
pub mod classify;
pub mod codec;
pub mod crypto;
pub mod error;
pub mod extract;
pub mod foreign;
pub mod format;
pub mod keyslots;
pub mod par;
pub mod prune;
pub mod reader;
pub mod recovery;
pub mod rs;
pub mod scan;
pub mod ssh;
pub mod sshsig;
pub mod sys;
pub mod tmp;
pub mod verify;
pub mod writer;
pub mod zeroize;
pub mod zstd;

#[cfg(test)]
pub(crate) mod testrand;

pub use error::{Error, Result};

/// Version of this library.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
