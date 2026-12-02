//! Managing the key slots of an encrypted archive: list, add, remove and
//! change passwords and public keys after creation.
//!
//! An archive is encrypted with one random data key; each key slot holds
//! that data key wrapped with a password or for a public key (FORMAT.md 7),
//! like LUKS. Changing slots never changes the data key, so the data records
//! stay untouched.
//!
//! The slots live in the header at the start of the file, and every append
//! left a copy of the header (with the slots of that time) further on. So a
//! change rewrites the archive with the new header, keeping only one header
//! copy, the way [`crate::prune::compact`] does: written next to the old
//! file, verified in full, then renamed over it. A crash leaves the old
//! archive as it was.
//!
//! What a change cannot do: someone who kept a copy of the old file and
//! knows a removed password (or holds a removed key) can still unwrap the
//! data key from that copy, and the data key opens the new file too,
//! including data appended later. Removing a slot stops access through the
//! new file only. To lock out such a person for good, create a new archive
//! (which gets a new data key) and delete every old copy.

use std::path::Path;

use crate::crypto::{Credential, DataKey, KdfParams, KeySlot, PublicKey};
use crate::error::{Error, Result};
use crate::format::Header;
use crate::prune::CompactSummary;
use crate::reader::Archive;
use crate::writer::WriteOptions;
use crate::zeroize::Zeroizing;

/// What kind of key a slot holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotKind {
    /// A password, stretched with Argon2id with these parameters.
    Password(KdfParams),
    /// A public key: a Lode X25519 key or an SSH ed25519 key (the slot does
    /// not record which key, nor which kind).
    PublicKey,
}

/// One key slot, as [`list`] reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotInfo {
    /// Position in the header, from 0.
    pub index: usize,
    pub kind: SlotKind,
    /// Whether one of the credentials given to [`list`] opens this slot.
    pub opens: bool,
}

/// The key slots of an archive, and which of them `creds` open. Reading the
/// slots needs no key; checking a password slot runs its Argon2id.
pub fn list(path: &Path, creds: &[Credential]) -> Result<Vec<SlotInfo>> {
    let header = crate::reader::probe(path)?;
    let mut out = Vec::with_capacity(header.slots.len());
    for (index, slot) in header.slots.iter().enumerate() {
        let kind = match slot {
            KeySlot::Password { kdf, .. } => SlotKind::Password(*kdf),
            KeySlot::Recipient { .. } => SlotKind::PublicKey,
        };
        let mut opens = false;
        for c in creds {
            if !matches!(c, Credential::DataKey(_)) && slot.try_unlock(c, &header.archive_id)?.is_some() {
                opens = true;
                break;
            }
        }
        out.push(SlotInfo { index, kind, opens });
    }
    Ok(out)
}

/// A slot to add.
pub enum NewSlot {
    Password(Zeroizing<Vec<u8>>, KdfParams),
    PublicKey(PublicKey),
}

/// Add slots. `creds` must open the archive (any existing slot).
pub fn add(path: &Path, creds: &[Credential], new: &[NewSlot], opts: &WriteOptions) -> Result<CompactSummary> {
    if new.is_empty() {
        return Err(Error::InvalidArgument("nothing to add".into()));
    }
    change(path, creds, opts, |slots, dk, id| {
        for n in new {
            slots.push(make_slot(n, dk, id)?);
        }
        Ok(())
    })
}

/// Remove slot `index`. Refuses to remove the last slot. Unless `force`,
/// also refuses when none of the remaining slots opens with `creds` (other
/// than a data key), so a mistake cannot lock the caller out.
pub fn remove(
    path: &Path,
    creds: &[Credential],
    index: usize,
    opts: &WriteOptions,
    force: bool,
) -> Result<CompactSummary> {
    change(path, creds, opts, |slots, _, id| {
        if index >= slots.len() {
            return Err(Error::NotFound(format!("key slot {index}")));
        }
        if slots.len() == 1 {
            return Err(Error::InvalidArgument(
                "refusing to remove the last key slot: nothing could open the archive".into(),
            ));
        }
        slots.remove(index);
        if !force {
            let keys: Vec<&Credential> = creds.iter().filter(|c| !matches!(c, Credential::DataKey(_))).collect();
            let mut still = false;
            for s in slots.iter() {
                for c in &keys {
                    if s.try_unlock(c, id)?.is_some() {
                        still = true;
                    }
                }
            }
            if !still {
                return Err(Error::InvalidArgument(format!(
                    "after removing slot {index}, the password or key you gave would no longer open the \
                     archive; make sure another one does, or force it"
                )));
            }
        }
        Ok(())
    })
}

/// Replace password slot `index` (or the only password slot) with a new
/// password. `kdf` defaults to the old slot's parameters.
pub fn change_password(
    path: &Path,
    creds: &[Credential],
    index: Option<usize>,
    password: Zeroizing<Vec<u8>>,
    kdf: Option<KdfParams>,
    opts: &WriteOptions,
) -> Result<CompactSummary> {
    if password.is_empty() {
        return Err(Error::InvalidArgument("empty password".into()));
    }
    change(path, creds, opts, |slots, dk, id| {
        let pw: Vec<usize> =
            slots.iter().enumerate().filter(|(_, s)| matches!(s, KeySlot::Password { .. })).map(|(i, _)| i).collect();
        let i = match index {
            Some(i) if pw.contains(&i) => i,
            Some(i) => return Err(Error::InvalidArgument(format!("key slot {i} is not a password slot"))),
            None if pw.len() == 1 => pw[0],
            None if pw.is_empty() => return Err(Error::InvalidArgument("the archive has no password slot".into())),
            None => {
                return Err(Error::InvalidArgument(
                    "the archive has several password slots: say which one to change".into(),
                ))
            }
        };
        let KeySlot::Password { kdf: old, .. } = &slots[i] else { unreachable!() };
        let kdf = kdf.unwrap_or(*old);
        slots[i] = make_slot(&NewSlot::Password(password.clone(), kdf), dk, id)?;
        Ok(())
    })
}

fn make_slot(n: &NewSlot, dk: &DataKey, id: &[u8; 16]) -> Result<KeySlot> {
    match n {
        NewSlot::Password(pw, kdf) => {
            if pw.is_empty() {
                return Err(Error::InvalidArgument("empty password".into()));
            }
            KeySlot::new_password(dk, pw, *kdf, id)
        }
        NewSlot::PublicKey(pk) => KeySlot::new_recipient(dk, pk, id),
    }
}

/// Open with `creds`, edit the slots, and rewrite the archive with them.
fn change(
    path: &Path,
    creds: &[Credential],
    opts: &WriteOptions,
    edit: impl FnOnce(&mut Vec<KeySlot>, &DataKey, &[u8; 16]) -> Result<()>,
) -> Result<CompactSummary> {
    let archive = Archive::open(path, creds)?;
    let Some(dk) = archive.data_key().cloned() else {
        return Err(Error::InvalidArgument(
            "the archive is not encrypted; create an encrypted copy instead (lode create -e)".into(),
        ));
    };
    let mut header: Header = archive.header().clone();
    let id = header.archive_id;
    edit(&mut header.slots, &dk, &id)?;
    if header.slots.is_empty() {
        return Err(Error::InvalidArgument("an encrypted archive needs at least one key slot".into()));
    }
    drop(archive);
    crate::prune::rewrite(path, &[Credential::DataKey(dk)], opts, Some(header))
}
