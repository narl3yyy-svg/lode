//! Long-running operations on background threads.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::Instant;

use eframe::egui;
use lode::catalog::Entry;
use lode::crypto::Credential;
use lode::extract::{ExtractOptions, ExtractReport, Overwrite};
use lode::reader::Archive;
use lode::writer::{Output, Progress, Stage, Summary, WriteOptions};
use lode::zeroize::Zeroizing;

use crate::theme::human;

/// An archive in another format (zip, 7z, tar, ...), read with libarchive.
pub struct ForeignInfo {
    pub format: String,
    pub encrypted: bool,
    pub passphrase: Option<Zeroizing<Vec<u8>>>,
}

/// A successfully opened archive: a `.lode` archive or another format.
pub struct Opened {
    pub path: PathBuf,
    pub archive: Option<Arc<Archive>>,
    pub foreign: Option<ForeignInfo>,
    pub view: Vec<Entry>,
    pub generation: Option<u64>,
    pub file_len: u64,
}

pub enum Outcome {
    Created {
        path: PathBuf,
        summary: Summary,
    },
    Extracted {
        dest: PathBuf,
        report: ExtractReport,
    },
    Verified {
        problems: Vec<String>,
        physical_note: Option<String>,
        bytes: u64,
    },
    Repaired {
        message: String,
        ok: bool,
    },
    Opened(Box<Opened>),
    /// Versions were removed or the archive was compacted; it is reopened.
    Rewritten {
        opened: Box<Opened>,
        message: String,
    },
    /// The archive (another format) needs a password to be read.
    NeedPassword(PathBuf),
    /// Extraction stopped because a file exists; the user may retry.
    Exists {
        message: String,
    },
    WrongPassword,
    Failed(String),
    Cancelled,
}

/// Which counter drives the progress bar.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    Read,
    Written,
    Indeterminate,
}

pub struct Job {
    pub title: String,
    pub progress: Arc<Progress>,
    pub cancel: Arc<AtomicBool>,
    /// When the job started (the screenshot tests take a shot mid-job).
    #[cfg_attr(not(feature = "screenshot"), allow(dead_code))]
    pub started: Instant,
    pub basis: Basis,
    /// Shown with a spinner while there is nothing to count.
    pub waiting: &'static str,
    /// The stage last shown and when it was first seen (for its speed).
    stage_seen: Cell<(Stage, Instant)>,
    rx: Receiver<Outcome>,
}

impl Job {
    fn spawn(
        ctx: &egui::Context,
        title: impl Into<String>,
        basis: Basis,
        f: impl FnOnce(Arc<Progress>, Arc<AtomicBool>) -> Outcome + Send + 'static,
    ) -> Self {
        let (tx, rx) = channel();
        let progress = Arc::new(Progress::default());
        let cancel = Arc::new(AtomicBool::new(false));
        let (p, c, ctx2) = (Arc::clone(&progress), Arc::clone(&cancel), ctx.clone());
        std::thread::spawn(move || {
            let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(p, c)))
                .unwrap_or_else(|_| Outcome::Failed("internal error (the operation crashed)".into()));
            let _ = tx.send(out);
            ctx2.request_repaint();
        });
        let now = Instant::now();
        Self {
            title: title.into(),
            progress,
            cancel,
            started: now,
            basis,
            waiting: "Working…",
            stage_seen: Cell::new((Stage::Files, now)),
            rx,
        }
    }

    fn waiting(mut self, text: &'static str) -> Self {
        self.waiting = text;
        self
    }

    /// `Some` once the job has finished.
    pub fn poll(&self) -> Option<Outcome> {
        match self.rx.try_recv() {
            Ok(o) => Some(o),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(Outcome::Failed("operation ended unexpectedly".into())),
        }
    }

    /// The current stage, and when it started.
    pub fn stage(&self) -> (Stage, Instant) {
        let now = self.progress.stage();
        let (seen, since) = self.stage_seen.get();
        if seen == now {
            return (seen, since);
        }
        let t = Instant::now();
        self.stage_seen.set((now, t));
        (now, t)
    }

    pub fn fraction(&self) -> Option<f32> {
        let (done, total) = self.counts();
        let counted = self.basis != Basis::Indeterminate || self.progress.stage() != Stage::Files;
        (counted && total > 0).then(|| (done as f64 / total as f64).clamp(0.0, 1.0) as f32)
    }

    /// Bytes done and total for the current stage.
    pub fn counts(&self) -> (u64, u64) {
        let p = &self.progress;
        if p.stage() != Stage::Files {
            return (p.stage_done.load(Ordering::Relaxed), p.stage_total.load(Ordering::Relaxed));
        }
        let done = match self.basis {
            Basis::Written => p.bytes_written.load(Ordering::Relaxed),
            _ => p.bytes_read.load(Ordering::Relaxed),
        };
        (done, p.total_bytes.load(Ordering::Relaxed))
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
    }
}

fn err_outcome(e: lode::Error) -> Outcome {
    match e {
        lode::Error::Cancelled => Outcome::Cancelled,
        lode::Error::WrongKey => Outcome::WrongPassword,
        lode::Error::AlreadyExists(p) => Outcome::Exists { message: format!("{} already exists", p.display()) },
        e => Outcome::Failed(e.to_string()),
    }
}

pub fn create(ctx: &egui::Context, inputs: Vec<PathBuf>, output: PathBuf, mut opts: WriteOptions) -> Job {
    let title = format!("Creating {}", file_name(&output));
    Job::spawn(ctx, title, Basis::Read, move |progress, cancel| {
        opts.progress = Some(Arc::clone(&progress));
        opts.cancel = Some(cancel);
        let mut summary =
            match lode::writer::create(Output::Path { path: output.clone(), overwrite: false }, None, &inputs, &opts) {
                Ok(s) => s,
                Err(e) => return err_outcome(e),
            };
        // Read the new archive back from disk and check every chunk against
        // its hash, so a failing disk or USB stick is caught now rather than
        // when the files are needed.
        // The data key reads it back even when only an SSH public key was given.
        let creds: Vec<Credential> = summary.data_key.take().map(Credential::DataKey).into_iter().collect();
        let check = check_new(&output, &creds, &progress);
        match check {
            Ok(rep) if rep.ok() => Outcome::Created { path: output, summary },
            Ok(rep) => Outcome::Failed(format!(
                "{} was written, but reading it back found damage ({}). The disk may be failing; \
                 try saving to another drive.",
                output.display(),
                rep.problems.first().cloned().unwrap_or_default()
            )),
            Err(e) => Outcome::Failed(format!(
                "{} was written, but could not be read back: {e}. The disk may be failing; try another drive.",
                output.display()
            )),
        }
    })
}

/// Read a new archive back and check every record, as [`Stage::Checking`].
fn check_new(path: &Path, creds: &[Credential], progress: &Progress) -> lode::Result<lode::verify::VerifyReport> {
    let a = Archive::open(path, creds)?;
    progress.set_stage(Stage::Checking, a.file_len());
    lode::verify::verify(&a, Some(&progress.stage_done))
}

pub fn open(ctx: &egui::Context, path: PathBuf, creds: Vec<Credential>) -> Job {
    open_with_ssh(ctx, path, creds, Vec::new(), None)
}

/// Like [`open`], also trying passphrase-protected SSH keys with
/// `passphrase` (deriving their key takes a moment, so it is done here).
pub fn open_with_ssh(
    ctx: &egui::Context,
    path: PathBuf,
    mut creds: Vec<Credential>,
    locked: Vec<PathBuf>,
    passphrase: Option<Zeroizing<Vec<u8>>>,
) -> Job {
    let title = format!("Opening {}", file_name(&path));
    Job::spawn(ctx, title, Basis::Indeterminate, move |_, _| {
        if let Some(pass) = &passphrase {
            for p in &locked {
                let text = std::fs::read_to_string(p).map(Zeroizing::new);
                if let Ok(sk) = text
                    .map_err(lode::Error::from)
                    .and_then(|t| lode::crypto::SecretKey::parse_file_with_passphrase(&t, Some(pass)))
                {
                    creds.push(Credential::Secret(sk));
                }
            }
        }
        // A passphrase was given for locked keys but unlocked none of them.
        // (No credentials at all is fine: the archive may not be encrypted.)
        if creds.is_empty() && !locked.is_empty() {
            return Outcome::WrongPassword;
        }
        open_now(path, &creds)
    })
    .waiting("Opening… (deriving keys and reading the index)")
}

fn open_now(path: PathBuf, creds: &[Credential]) -> Outcome {
    match Archive::open(&path, creds) {
        Ok(a) => match a.view(None) {
            Ok(view) => Outcome::Opened(Box::new(Opened {
                path,
                file_len: a.file_len(),
                archive: Some(Arc::new(a)),
                foreign: None,
                view,
                generation: None,
            })),
            Err(e) => err_outcome(e),
        },
        Err(e) => err_outcome(e),
    }
}

pub fn extract(
    ctx: &egui::Context,
    archive: Arc<Archive>,
    entries: Vec<Entry>,
    all: Vec<Entry>,
    dest: PathBuf,
    overwrite: Overwrite,
) -> Job {
    let title = format!("Extracting to {}", dest.display());
    Job::spawn(ctx, title, Basis::Written, move |progress, cancel| {
        progress.total_bytes.store(
            entries.iter().filter(|e| e.kind() == lode::catalog::Kind::File).map(|e| e.size).sum(),
            Ordering::Relaxed,
        );
        let opts = ExtractOptions {
            overwrite,
            xattrs: true,
            progress: Some(progress),
            cancel: Some(cancel),
            ..Default::default()
        };
        match lode::extract::extract(&archive, &entries, &all, &dest, &opts) {
            Ok(report) => Outcome::Extracted { dest, report },
            Err(e) => err_outcome(e),
        }
    })
}

pub fn verify(ctx: &egui::Context, archive: Arc<Archive>) -> Job {
    let title = format!("Verifying {}", file_name(archive.path()));
    Job::spawn(ctx, title, Basis::Read, move |progress, _| {
        progress.total_bytes.store(archive.file_len(), Ordering::Relaxed);
        let physical_note = match std::fs::File::open(archive.path()).map(|f| lode::recovery::check(&f, false)) {
            Ok(Ok(r)) if r.has_recovery && !r.clean() => Some(if r.fully_repairable() {
                format!(
                    "Recovery data found {} damaged part(s). All of it can be repaired.",
                    r.bad_data_shards + r.bad_parity_shards
                )
            } else {
                format!("{} region(s) are damaged beyond the recovery data.", r.unrecoverable_stripes)
            }),
            _ => None,
        };
        match lode::verify::verify(&archive, Some(&progress.bytes_read)) {
            Ok(rep) => Outcome::Verified { problems: rep.problems, physical_note, bytes: rep.bytes_verified },
            Err(e) => err_outcome(e),
        }
    })
}

pub fn repair(ctx: &egui::Context, path: PathBuf) -> Job {
    let title = format!("Repairing {}", file_name(&path));
    Job::spawn(ctx, title, Basis::Indeterminate, move |_, _| {
        let file = match std::fs::OpenOptions::new().read(true).write(true).open(&path) {
            Ok(f) => f,
            Err(e) => return Outcome::Failed(format!("{}: {e}", path.display())),
        };
        match lode::recovery::check(&file, true) {
            Ok(r) if !r.has_recovery => Outcome::Repaired {
                message: "This archive has no recovery data, so it cannot be repaired in place.".into(),
                ok: false,
            },
            Ok(r) if r.clean() => {
                Outcome::Repaired { message: "No damage found. The archive is healthy.".into(), ok: true }
            }
            Ok(r) if r.fully_repairable() => Outcome::Repaired {
                message: format!("Repaired {} damaged part(s). The archive is healthy again.", r.repaired_shards),
                ok: true,
            },
            Ok(r) => Outcome::Repaired {
                message: format!(
                    "Repaired what was possible, but {} region(s) had more damage than the recovery data covers. \
                     Use `lode salvage` to rescue the remaining files.",
                    r.unrecoverable_stripes
                ),
                ok: false,
            },
            Err(e) => err_outcome(e),
        }
    })
    .waiting("Checking every part of the archive…")
}

/// A change to an archive's key slots.
pub enum KeyOp {
    Add(lode::keyslots::NewSlot),
    Remove(usize),
    Passwd(usize, Zeroizing<Vec<u8>>),
}

/// Change the key slots of an open encrypted archive (with its data key, so
/// no password is asked again), then reopen it.
pub fn keys(ctx: &egui::Context, archive: &Archive, op: KeyOp) -> Job {
    let path = archive.path().to_path_buf();
    let creds = archive.credentials();
    let title = format!("Changing the keys of {}", file_name(&path));
    Job::spawn(ctx, title, Basis::Read, move |progress, cancel| {
        let opts = WriteOptions { progress: Some(progress), cancel: Some(cancel), ..Default::default() };
        let (r, message) = match op {
            KeyOp::Add(slot) => {
                (lode::keyslots::add(&path, &creds, &[slot], &opts), "Added: it now opens the archive too.")
            }
            // The app holds only the data key, so it cannot tell whether a
            // password remains that the user knows; the window asks first.
            KeyOp::Remove(i) => (
                lode::keyslots::remove(&path, &creds, i, &opts, true),
                "Removed. Copies of the archive made before still open with the removed password or key.",
            ),
            KeyOp::Passwd(i, pw) => (
                lode::keyslots::change_password(&path, &creds, Some(i), pw, None, &opts),
                "Password changed. Copies of the archive made before still open with the old one.",
            ),
        };
        if let Err(e) = r {
            return err_outcome(e);
        }
        match open_now(path, &creds) {
            Outcome::Opened(opened) => Outcome::Rewritten { opened, message: message.into() },
            other => other,
        }
    })
    .waiting("Reading the archive…")
}

/// Remove the versions `remove` (if any) and, with `compact`, rewrite the
/// archive without the data no version uses. The archive is reopened with the
/// same credentials afterwards.
pub fn maintain(ctx: &egui::Context, archive: &Archive, remove: Vec<u64>, compact: bool) -> Job {
    let path = archive.path().to_path_buf();
    let creds = archive.credentials();
    let title = match (remove.len(), compact) {
        (0, _) => format!("Compacting {}", file_name(&path)),
        (1, _) => format!("Removing a version of {}", file_name(&path)),
        (n, _) => format!("Removing {n} versions of {}", file_name(&path)),
    };
    Job::spawn(ctx, title, Basis::Read, move |progress, cancel| {
        let opts = WriteOptions { progress: Some(progress), cancel: Some(cancel), ..Default::default() };
        let mut message = String::new();
        if !remove.is_empty() {
            let r = lode::prune::Retention { remove, ..Default::default() };
            match lode::prune::prune(&path, &creds, &r, &opts, false) {
                Ok(s) => {
                    message = format!("Removed {} version(s); {} kept.", s.removed.len(), s.kept.len());
                    if !compact {
                        message.push_str(&format!(
                            " Their data stays in the file until you choose Compact (about {} to free).",
                            human(s.reclaimable_bytes)
                        ));
                    }
                }
                Err(e) => return err_outcome(e),
            }
        }
        if compact {
            match lode::prune::compact(&path, &creds, &opts) {
                Ok(s) => {
                    if !message.is_empty() {
                        message.push(' ');
                    }
                    message.push_str(&format!(
                        "Compacted from {} to {}; the new archive was checked before it replaced the old one.",
                        human(s.bytes_before),
                        human(s.bytes_after)
                    ));
                }
                Err(e) => return err_outcome(e),
            }
        }
        match open_now(path, &creds) {
            Outcome::Opened(opened) => Outcome::Rewritten { opened, message },
            other => other,
        }
    })
    .waiting("Reading the archive…")
}

fn foreign_view(entries: Vec<lode::foreign::ForeignEntry>) -> Vec<Entry> {
    use lode::catalog::{Kind, Timestamp};
    use lode::foreign::ForeignKind;
    entries
        .into_iter()
        .map(|f| {
            let t = Timestamp { sec: f.mtime, nsec: 0 };
            Entry {
                path: f.path,
                kind: Some(match f.kind {
                    ForeignKind::Dir => Kind::Dir,
                    ForeignKind::Symlink => Kind::Symlink,
                    ForeignKind::Hardlink => Kind::Hardlink,
                    _ => Kind::File,
                }),
                size: if f.kind == ForeignKind::File { f.size } else { 0 },
                mode: f.mode & 0o7777,
                mtime: t,
                atime: t,
                link_target: f.link_target,
                ..Default::default()
            }
        })
        .collect()
}

fn foreign_err(e: lode::Error) -> Outcome {
    match e {
        lode::Error::KeyRequired => Outcome::WrongPassword,
        lode::Error::NotAnArchive => Outcome::Failed("This file is not an archive Lode can open.".into()),
        lode::Error::Cancelled => Outcome::Cancelled,
        e => Outcome::Failed(e.to_string()),
    }
}

/// Open an archive in another format.
pub fn open_foreign(ctx: &egui::Context, path: PathBuf, pw: Option<Zeroizing<Vec<u8>>>) -> Job {
    let title = format!("Opening {}", file_name(&path));
    Job::spawn(ctx, title, Basis::Indeterminate, move |progress, _| {
        progress.set_stage(Stage::Unpacking, file_len(&path));
        let listing = match lode::foreign::list_with_progress(
            &path,
            pw.as_ref().map(|p| p.as_slice()),
            Some(&progress.stage_done),
        ) {
            Ok(l) => l,
            Err(lode::Error::KeyRequired) if pw.is_none() => return Outcome::NeedPassword(path),
            Err(e) => return foreign_err(e),
        };
        if listing.encrypted {
            match &pw {
                None => return Outcome::NeedPassword(path),
                Some(p) => match lode::foreign::check_passphrase(&path, p) {
                    Ok(true) => {}
                    Ok(false) => return Outcome::WrongPassword,
                    Err(e) => return foreign_err(e),
                },
            }
        }
        let file_len = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let format = pretty_format(&listing.format);
        Outcome::Opened(Box::new(Opened {
            path,
            archive: None,
            foreign: Some(ForeignInfo { format, encrypted: listing.encrypted, passphrase: pw }),
            view: foreign_view(listing.entries),
            generation: None,
            file_len,
        }))
    })
}

fn pretty_format(raw: &str) -> String {
    let l = raw.to_lowercase();
    let name = if l.contains("zip") {
        "ZIP"
    } else if l.contains("7-zip") || l.contains("7zip") {
        "7-Zip"
    } else if l.contains("rar") {
        "RAR"
    } else if l.contains("tar") || l.contains("ustar") || l.contains("gnu") || l.contains("pax") {
        "TAR"
    } else if l.contains("iso") {
        "ISO image"
    } else if l.contains("cpio") {
        "CPIO"
    } else if l.contains("cab") {
        "CAB"
    } else if l.contains("lha") || l.contains("lzh") {
        "LHA"
    } else if l.contains("ar") {
        "AR"
    } else if l.contains("raw") {
        "Compressed file"
    } else {
        raw
    };
    name.to_string()
}

/// Extract (all, or only `select`) from an archive in another format.
pub fn extract_foreign(
    ctx: &egui::Context,
    path: PathBuf,
    pw: Option<Zeroizing<Vec<u8>>>,
    select: Option<std::collections::HashSet<Vec<u8>>>,
    total: u64,
    dest: PathBuf,
    overwrite: Overwrite,
) -> Job {
    let title = format!("Extracting to {}", dest.display());
    Job::spawn(ctx, title, Basis::Written, move |progress, cancel| {
        progress.total_bytes.store(total, Ordering::Relaxed);
        if total == 0 {
            // Sizes unknown (a single .gz or .xz file): count the compressed bytes.
            progress.set_stage(Stage::Unpacking, file_len(&path));
        }
        let sel = |p: &[u8]| select.as_ref().is_none_or(|s| s.contains(p));
        let o = lode::foreign::ForeignExtract {
            passphrase: pw.as_ref().map(|p| p.as_slice()),
            overwrite,
            select: Some(&sel),
            progress: Some(&progress.bytes_written),
            input_progress: Some(&progress.stage_done),
            cancel: Some(&cancel),
        };
        match lode::foreign::extract(&path, &dest, &o) {
            Ok(report) => Outcome::Extracted { dest, report },
            Err(lode::Error::AlreadyExists(p)) => {
                Outcome::Exists { message: format!("{} already exists", p.display()) }
            }
            Err(e) => foreign_err(e),
        }
    })
}

/// Read every file of an archive in another format so its checksums are tested.
pub fn test_foreign(ctx: &egui::Context, path: PathBuf, pw: Option<Zeroizing<Vec<u8>>>, total: u64) -> Job {
    let title = format!("Testing {}", file_name(&path));
    Job::spawn(ctx, title, Basis::Read, move |progress, _| {
        progress.total_bytes.store(total, Ordering::Relaxed);
        if total == 0 {
            progress.set_stage(Stage::Unpacking, file_len(&path));
        }
        let pw = pw.as_ref().map(|p| p.as_slice());
        match lode::foreign::test(&path, pw, Some(&progress.bytes_read), Some(&progress.stage_done)) {
            Ok(bytes) => Outcome::Verified { problems: Vec::new(), physical_note: None, bytes },
            Err(lode::Error::Corrupt(msg)) => Outcome::Verified { problems: vec![msg], physical_note: None, bytes: 0 },
            Err(e) => foreign_err(e),
        }
    })
}

/// Convert an archive in another format to `.lode`, next to the original.
/// Files are extracted to a private staging folder, archived, verified, and
/// the staging folder is removed again. A password-protected original gives
/// a password-protected `.lode` with the same password.
pub fn convert(ctx: &egui::Context, path: PathBuf, pw: Option<Zeroizing<Vec<u8>>>, recovery_ppm: u32) -> Job {
    let title = format!("Converting {} to .lode", file_name(&path));
    Job::spawn(ctx, title, Basis::Read, move |progress, cancel| {
        let dir = path.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
        let stem = file_name(&path);
        let stem = stem
            .trim_end_matches(".gz")
            .trim_end_matches(".xz")
            .trim_end_matches(".bz2")
            .trim_end_matches(".zst")
            .to_string();
        let stem = match stem.rsplit_once('.') {
            Some((s, _)) if !s.is_empty() => s.to_string(),
            _ => stem,
        };
        let output = free_path(&dir, &stem, ".lode");
        let staging = match lode::tmp::TempDir::new_in(&dir, ".lode-convert-") {
            Ok(t) => t,
            Err(e) => return Outcome::Failed(format!("Cannot write in {}: {e}", dir.display())),
        };
        progress.set_stage(Stage::Unpacking, file_len(&path));
        let o = lode::foreign::ForeignExtract {
            passphrase: pw.as_ref().map(|p| p.as_slice()),
            input_progress: Some(&progress.stage_done),
            cancel: Some(&cancel),
            ..Default::default()
        };
        if let Err(e) = lode::foreign::extract(&path, staging.path(), &o) {
            return foreign_err(e);
        }
        let inputs: Vec<PathBuf> = match std::fs::read_dir(staging.path()) {
            Ok(rd) => rd.flatten().map(|e| e.path()).collect(),
            Err(e) => return Outcome::Failed(e.to_string()),
        };
        if inputs.is_empty() {
            return Outcome::Failed("The archive is empty.".into());
        }
        let mut opts = WriteOptions {
            recovery_ppm,
            progress: Some(Arc::clone(&progress)),
            cancel: Some(cancel),
            ..Default::default()
        };
        if let Some(p) = &pw {
            opts.passwords.push(p.clone());
        }
        let mut summary =
            match lode::writer::create(Output::Path { path: output.clone(), overwrite: false }, None, &inputs, &opts) {
                Ok(s) => s,
                Err(e) => return err_outcome(e),
            };
        // The data key reads it back even when only an SSH public key was given.
        let creds: Vec<Credential> = summary.data_key.take().map(Credential::DataKey).into_iter().collect();
        match check_new(&output, &creds, &progress) {
            Ok(rep) if rep.ok() => Outcome::Created { path: output, summary },
            Ok(rep) => Outcome::Failed(format!("The new archive failed its check: {}", rep.problems.join("; "))),
            Err(e) => Outcome::Failed(format!("The new archive could not be read back: {e}")),
        }
        // `staging` is removed when it goes out of scope.
    })
}

fn file_len(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

pub fn file_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.display().to_string())
}

/// A free output path next to the inputs: `name.lode`, `name (2).lode`, ...
pub fn suggest_output(inputs: &[PathBuf]) -> PathBuf {
    let first = inputs.first().cloned().unwrap_or_else(|| PathBuf::from("archive"));
    let abs = std::fs::canonicalize(&first).unwrap_or(first);
    let dir = abs.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
    let base = if inputs.len() == 1 {
        let n = abs.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "archive".into());
        // Drop a single extension of files ("report.pdf" -> "report").
        if abs.is_file() {
            match n.rsplit_once('.') {
                Some((stem, _)) if !stem.is_empty() => stem.to_string(),
                _ => n,
            }
        } else {
            n
        }
    } else {
        dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "archive".into())
    };
    free_path(&dir, &base, ".lode")
}

pub fn free_path(dir: &Path, base: &str, ext: &str) -> PathBuf {
    let mut p = dir.join(format!("{base}{ext}"));
    let mut n = 2;
    while p.symlink_metadata().is_ok() {
        p = dir.join(format!("{base} ({n}){ext}"));
        n += 1;
    }
    p
}

/// Where "Extract here" puts things: directly next to the archive if it has
/// a single top-level item, otherwise into a folder named after the archive.
pub fn extract_here_dest(archive: &Path, view: &[Entry]) -> PathBuf {
    let dir = archive.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
    let tops: std::collections::BTreeSet<&[u8]> =
        view.iter().map(|e| e.path.split(|&b| b == b'/').next().unwrap_or(&e.path)).collect();
    if tops.len() == 1 {
        let top = std::ffi::OsStr::new(std::str::from_utf8(tops.iter().next().unwrap()).unwrap_or(""));
        if !top.is_empty() && dir.join(top).symlink_metadata().is_err() {
            return dir;
        }
    }
    let stem = archive.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "extracted".into());
    free_path(&dir, &stem, "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_names() {
        let d = tempfile_dir();
        std::fs::write(d.join("report.pdf"), b"x").unwrap();
        std::fs::create_dir(d.join("photos")).unwrap();
        assert_eq!(suggest_output(&[d.join("report.pdf")]), d.join("report.lode"));
        assert_eq!(suggest_output(&[d.join("photos")]), d.join("photos.lode"));
        std::fs::write(d.join("photos.lode"), b"x").unwrap();
        assert_eq!(suggest_output(&[d.join("photos")]), d.join("photos (2).lode"));
        let parent = d.file_name().unwrap().to_string_lossy().into_owned();
        assert_eq!(suggest_output(&[d.join("report.pdf"), d.join("photos")]), d.join(format!("{parent}.lode")));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Run a job to completion.
    fn finish(job: Job) -> Outcome {
        loop {
            if let Some(o) = job.poll() {
                return o;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    fn corpus(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../lode-core/tests/corpus").join(name)
    }

    #[test]
    fn opening_archives() {
        let ctx = egui::Context::default();
        let opened = |o: Outcome| matches!(o, Outcome::Opened(ref a) if !a.view.is_empty());
        // Not encrypted: opens with no credentials at all.
        assert!(opened(finish(open(&ctx, corpus("balanced.lode"), Vec::new()))));
        // Encrypted (password, or either of two SSH keys).
        let ssh = corpus("ssh.lode");
        let pw = |p: &[u8]| Credential::Password(Zeroizing::new(p.to_vec()));
        assert!(opened(finish(open(&ctx, ssh.clone(), vec![pw(b"lode corpus password")]))));
        assert!(matches!(finish(open(&ctx, ssh.clone(), vec![pw(b"wrong")])), Outcome::WrongPassword));
        // (The app asks for a password before it gets here; without one it is an error.)
        assert!(matches!(finish(open(&ctx, ssh.clone(), Vec::new())), Outcome::Failed(m) if m.contains("password")));
        // A passphrase-protected SSH key: unlocked in the job.
        let locked = vec![corpus("keys/ssh_locked")];
        let pass = |p: &[u8]| Some(Zeroizing::new(p.to_vec()));
        let job = open_with_ssh(&ctx, ssh.clone(), Vec::new(), locked.clone(), pass(b"lode corpus passphrase"));
        assert!(opened(finish(job)));
        let job = open_with_ssh(&ctx, ssh, Vec::new(), locked, pass(b"wrong passphrase"));
        assert!(matches!(finish(job), Outcome::WrongPassword));
    }

    fn tempfile_dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!("lode-gui-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }
}
