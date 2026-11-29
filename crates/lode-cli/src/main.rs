//! `lode` — command-line interface.

#[cfg(feature = "mount")]
mod mount;
mod ui;

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use zeroize::Zeroizing;

use lode::catalog::{Entry, Kind};
use lode::codec::{CodecSettings, Mode};
use lode::crypto::{Credential, KdfParams, PublicKey, SecretKey};
use lode::extract::{ExtractOptions, Overwrite};
use lode::reader::Archive;
use lode::scan::{Glob, ScanOptions};
use lode::writer::{Output, Progress, WriteOptions};

use ui::{human, parse_size, Meter};

#[derive(Parser)]
#[command(
    name = "lode",
    version,
    about = "Deduplicating, self-healing, encrypted archives for Linux",
    long_about = "Lode creates archives that deduplicate data, pick the best compressor for \
each kind of content, encrypt everything (file names included), and carry Reed-Solomon \
recovery data so damaged archives can be repaired.",
    after_help = "Examples:\n  lode c photos.lode ~/Pictures\n  lode x photos.lode -C restore/\n  \
lode c -e --smallest secret.lode notes/\n  lode a --snapshot backup.lode ~/   (incremental backup)\n  \
lode t backup.lode                (verify everything)"
)]
struct Cli {
    /// Suppress progress output.
    #[arg(short, long, global = true)]
    quiet: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new archive.
    #[command(visible_alias = "c")]
    Create(CreateArgs),
    /// Extract files from an archive (.lode, or zip, 7z, rar, tar.*, iso, ... via libarchive).
    #[command(visible_alias = "x")]
    Extract(ExtractArgs),
    /// List archive contents (.lode or other formats).
    #[command(visible_aliases = ["l", "ls"])]
    List(ListArgs),
    /// Add files to an archive as a new generation (with deduplication).
    #[command(visible_alias = "a")]
    Append(AppendArgs),
    /// Show archive information and statistics.
    #[command(visible_alias = "i")]
    Info(InfoArgs),
    /// Verify archive integrity (recovery data, checksums, decryption, content).
    #[command(visible_aliases = ["t", "test"])]
    Verify(VerifyArgs),
    /// Repair damage in place using the recovery data.
    Repair(RepairArgs),
    /// Recover whatever survives from a badly damaged archive.
    Salvage(SalvageArgs),
    /// Add or replace recovery data.
    Protect(ProtectArgs),
    /// Write a file from the archive to standard output.
    Cat(CatArgs),
    /// Mount an archive read-only (FUSE) to browse it without extracting.
    #[cfg(feature = "mount")]
    Mount(MountArgs),
    /// Generate a key pair for public-key encryption.
    Keygen(KeygenArgs),
}

#[derive(Copy, Clone, ValueEnum)]
enum ModeArg {
    Fast,
    Balanced,
    Smallest,
}

#[derive(Args, Clone)]
struct KeyArgs {
    /// Read the password from the first line of FILE instead of prompting.
    #[arg(long, value_name = "FILE")]
    password_file: Option<PathBuf>,
    /// Secret key file for archives encrypted to a public key: a Lode key
    /// file or an OpenSSH ed25519 private key. Without it, the ed25519 keys
    /// in ~/.ssh are tried.
    #[arg(short = 'i', long, value_name = "FILE")]
    identity: Vec<PathBuf>,
}

#[derive(Args, Clone)]
struct WriteArgs {
    /// Compression mode.
    #[arg(short, long, value_enum, default_value = "balanced")]
    mode: ModeArg,
    /// Shortcut for --mode fast.
    #[arg(long, conflicts_with_all = ["mode", "smallest"])]
    fast: bool,
    /// Shortcut for --mode smallest (slow; context mixing on text).
    #[arg(long, conflicts_with = "mode")]
    smallest: bool,
    /// Explicit zstd level 1-22 (overrides the mode's level).
    #[arg(long, value_parser = clap::value_parser!(i32).range(1..=22))]
    level: Option<i32>,
    /// Recovery data in percent of the archive size (0 disables).
    #[arg(short, long, default_value = "3", value_name = "PCT")]
    recovery: f64,
    /// Exclude files matching GLOB (repeatable; `*.o`, `target/`, `src/**/gen`).
    #[arg(short = 'x', long, value_name = "GLOB")]
    exclude: Vec<String>,
    /// Stay on the file system of each input.
    #[arg(long)]
    one_file_system: bool,
    /// Do not store extended attributes, ACLs or SELinux labels.
    #[arg(long)]
    no_xattrs: bool,
    /// Worker threads (default: all CPUs).
    #[arg(short = 'T', long, default_value = "0")]
    threads: usize,
    /// Memory budget for compression, e.g. 2G.
    #[arg(long, default_value = "2G", value_parser = parse_size)]
    memory: u64,
    /// Average chunk size for deduplication (power of two), e.g. 256K.
    #[arg(long, default_value = "256K", value_parser = parse_size)]
    chunk_size: u64,
    /// Solid block size, e.g. 16M (default depends on mode).
    #[arg(long, value_parser = parse_size)]
    block_size: Option<u64>,
    /// A free-form label stored with this generation.
    #[arg(long, default_value = "")]
    label: String,
}

#[derive(Args)]
struct CreateArgs {
    /// Archive to create ("-" writes to standard output).
    archive: PathBuf,
    /// Files and directories to add.
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    #[command(flatten)]
    write: WriteArgs,
    /// Encrypt with a password (prompted, or from --password-file).
    #[arg(short, long)]
    encrypt: bool,
    /// Read the password from the first line of FILE.
    #[arg(long, value_name = "FILE")]
    password_file: Option<PathBuf>,
    /// Encrypt to this public key: a lodepk1… key, an "ssh-ed25519 AAAA…"
    /// key, or a file holding them such as ~/.ssh/id_ed25519.pub
    /// (repeatable). Combines with --encrypt: any one of them opens it.
    #[arg(short = 'R', long, value_name = "PUBKEY")]
    recipient: Vec<String>,
    /// Argon2id memory cost in MiB.
    #[arg(long, default_value = "256", value_name = "MIB")]
    kdf_memory: u32,
    /// Overwrite the archive if it exists.
    #[arg(short, long)]
    force: bool,
}

#[derive(Args)]
struct AppendArgs {
    archive: PathBuf,
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Make the new generation a complete snapshot (backup mode): the latest
    /// view shows only what is in PATHS now; older generations keep the rest.
    #[arg(short, long)]
    snapshot: bool,
    /// Re-read every file even when size, times and inode are unchanged.
    #[arg(long)]
    rehash: bool,
    #[command(flatten)]
    write: WriteArgs,
    #[command(flatten)]
    keys: KeyArgs,
}

#[derive(Args)]
struct ExtractArgs {
    archive: PathBuf,
    /// Only extract these paths (directories include their contents) or globs.
    patterns: Vec<String>,
    /// Destination directory.
    #[arg(short = 'C', long, default_value = ".")]
    dest: PathBuf,
    /// Replace existing files.
    #[arg(long, conflicts_with = "skip_existing")]
    overwrite: bool,
    /// Keep existing files and skip them.
    #[arg(long)]
    skip_existing: bool,
    /// Extract the state as of this generation.
    #[arg(short, long)]
    generation: Option<u64>,
    /// Restore owners even when not root (default only as root).
    #[arg(long, conflicts_with = "no_same_owner")]
    same_owner: bool,
    /// Never restore owners.
    #[arg(long)]
    no_same_owner: bool,
    /// Do not restore extended attributes.
    #[arg(long)]
    no_xattrs: bool,
    #[arg(short = 'T', long, default_value = "0")]
    threads: usize,
    #[command(flatten)]
    keys: KeyArgs,
}

#[derive(Args)]
struct ListArgs {
    archive: PathBuf,
    patterns: Vec<String>,
    /// Long format (permissions, owner, size, date).
    #[arg(short, long)]
    long: bool,
    #[arg(short, long)]
    generation: Option<u64>,
    #[command(flatten)]
    keys: KeyArgs,
}

#[derive(Args)]
struct InfoArgs {
    archive: PathBuf,
    #[command(flatten)]
    keys: KeyArgs,
}

#[derive(Args)]
struct VerifyArgs {
    archive: PathBuf,
    /// Only check the recovery data and checksums (no key needed, fast).
    #[arg(long)]
    physical: bool,
    #[command(flatten)]
    keys: KeyArgs,
}

#[derive(Args)]
struct RepairArgs {
    archive: PathBuf,
}

#[derive(Args)]
struct SalvageArgs {
    archive: PathBuf,
    #[arg(short = 'C', long)]
    dest: PathBuf,
    #[arg(short, long)]
    generation: Option<u64>,
    #[command(flatten)]
    keys: KeyArgs,
}

#[derive(Args)]
struct ProtectArgs {
    archive: PathBuf,
    #[arg(short, long, default_value = "3", value_name = "PCT")]
    recovery: f64,
}

#[derive(Args)]
struct CatArgs {
    archive: PathBuf,
    path: String,
    #[arg(short, long)]
    generation: Option<u64>,
    #[command(flatten)]
    keys: KeyArgs,
}

#[cfg(feature = "mount")]
#[derive(Args)]
struct MountArgs {
    archive: PathBuf,
    /// Empty directory to mount on.
    mountpoint: PathBuf,
    #[arg(short, long)]
    generation: Option<u64>,
    #[command(flatten)]
    keys: KeyArgs,
}

#[derive(Args)]
struct KeygenArgs {
    /// Write the secret key to FILE (mode 0600) instead of standard output.
    #[arg(short, long)]
    output: Option<PathBuf>,
}

// ---------------------------------------------------------------------------

static CANCEL: AtomicBool = AtomicBool::new(false);

extern "C" fn on_sigint(_: libc::c_int) {
    if CANCEL.swap(true, Ordering::SeqCst) {
        // Second Ctrl-C: leave immediately.
        // SAFETY: _exit is async-signal-safe.
        unsafe { libc::_exit(130) };
    }
}

fn install_signal_handler() -> Arc<AtomicBool> {
    // SAFETY: the handler only touches an atomic and calls _exit.
    unsafe {
        libc::signal(libc::SIGINT, on_sigint as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_sigint as *const () as libc::sighandler_t);
    }
    let flag = Arc::new(AtomicBool::new(false));
    let f = Arc::clone(&flag);
    std::thread::spawn(move || loop {
        if CANCEL.load(Ordering::SeqCst) {
            f.store(true, Ordering::SeqCst);
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    });
    flag
}

fn read_password_file(p: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let s = Zeroizing::new(std::fs::read(p).with_context(|| format!("reading {}", p.display()))?);
    let line = s.split(|&b| b == b'\n').next().unwrap_or(&[]);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.is_empty() {
        bail!("{}: password file is empty", p.display());
    }
    Ok(Zeroizing::new(line.to_vec()))
}

fn prompt_password(prompt: &str) -> Result<Zeroizing<Vec<u8>>> {
    let pw = Zeroizing::new(rpassword::prompt_password(prompt).context("reading password")?);
    Ok(Zeroizing::new(pw.as_bytes().to_vec()))
}

fn new_password(file: &Option<PathBuf>) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(f) = file {
        return read_password_file(f);
    }
    loop {
        let a = prompt_password("New password: ")?;
        if a.is_empty() {
            eprintln!("Password must not be empty.");
            continue;
        }
        if a.len() < 8 {
            eprintln!("warning: short passwords are easy to guess");
        }
        let b = prompt_password("Repeat password: ")?;
        if a == b {
            return Ok(a);
        }
        eprintln!("Passwords do not match, try again.");
    }
}

/// Read a secret key file, asking for the passphrase of a protected SSH key.
fn load_identity(path: &Path) -> Result<SecretKey> {
    let text = Zeroizing::new(std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?);
    match SecretKey::parse_file(&text) {
        Err(lode::Error::KeyLocked) => {
            let pass = prompt_password(&format!("Passphrase for {}: ", path.display()))?;
            SecretKey::parse_file_with_passphrase(&text, Some(&pass)).map_err(|e| match e {
                lode::Error::WrongKey => anyhow::anyhow!("wrong passphrase for {}", path.display()),
                e => e.into(),
            })
        }
        r => r.with_context(|| format!("reading {}", path.display())),
    }
}

/// Public keys from a -R value: the key itself, or a file holding keys.
fn recipients(arg: &str) -> Result<Vec<PublicKey>> {
    let path = Path::new(arg);
    if !arg.starts_with("lodepk1") && !lode::ssh::looks_like_public(arg) && path.is_file() {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {arg}"))?;
        let keys = text
            .lines()
            .enumerate()
            .map(|(n, l)| (n + 1, l.trim()))
            .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
            .map(|(n, l)| PublicKey::parse(l).with_context(|| format!("{arg}, line {n}")))
            .collect::<Result<Vec<_>>>()?;
        if keys.is_empty() {
            bail!("{arg}: no public key in file");
        }
        return Ok(keys);
    }
    Ok(vec![PublicKey::parse(arg).with_context(|| format!("recipient {arg}"))?])
}

/// The user's ed25519 SSH keys that open an archive with these slots.
fn ssh_credentials(header: &lode::format::Header, ask: bool) -> Result<Vec<Credential>> {
    let Some(home) = std::env::var_os("HOME") else { return Ok(Vec::new()) };
    for id in lode::ssh::find_identities(&Path::new(&home).join(".ssh")) {
        let sk = if id.encrypted {
            if !ask {
                continue;
            }
            match load_identity(&id.path) {
                Ok(sk) => sk,
                Err(e) => {
                    eprintln!("warning: {e:#}");
                    continue;
                }
            }
        } else {
            match id.load(None) {
                Ok(sk) => sk,
                Err(_) => continue,
            }
        };
        let cred = [Credential::Secret(sk)];
        if lode::crypto::unlock(&header.slots, &cred, &header.archive_id).is_ok() {
            return Ok(cred.into());
        }
    }
    Ok(Vec::new())
}

/// Build credentials for an archive, prompting only if it is encrypted.
fn credentials(archive: &Path, keys: &KeyArgs) -> Result<Vec<Credential>> {
    let header = lode::reader::probe(archive).with_context(|| format!("opening {}", archive.display()))?;
    let mut creds = Vec::new();
    for id in &keys.identity {
        creds.push(Credential::Secret(load_identity(id)?));
    }
    if !header.encrypted() {
        return Ok(creds);
    }
    if let Some(f) = &keys.password_file {
        creds.push(Credential::Password(read_password_file(f)?));
    } else if creds.is_empty() {
        let has_password_slot = header.slots.iter().any(|s| s.kind_name() == "password");
        let has_key_slot = header.slots.iter().any(|s| s.kind_name() != "password");
        if has_key_slot {
            // An unprotected key in ~/.ssh opens it without a prompt; ask for
            // SSH passphrases only when there is no password to ask for.
            creds = ssh_credentials(&header, !has_password_slot)?;
            if !creds.is_empty() {
                return Ok(creds);
            }
        }
        if !has_password_slot {
            bail!("none of your SSH keys opens this archive: pass the secret key with -i FILE");
        }
        creds.push(Credential::Password(prompt_password(&format!("Password for {}: ", archive.display()))?));
    }
    Ok(creds)
}

fn open(archive: &Path, keys: &KeyArgs) -> Result<Archive> {
    let creds = credentials(archive, keys)?;
    let a = Archive::open(archive, &creds).with_context(|| format!("opening {}", archive.display()))?;
    for n in &a.notes {
        eprintln!("note: {n}");
    }
    Ok(a)
}

fn write_options(w: &WriteArgs, quiet: bool, cancel: Arc<AtomicBool>) -> Result<(WriteOptions, Arc<Progress>)> {
    let mode = if w.fast {
        Mode::Fast
    } else if w.smallest {
        Mode::Smallest
    } else {
        match w.mode {
            ModeArg::Fast => Mode::Fast,
            ModeArg::Balanced => Mode::Balanced,
            ModeArg::Smallest => Mode::Smallest,
        }
    };
    if !(0.0..=50.0).contains(&w.recovery) {
        bail!("--recovery must be between 0 and 50 percent");
    }
    let progress = Arc::new(Progress::default());
    let _ = quiet;
    let opts = WriteOptions {
        codec: CodecSettings { mode, zstd_level: w.level },
        threads: w.threads,
        memory_limit: usize::try_from(w.memory).unwrap_or(usize::MAX),
        chunk: lode::chunker::ChunkParams::with_avg(w.chunk_size as usize)?,
        block_size: w.block_size.unwrap_or(0) as usize,
        recovery_ppm: (w.recovery * 10_000.0).round() as u32,
        scan: ScanOptions {
            one_file_system: w.one_file_system,
            xattrs: !w.no_xattrs,
            excludes: w.exclude.iter().map(|g| Glob::new(g)).collect(),
        },
        label: w.label.clone(),
        progress: Some(Arc::clone(&progress)),
        cancel: Some(cancel),
        ..Default::default()
    };
    Ok((opts, progress))
}

fn print_summary(s: &lode::writer::Summary, quiet: bool, verb: &str) {
    for w in &s.warnings {
        eprintln!("warning: {w}");
    }
    if quiet {
        return;
    }
    let ratio = if s.archive_bytes > 0 { s.input_bytes as f64 / s.archive_bytes as f64 } else { 0.0 };
    eprintln!(
        "{verb} {} files, {} dirs{}: {} → {} ({ratio:.2}:1)",
        s.files,
        s.dirs,
        if s.others > 0 { format!(", {} other", s.others) } else { String::new() },
        human(s.input_bytes),
        human(s.archive_bytes)
    );
    if s.dedup_bytes > 0 || s.unchanged_bytes > 0 {
        eprintln!(
            "  deduplicated {} · unchanged {} · new {}",
            human(s.dedup_bytes),
            human(s.unchanged_bytes),
            human(s.new_bytes)
        );
    }
    if s.recovery_bytes > 0 {
        eprintln!("  recovery data {}", human(s.recovery_bytes));
    }
}

fn select<'a>(entries: &'a [Entry], patterns: &[String]) -> Vec<&'a Entry> {
    if patterns.is_empty() {
        return entries.iter().collect();
    }
    let globs: Vec<(Vec<u8>, Glob)> =
        patterns.iter().map(|p| (p.trim_end_matches('/').as_bytes().to_vec(), Glob::new(p))).collect();
    entries
        .iter()
        .filter(|e| {
            globs.iter().any(|(prefix, g)| {
                e.path == *prefix
                    || (e.path.starts_with(prefix) && e.path.get(prefix.len()) == Some(&b'/'))
                    || g.matches(&e.path)
            })
        })
        .collect()
}

fn cmd_create(a: CreateArgs, quiet: bool, cancel: Arc<AtomicBool>) -> Result<()> {
    let (mut opts, progress) = write_options(&a.write, quiet, cancel)?;
    if a.encrypt || a.password_file.is_some() {
        opts.passwords.push(new_password(&a.password_file)?);
    }
    for r in &a.recipient {
        opts.recipients.extend(recipients(r)?);
    }
    opts.kdf = KdfParams { m_kib: a.kdf_memory.saturating_mul(1024), ..KdfParams::default() };
    let to_stdout = a.archive.as_os_str() == "-";
    if to_stdout && io::stdout().is_terminal() {
        bail!("refusing to write an archive to a terminal");
    }
    let meter = (!quiet && io::stderr().is_terminal()).then(|| Meter::start(Arc::clone(&progress), "Archiving"));
    let result = if to_stdout {
        opts.recovery_ppm = 0;
        lode::writer::create(Output::Writer, Some(Box::new(io::stdout())), &a.paths, &opts)
    } else {
        lode::writer::create(Output::Path { path: a.archive.clone(), overwrite: a.force }, None, &a.paths, &opts)
    };
    if let Some(m) = meter {
        m.stop();
    }
    let s = result?;
    print_summary(&s, quiet, "Archived");
    Ok(())
}

fn cmd_append(a: AppendArgs, quiet: bool, cancel: Arc<AtomicBool>) -> Result<()> {
    let creds = credentials(&a.archive, &a.keys)?;
    let (mut opts, progress) = write_options(&a.write, quiet, cancel)?;
    opts.rehash = a.rehash;
    let meter = (!quiet && io::stderr().is_terminal()).then(|| Meter::start(Arc::clone(&progress), "Adding"));
    let result = lode::writer::append(&a.archive, &a.paths, &opts, &creds, a.snapshot);
    if let Some(m) = meter {
        m.stop();
    }
    let s = result?;
    print_summary(&s, quiet, &format!("Generation {}:", s.generation));
    Ok(())
}

/// True if `path` is not a Lode archive but libarchive can read it.
fn is_foreign(path: &Path) -> bool {
    matches!(lode::reader::probe(path), Err(lode::Error::NotAnArchive)) && lode::foreign::available()
}

fn matches_patterns(path: &[u8], patterns: &[String]) -> bool {
    patterns.is_empty()
        || patterns.iter().any(|p| {
            let prefix = p.trim_end_matches('/').as_bytes();
            path == prefix
                || (path.starts_with(prefix) && path.get(prefix.len()) == Some(&b'/'))
                || Glob::new(p).matches(path)
        })
}

/// Run `f` with no password first, then ask for one if the archive needs it.
fn with_foreign_password<T>(keys: &KeyArgs, f: impl Fn(Option<&[u8]>) -> lode::Result<T>) -> Result<T> {
    let pw = match &keys.password_file {
        Some(file) => Some(read_password_file(file)?),
        None => None,
    };
    match f(pw.as_ref().map(|p| p.as_slice())) {
        Err(lode::Error::KeyRequired) if pw.is_none() => {
            let pw = prompt_password("Password: ")?;
            Ok(f(Some(&pw))?)
        }
        r => Ok(r?),
    }
}

fn cmd_extract_foreign(a: ExtractArgs, quiet: bool, cancel: Arc<AtomicBool>) -> Result<()> {
    let overwrite = if a.overwrite {
        Overwrite::Replace
    } else if a.skip_existing {
        Overwrite::Skip
    } else {
        Overwrite::Never
    };
    let select = |p: &[u8]| matches_patterns(p, &a.patterns);
    let r = with_foreign_password(&a.keys, |pw| {
        let o = lode::foreign::ForeignExtract {
            passphrase: pw,
            overwrite,
            select: Some(&select),
            progress: None,
            cancel: Some(&cancel),
        };
        lode::foreign::extract(&a.archive, &a.dest, &o)
    })?;
    for w in &r.warnings {
        eprintln!("warning: {w}");
    }
    if !quiet {
        eprintln!("Extracted {} files, {} dirs, {} links ({})", r.files, r.dirs, r.links, human(r.bytes));
    }
    Ok(())
}

fn cmd_list_foreign(a: ListArgs) -> Result<()> {
    let l = with_foreign_password(&a.keys, |pw| lode::foreign::list(&a.archive, pw))?;
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut entries: Vec<_> = l.entries.iter().filter(|e| matches_patterns(&e.path, &a.patterns)).collect();
    entries.sort_by(|x, y| x.path.cmp(&y.path));
    for e in entries {
        let kind = match e.kind {
            lode::foreign::ForeignKind::Dir => Kind::Dir,
            lode::foreign::ForeignKind::Symlink => Kind::Symlink,
            lode::foreign::ForeignKind::Hardlink => Kind::Hardlink,
            _ => Kind::File,
        };
        let mut line = String::new();
        if a.long {
            line.push_str(&format!(
                "{} {:>12} {} ",
                ui::mode_string(kind, e.mode & 0o7777),
                e.size,
                ui::local_time(e.mtime)
            ));
        }
        line.push_str(&ui::escape(&e.path));
        if kind == Kind::Dir {
            line.push('/');
        }
        if a.long && kind == Kind::Symlink {
            line.push_str(" -> ");
            line.push_str(&ui::escape(&e.link_target));
        }
        if writeln!(out, "{line}").is_err() {
            return Ok(()); // closed pipe
        }
    }
    let _ = out.flush();
    Ok(())
}

fn cmd_extract(a: ExtractArgs, quiet: bool, cancel: Arc<AtomicBool>) -> Result<()> {
    if is_foreign(&a.archive) {
        return cmd_extract_foreign(a, quiet, cancel);
    }
    let archive = Arc::new(open(&a.archive, &a.keys)?);
    let all = archive.view(a.generation)?;
    let selected: Vec<Entry> = select(&all, &a.patterns).into_iter().cloned().collect();
    if selected.is_empty() && !a.patterns.is_empty() {
        bail!("nothing in the archive matches {}", a.patterns.join(" "));
    }
    let progress = Arc::new(Progress::default());
    progress.total_files.store(selected.len() as u64, Ordering::Relaxed);
    progress
        .total_bytes
        .store(selected.iter().filter(|e| e.kind() == Kind::File).map(|e| e.size).sum(), Ordering::Relaxed);
    let opts = ExtractOptions {
        overwrite: if a.overwrite {
            Overwrite::Replace
        } else if a.skip_existing {
            Overwrite::Skip
        } else {
            Overwrite::Never
        },
        same_owner: if a.same_owner {
            Some(true)
        } else if a.no_same_owner {
            Some(false)
        } else {
            None
        },
        xattrs: !a.no_xattrs,
        threads: a.threads,
        keep_going: false,
        progress: Some(Arc::clone(&progress)),
        cancel: Some(cancel),
    };
    let meter =
        (!quiet && io::stderr().is_terminal()).then(|| Meter::start_extract(Arc::clone(&progress), "Extracting"));
    let r = lode::extract::extract(&archive, &selected, &all, &a.dest, &opts);
    if let Some(m) = meter {
        m.stop();
    }
    let r = r?;
    for w in &r.warnings {
        eprintln!("warning: {w}");
    }
    if !quiet {
        eprintln!(
            "Extracted {} files, {} dirs, {} links ({}){}",
            r.files,
            r.dirs,
            r.links,
            human(r.bytes),
            if r.skipped > 0 { format!(", skipped {} existing", r.skipped) } else { String::new() }
        );
    }
    Ok(())
}

fn cmd_list(a: ListArgs) -> Result<()> {
    if is_foreign(&a.archive) {
        return cmd_list_foreign(a);
    }
    let archive = open(&a.archive, &a.keys)?;
    let all = archive.view(a.generation)?;
    let mut sel = select(&all, &a.patterns);
    sel.sort_by(|x, y| x.path.cmp(&y.path));
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for e in sel {
        let mut line = Vec::new();
        if a.long {
            let size = match e.kind() {
                Kind::File => e.size.to_string(),
                Kind::CharDevice | Kind::BlockDevice => format!("{},{}", libc::major(e.rdev), libc::minor(e.rdev)),
                _ => "0".into(),
            };
            let user =
                if e.user.is_empty() { e.uid.to_string() } else { String::from_utf8_lossy(&e.user).into_owned() };
            let group =
                if e.group.is_empty() { e.gid.to_string() } else { String::from_utf8_lossy(&e.group).into_owned() };
            line.extend_from_slice(
                format!(
                    "{} {:>8} {:>8} {:>12} {} ",
                    ui::mode_string(e.kind(), e.mode),
                    user,
                    group,
                    size,
                    ui::local_time(e.mtime.sec)
                )
                .as_bytes(),
            );
        }
        line.extend_from_slice(ui::escape(&e.path).as_bytes());
        if e.kind() == Kind::Dir {
            line.push(b'/');
        }
        if a.long {
            match e.kind() {
                Kind::Symlink => {
                    line.extend_from_slice(b" -> ");
                    line.extend_from_slice(ui::escape(&e.link_target).as_bytes());
                }
                Kind::Hardlink => {
                    line.extend_from_slice(b" link to ");
                    line.extend_from_slice(ui::escape(&e.link_target).as_bytes());
                }
                _ => {}
            }
        }
        line.push(b'\n');
        if let Err(e) = out.write_all(&line) {
            if e.kind() == io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(e.into());
        }
    }
    match out.flush() {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(()),
    }
}

fn cmd_info(a: InfoArgs) -> Result<()> {
    let archive = open(&a.archive, &a.keys)?;
    let h = archive.header();
    let st = archive.stats();
    let idx = archive.index();
    let view = archive.view(None)?;
    let (mut files, mut dirs, mut links, mut bytes) = (0u64, 0u64, 0u64, 0u64);
    for e in &view {
        match e.kind() {
            Kind::File => {
                files += 1;
                bytes += e.size;
            }
            Kind::Hardlink => files += 1,
            Kind::Dir => dirs += 1,
            _ => links += 1,
        }
    }
    let t = archive.trailer();
    println!("Archive      {}", a.archive.display());
    println!("Format       Lode format v{} (written by lode {})", h.version, env!("CARGO_PKG_VERSION"));
    println!("Size         {}", human(archive.file_len()));
    if h.encrypted() {
        let pw = h.slots.iter().filter(|s| s.kind_name() == "password").count();
        let pk = h.slots.len() - pw;
        println!("Encryption   XChaCha20-Poly1305 · {pw} password slot(s) · {pk} public-key (SSH or Lode key) slot(s)");
    } else {
        println!("Encryption   none");
    }
    println!("Contents     {files} files · {dirs} directories · {links} links/special");
    println!("Data         {} in the latest view", human(bytes));
    println!("Unique       {} after deduplication ({} chunks)", human(st.unique_bytes), st.chunks);
    println!(
        "Stored       {} data in {} blocks · {} metadata",
        human(st.stored_bytes),
        st.data_records,
        human(st.meta_bytes)
    );
    if archive.file_len() > 0 && bytes > 0 {
        println!("Ratio        {:.2}:1 (latest view vs. archive size)", bytes as f64 / archive.file_len() as f64);
    }
    let codecs: Vec<String> = st.codecs.iter().map(|(k, v)| format!("{k} {}", human(*v))).collect();
    if !codecs.is_empty() {
        println!("Codecs       {}", codecs.join(" · "));
    }
    if t.recovery_len > 0 {
        println!(
            "Recovery     {} ({:.1}%) · can rebuild damage up to ~{} contiguous",
            human(t.recovery_len),
            t.recovery_len as f64 * 100.0 / t.protected_len.max(1) as f64,
            human(t.recovery_len / 2)
        );
    } else {
        println!("Recovery     none (add with `lode protect`)");
    }
    println!("Root hash    {}", ui::hex(&archive.root_hash()));
    println!("Generations  {}", idx.generations.len());
    for g in &idx.generations {
        println!(
            "  #{:<4} {}  {:<8} {}",
            g.number,
            ui::local_time(g.created),
            if g.replace { "snapshot" } else { "add" },
            g.label
        );
    }
    Ok(())
}

fn cmd_verify(a: VerifyArgs, quiet: bool) -> Result<ExitCode> {
    let mut bad = false;
    let file = std::fs::File::open(&a.archive).with_context(|| format!("opening {}", a.archive.display()))?;
    let phys = lode::recovery::check(&file, false)?;
    if phys.has_recovery {
        if phys.clean() {
            if !quiet {
                eprintln!("Recovery data: OK ({} shards checked)", phys.data_shards + phys.parity_shards);
            }
        } else {
            bad = true;
            eprintln!(
                "Recovery data: {} damaged data shard(s), {} damaged parity shard(s) of {} KiB",
                phys.bad_data_shards,
                phys.bad_parity_shards,
                phys.shard_size / 1024
            );
            if phys.fully_repairable() {
                eprintln!("  → all damage is repairable: run `lode repair {}`", a.archive.display());
            } else {
                eprintln!(
                    "  → {} stripe(s) cannot be rebuilt; repair what is possible, then `lode salvage`",
                    phys.unrecoverable_stripes
                );
            }
        }
    } else if !quiet {
        eprintln!("Recovery data: none");
    }
    if a.physical {
        return Ok(if bad { ExitCode::from(2) } else { ExitCode::SUCCESS });
    }
    let archive = match open(&a.archive, &a.keys) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("error: {e:#}");
            return Ok(ExitCode::from(2));
        }
    };
    let progress = Arc::new(Progress::default());
    progress.total_bytes.store(archive.file_len(), Ordering::Relaxed);
    let meter = (!quiet && io::stderr().is_terminal()).then(|| Meter::start_verify(Arc::clone(&progress), "Verifying"));
    let rep = lode::verify::verify(&archive, Some(&progress));
    if let Some(m) = meter {
        m.stop();
    }
    let rep = rep?;
    for p in rep.problems.iter().take(50) {
        eprintln!("  {p}");
    }
    if rep.problems.len() > 50 {
        eprintln!("  ... and {} more problems", rep.problems.len() - 50);
    }
    if rep.ok() && !bad {
        if !quiet {
            eprintln!(
                "Content: OK ({} records, {} entries, {} verified)",
                rep.records,
                rep.entries,
                human(rep.bytes_verified)
            );
        }
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!("Archive is DAMAGED.");
        Ok(ExitCode::from(2))
    }
}

fn cmd_repair(a: RepairArgs) -> Result<ExitCode> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&a.archive)
        .with_context(|| format!("opening {}", a.archive.display()))?;
    let rep = lode::recovery::check(&file, true)?;
    if !rep.has_recovery {
        eprintln!("This archive has no recovery data. Try `lode salvage` to rescue its contents.");
        return Ok(ExitCode::from(2));
    }
    if rep.clean() {
        eprintln!("No damage found.");
        return Ok(ExitCode::SUCCESS);
    }
    eprintln!(
        "Found {} damaged data shard(s) and {} damaged parity shard(s); repaired {}.",
        rep.bad_data_shards, rep.bad_parity_shards, rep.repaired_shards
    );
    if rep.metadata_repaired {
        eprintln!("Recovery metadata was rewritten.");
    }
    if rep.fully_repairable() {
        eprintln!("Archive repaired. Run `lode verify` to confirm.");
        Ok(ExitCode::SUCCESS)
    } else {
        eprintln!(
            "{} stripe(s) had more damage than recovery data; use `lode salvage` to rescue the rest.",
            rep.unrecoverable_stripes
        );
        Ok(ExitCode::from(2))
    }
}

fn cmd_salvage(a: SalvageArgs, quiet: bool, cancel: Arc<AtomicBool>) -> Result<ExitCode> {
    // Credentials: probe may fail on a damaged header, so prompt directly.
    let mut creds = Vec::new();
    for id in &a.keys.identity {
        creds.push(Credential::Secret(load_identity(id)?));
    }
    if let Some(f) = &a.keys.password_file {
        creds.push(Credential::Password(read_password_file(f)?));
    }
    let res = lode::verify::salvage(&a.archive, &creds);
    let (archive, rep) = match res {
        Err(lode::Error::KeyRequired) => {
            creds.push(Credential::Password(prompt_password("Password: ")?));
            lode::verify::salvage(&a.archive, &creds)?
        }
        r => r?,
    };
    if !quiet {
        eprintln!(
            "Found {} intact records ({} data blocks, {} catalogs){}",
            rep.records_found,
            rep.data_blocks,
            rep.catalogs,
            if rep.used_index { ", index intact" } else { "" }
        );
    }
    for n in &rep.notes {
        eprintln!("note: {n}");
    }
    let archive = Arc::new(archive);
    let all = archive.view(a.generation)?;
    let opts = ExtractOptions {
        xattrs: true,
        keep_going: true,
        overwrite: Overwrite::Never,
        cancel: Some(cancel),
        ..Default::default()
    };
    let r = lode::extract::extract(&archive, &all, &all, &a.dest, &opts)?;
    for w in &r.warnings {
        eprintln!("warning: {w}");
    }
    eprintln!("Salvaged {} files ({}), {} damaged.", r.files, human(r.bytes), r.damaged);
    Ok(if r.damaged > 0 { ExitCode::from(2) } else { ExitCode::SUCCESS })
}

fn cmd_protect(a: ProtectArgs) -> Result<()> {
    if !(0.0..=50.0).contains(&a.recovery) || a.recovery == 0.0 {
        bail!("--recovery must be between 0 and 50 percent (exclusive of 0)");
    }
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&a.archive)
        .with_context(|| format!("opening {}", a.archive.display()))?;
    let trailer = lode::reader::latest_trailer(&file)?;
    let t = lode::recovery::protect(&mut file, &trailer, (a.recovery * 10_000.0).round() as u32)?;
    file.sync_all()?;
    eprintln!("Added {} of recovery data.", human(t.recovery_len));
    Ok(())
}

fn cmd_cat(a: CatArgs) -> Result<()> {
    let archive = open(&a.archive, &a.keys)?;
    let view = archive.view(a.generation)?;
    let want = a.path.trim_end_matches('/').as_bytes();
    let e = view.iter().find(|e| e.path == want).with_context(|| format!("{} is not in the archive", a.path))?;
    let e = if e.kind() == Kind::Hardlink {
        view.iter().find(|t| t.path == e.link_target).with_context(|| "hard link target missing")?
    } else {
        e
    };
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    match lode::extract::cat(&archive, e, &mut out) {
        Err(lode::Error::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(()),
        r => r?,
    }
    match out.flush() {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e.into()),
        _ => Ok(()),
    }
}

fn cmd_keygen(a: KeygenArgs) -> Result<()> {
    let sk = SecretKey::generate()?;
    let pk = sk.public();
    let text =
        Zeroizing::new(format!("# Lode secret key — keep this file private.\n# public key: {pk}\n{}\n", *sk.to_text()));
    match a.output {
        Some(p) => {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&p)
                .with_context(|| format!("creating {}", p.display()))?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            eprintln!("Secret key written to {}", p.display());
            println!("{pk}");
        }
        None => print!("{}", *text),
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let cancel = install_signal_handler();
    let quiet = cli.quiet;
    let r: Result<ExitCode> = match cli.cmd {
        Cmd::Create(a) => cmd_create(a, quiet, cancel).map(|_| ExitCode::SUCCESS),
        Cmd::Append(a) => cmd_append(a, quiet, cancel).map(|_| ExitCode::SUCCESS),
        Cmd::Extract(a) => cmd_extract(a, quiet, cancel).map(|_| ExitCode::SUCCESS),
        Cmd::List(a) => cmd_list(a).map(|_| ExitCode::SUCCESS),
        Cmd::Info(a) => cmd_info(a).map(|_| ExitCode::SUCCESS),
        Cmd::Verify(a) => cmd_verify(a, quiet),
        Cmd::Repair(a) => cmd_repair(a),
        Cmd::Salvage(a) => cmd_salvage(a, quiet, cancel),
        Cmd::Protect(a) => cmd_protect(a).map(|_| ExitCode::SUCCESS),
        Cmd::Cat(a) => cmd_cat(a).map(|_| ExitCode::SUCCESS),
        Cmd::Keygen(a) => cmd_keygen(a).map(|_| ExitCode::SUCCESS),
        #[cfg(feature = "mount")]
        Cmd::Mount(a) => (|| {
            let archive = Arc::new(open(&a.archive, &a.keys)?);
            let view = archive.view(a.generation)?;
            mount::run(archive, view, &a.mountpoint, cancel, quiet)
        })()
        .map(|_| ExitCode::SUCCESS),
    };
    match r {
        Ok(c) => c,
        Err(e) => {
            if matches!(e.downcast_ref::<lode::Error>(), Some(lode::Error::Cancelled)) {
                eprintln!("lode: cancelled");
                return ExitCode::from(130);
            }
            eprintln!("lode: {e:#}");
            ExitCode::FAILURE
        }
    }
}
