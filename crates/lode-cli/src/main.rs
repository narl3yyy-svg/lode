//! `lode` — command-line interface.

// Every `unsafe` block states why it is sound, and unsafe functions spell out
// each unsafe operation in its own block.
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

mod args;
mod err;
#[cfg(feature = "mount")]
mod fuse;
mod generate;
#[cfg(feature = "mount")]
mod mount;
mod ui;

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use lode::zeroize::Zeroizing;

use lode::catalog::{Entry, Kind};
use lode::crypto::{Credential, KdfParams, PublicKey, SecretKey};
use lode::extract::{ExtractOptions, Overwrite};
use lode::reader::Archive;
use lode::scan::{Glob, ScanOptions};
use lode::writer::{Output, Progress, Stage, WriteOptions};

use args::{flag, opt, Command, Matches, Pos};
use err::{anyhow, bail, Context, Result};
use ui::{human, parse_size, Meter};

const ABOUT: &str = "Deduplicating, self-healing, encrypted archives for Linux";
const LONG_ABOUT: &str = "Lode creates archives that deduplicate data, pick the best compressor for \
each kind of content, encrypt everything (file names included), and carry Reed-Solomon \
recovery data so damaged archives can be repaired.";
const EXAMPLES: &str = "Examples:\n  lode c photos.lode ~/Pictures\n  lode x photos.lode -C restore/\n  \
lode c -e secret.lode notes/      (encrypted)\n  lode a --snapshot backup.lode ~/   (incremental backup)\n  \
lode t backup.lode                (verify everything)";

enum Cmd {
    Create(CreateArgs),
    Extract(ExtractArgs),
    List(ListArgs),
    Append(AppendArgs),
    Prune(PruneArgs),
    Compact(CompactArgs),
    Key(KeyCmdArgs),
    Sign(SignArgs),
    Info(InfoArgs),
    Verify(VerifyArgs),
    Repair(RepairArgs),
    Salvage(SalvageArgs),
    Protect(ProtectArgs),
    Cat(CatArgs),
    #[cfg(feature = "mount")]
    Mount(MountArgs),
    Keygen(KeygenArgs),
}

#[derive(Clone)]
struct KeyArgs {
    password_file: Option<PathBuf>,
    identity: Vec<PathBuf>,
}

#[derive(Clone)]
struct WriteArgs {
    recovery: f64,
    exclude: Vec<String>,
    one_file_system: bool,
    no_xattrs: bool,
    threads: usize,
    memory: u64,
    chunk_size: u64,
    block_size: Option<u64>,
    label: String,
}

struct CreateArgs {
    archive: PathBuf,
    paths: Vec<PathBuf>,
    write: WriteArgs,
    encrypt: bool,
    password_file: Option<PathBuf>,
    recipient: Vec<String>,
    kdf_memory: u32,
    force: bool,
}

struct AppendArgs {
    archive: PathBuf,
    paths: Vec<PathBuf>,
    snapshot: bool,
    rehash: bool,
    write: WriteArgs,
    keys: KeyArgs,
}

struct PruneArgs {
    archive: PathBuf,
    retention: lode::prune::Retention,
    dry_run: bool,
    compact: bool,
    keys: KeyArgs,
}

struct KeyCmdArgs {
    action: String,
    archive: PathBuf,
    slot: Option<usize>,
    add_password: bool,
    new_password_file: Option<PathBuf>,
    recipient: Vec<String>,
    kdf_memory: Option<u32>,
    force: bool,
    keys: KeyArgs,
}

struct CompactArgs {
    archive: PathBuf,
    keys: KeyArgs,
}

struct ExtractArgs {
    archive: PathBuf,
    patterns: Vec<String>,
    dest: PathBuf,
    overwrite: bool,
    skip_existing: bool,
    generation: Option<u64>,
    same_owner: bool,
    no_same_owner: bool,
    no_xattrs: bool,
    threads: usize,
    keys: KeyArgs,
}

struct ListArgs {
    archive: PathBuf,
    patterns: Vec<String>,
    long: bool,
    generation: Option<u64>,
    keys: KeyArgs,
}

struct InfoArgs {
    archive: PathBuf,
    root_hash: bool,
    keys: KeyArgs,
}

struct VerifyArgs {
    archive: PathBuf,
    physical: bool,
    sig: Option<PathBuf>,
    signer: Option<String>,
    keys: KeyArgs,
}

struct SignArgs {
    archive: PathBuf,
    key: PathBuf,
    output: Option<PathBuf>,
    force: bool,
}

struct RepairArgs {
    archive: PathBuf,
}

struct SalvageArgs {
    archive: PathBuf,
    dest: PathBuf,
    generation: Option<u64>,
    keys: KeyArgs,
}

struct ProtectArgs {
    archive: PathBuf,
    recovery: f64,
}

struct CatArgs {
    archive: PathBuf,
    path: String,
    generation: Option<u64>,
    keys: KeyArgs,
}

#[cfg(feature = "mount")]
struct MountArgs {
    archive: PathBuf,
    mountpoint: PathBuf,
    generation: Option<u64>,
    keys: KeyArgs,
}

struct KeygenArgs {
    output: Option<PathBuf>,
}

// ---------------------------------------------------------------------------
// Command-line definitions

const fn pos(name: &'static str, required: bool, repeat: bool, help: &'static str) -> Pos {
    Pos { name, required, repeat, help }
}

fn key_options() -> Vec<args::Opt> {
    vec![
        opt(None, "password-file", "FILE", "Read the password from the first line of FILE instead of prompting"),
        opt(
            Some('i'),
            "identity",
            "FILE",
            "Private key file for archives encrypted to a public key: a Lode key file or an OpenSSH ed25519 \
             private key (asks for its passphrase)",
        ),
    ]
}

fn write_options_spec() -> Vec<args::Opt> {
    vec![
        opt(Some('r'), "recovery", "PCT", "Recovery data in percent of the archive size, 0 disables (default 3)"),
        opt(Some('x'), "exclude", "GLOB", "Exclude files matching GLOB (repeatable; `*.o`, `target/`, `src/**/gen`)"),
        flag(None, "one-file-system", "Stay on the file system of each input"),
        flag(None, "no-xattrs", "Do not store extended attributes, ACLs or SELinux labels"),
        opt(Some('T'), "threads", "N", "Worker threads (default: all CPUs)"),
        opt(None, "memory", "SIZE", "Memory budget for compression, e.g. 2G (default 2G)"),
        opt(None, "chunk-size", "SIZE", "Average chunk size for deduplication (power of two), e.g. 256K (default)"),
        opt(None, "block-size", "SIZE", "Solid block size, e.g. 32M (default 16M)"),
        opt(None, "label", "TEXT", "A free-form label stored with this generation"),
    ]
}

fn generation_opt() -> args::Opt {
    opt(Some('g'), "generation", "N", "Use the state as of this generation")
}

fn commands() -> Vec<Command> {
    let with = |mut v: Vec<args::Opt>, more: Vec<args::Opt>| {
        v.extend(more);
        v.extend(args::global_options());
        v
    };
    let mut list = vec![
        Command {
            name: "create",
            aliases: &["c"],
            about: "Create a new archive.",
            positionals: vec![
                pos("archive", true, false, "Archive to create (\"-\" writes to standard output)"),
                pos("paths", true, true, "Files and directories to add"),
            ],
            options: with(
                write_options_spec(),
                vec![
                    flag(Some('e'), "encrypt", "Encrypt with a password (prompted, or from --password-file)"),
                    opt(None, "password-file", "FILE", "Read the password from the first line of FILE"),
                    opt(
                        Some('R'),
                        "recipient",
                        "PUBKEY",
                        "Encrypt to this public key: a lodepk1... key, an \"ssh-ed25519 AAAA...\" key, or a file \
                         holding them such as laptop_ed25519.pub (repeatable). Combines with --encrypt: any one of \
                         them opens it",
                    ),
                    opt(None, "kdf-memory", "MIB", "Argon2id memory cost in MiB (default 256)"),
                    flag(Some('f'), "force", "Overwrite the archive if it exists"),
                ],
            ),
        },
        Command {
            name: "extract",
            aliases: &["x"],
            about: "Extract files from an archive (.lode, or zip, 7z, rar, tar.*, iso, ... via libarchive).",
            positionals: vec![
                pos("archive", true, false, "The archive"),
                pos("patterns", false, true, "Only extract these paths (directories include their contents) or globs"),
            ],
            options: with(
                vec![
                    opt(Some('C'), "dest", "DEST", "Destination directory (default .)"),
                    flag(None, "overwrite", "Replace existing files"),
                    flag(None, "skip-existing", "Keep existing files and skip them"),
                    generation_opt(),
                    flag(None, "same-owner", "Restore owners even when not root (default only as root)"),
                    flag(None, "no-same-owner", "Never restore owners"),
                    flag(None, "no-xattrs", "Do not restore extended attributes"),
                    opt(Some('T'), "threads", "N", "Worker threads (default: all CPUs)"),
                ],
                key_options(),
            ),
        },
        Command {
            name: "list",
            aliases: &["l", "ls"],
            about: "List archive contents (.lode or other formats).",
            positionals: vec![
                pos("archive", true, false, "The archive"),
                pos("patterns", false, true, "Only list these paths or globs"),
            ],
            options: with(
                vec![flag(Some('l'), "long", "Long format (permissions, owner, size, date)"), generation_opt()],
                key_options(),
            ),
        },
        Command {
            name: "append",
            aliases: &["a"],
            about: "Add files to an archive as a new generation (with deduplication).",
            positionals: vec![
                pos("archive", true, false, "The archive"),
                pos("paths", true, true, "Files and directories to add"),
            ],
            options: with(write_options_spec(), {
                let mut v = vec![
                    flag(
                        Some('s'),
                        "snapshot",
                        "Make the new generation a complete snapshot (backup mode): the latest view shows only \
                             what is in PATHS now; older generations keep the rest",
                    ),
                    flag(None, "rehash", "Re-read every file even when size, times and inode are unchanged"),
                ];
                v.extend(key_options());
                v
            }),
        },
        Command {
            name: "prune",
            aliases: &[],
            about: "Remove old generations: those given with -g, or all that no --keep rule keeps. Run \
                    `lode compact` afterwards (or add --compact) to free the space and delete their data.",
            positionals: vec![pos("archive", true, false, "The archive")],
            options: with(
                vec![
                    opt(Some('g'), "generation", "N", "Remove generation N (repeatable)"),
                    opt(None, "keep-last", "N", "Keep the newest N generations"),
                    opt(None, "keep-daily", "N", "Keep the newest generation of each of the last N days with one"),
                    opt(None, "keep-weekly", "N", "Likewise for the last N weeks (ISO weeks)"),
                    opt(None, "keep-monthly", "N", "Likewise for the last N months"),
                    opt(None, "keep-yearly", "N", "Likewise for the last N years"),
                    flag(Some('n'), "dry-run", "Only show what would be removed"),
                    flag(None, "compact", "Compact the archive afterwards"),
                ],
                key_options(),
            ),
        },
        Command {
            name: "compact",
            aliases: &[],
            about: "Rewrite the archive with only the data its generations use, freeing the space of removed \
                    generations. The new archive is verified before it replaces the old one.",
            positionals: vec![pos("archive", true, false, "The archive")],
            options: with(vec![], key_options()),
        },
        Command {
            name: "key",
            aliases: &[],
            about: "Manage the passwords and public keys of an encrypted archive: `list`, `add` (--password or \
                    -R KEY), `remove SLOT`, `passwd [SLOT]`. Changes rewrite the archive (as `compact` does), \
                    verified before it replaces the old file; the contents and the data key stay the same.",
            positionals: vec![
                pos("action", true, false, "list, add, remove or passwd"),
                pos("archive", true, false, "The archive"),
                pos("slot", false, false, "Slot number (from `lode key list`) for remove and passwd"),
            ],
            options: with(
                vec![
                    flag(None, "password", "add: add a password (asks for it)"),
                    opt(None, "new-password-file", "FILE", "add, passwd: read the new password from FILE"),
                    opt(
                        Some('R'),
                        "recipient",
                        "PUBKEY",
                        "add: a public key (lodepk1..., \"ssh-ed25519 AAAA...\", or a file holding them; repeatable)",
                    ),
                    opt(None, "kdf-memory", "MIB", "Argon2id memory cost of a new password in MiB (default 256)"),
                    flag(Some('f'), "force", "remove: even if the key you gave would no longer open the archive"),
                ],
                key_options(),
            ),
        },
        Command {
            name: "info",
            aliases: &["i"],
            about: "Show archive information and statistics.",
            positionals: vec![pos("archive", true, false, "The archive")],
            options: with(
                vec![flag(None, "root-hash", "Print only the root hash (no key needed), e.g. for ssh-keygen -Y")],
                key_options(),
            ),
        },
        Command {
            name: "sign",
            aliases: &[],
            about: "Sign the archive's root hash with an SSH ed25519 key, writing ARCHIVE.sig (OpenSSH \
                    SSHSIG format, namespace \"lode\"; `ssh-keygen -Y verify` can check it too).",
            positionals: vec![pos("archive", true, false, "The archive")],
            options: with(
                vec![
                    opt(Some('k'), "key", "FILE", "OpenSSH ed25519 private key (asks for its passphrase)"),
                    opt(Some('o'), "output", "FILE", "Where to write the signature (default ARCHIVE.sig)"),
                    flag(Some('f'), "force", "Replace an existing signature file"),
                ],
                vec![],
            ),
        },
        Command {
            name: "verify",
            aliases: &["t", "test"],
            about: "Verify archive integrity (recovery data, checksums, decryption, content).",
            positionals: vec![pos("archive", true, false, "The archive")],
            options: with(
                vec![
                    flag(None, "physical", "Only check the recovery data and checksums (no key needed, fast)"),
                    opt(None, "sig", "FILE", "Also check this signature (default with --signer: ARCHIVE.sig)"),
                    opt(
                        None,
                        "signer",
                        "PUBKEY",
                        "The key the signature must be from: \"ssh-ed25519 AAAA...\" or a .pub file",
                    ),
                ],
                key_options(),
            ),
        },
        Command {
            name: "repair",
            aliases: &[],
            about: "Repair damage in place using the recovery data.",
            positionals: vec![pos("archive", true, false, "The archive")],
            options: with(vec![], vec![]),
        },
        Command {
            name: "salvage",
            aliases: &[],
            about: "Recover whatever survives from a badly damaged archive.",
            positionals: vec![pos("archive", true, false, "The archive")],
            options: with(
                vec![opt(Some('C'), "dest", "DEST", "Destination directory (required)"), generation_opt()],
                key_options(),
            ),
        },
        Command {
            name: "protect",
            aliases: &[],
            about: "Add or replace recovery data.",
            positionals: vec![pos("archive", true, false, "The archive")],
            options: with(vec![opt(Some('r'), "recovery", "PCT", "Recovery data in percent (default 3)")], vec![]),
        },
        Command {
            name: "cat",
            aliases: &[],
            about: "Write a file from the archive to standard output.",
            positionals: vec![
                pos("archive", true, false, "The archive"),
                pos("path", true, false, "Path inside the archive"),
            ],
            options: with(vec![generation_opt()], key_options()),
        },
    ];
    #[cfg(feature = "mount")]
    list.push(Command {
        name: "mount",
        aliases: &[],
        about: "Mount an archive read-only (FUSE) to browse it without extracting.",
        positionals: vec![
            pos("archive", true, false, "The archive"),
            pos("mountpoint", true, false, "Empty directory to mount on"),
        ],
        options: with(vec![generation_opt()], key_options()),
    });
    list.push(Command {
        name: "keygen",
        aliases: &[],
        about: "Generate a key pair for public-key encryption.",
        positionals: vec![],
        options: with(
            vec![opt(
                Some('o'),
                "output",
                "FILE",
                "Write the secret key to FILE (mode 0600) instead of standard output",
            )],
            vec![],
        ),
    });
    list
}

fn top_help() -> String {
    let mut h =
        format!("{ABOUT}\n\n{}\n\nUsage: lode [OPTIONS] <COMMAND>\n\nCommands:\n", args::wrap(LONG_ABOUT, 0, 100));
    for c in commands() {
        let name =
            if c.aliases.is_empty() { c.name.to_string() } else { format!("{} ({})", c.name, c.aliases.join(", ")) };
        h += &format!("  {name:<20}{}\n", args::wrap(c.about, 22, 100));
    }
    h += "\nOptions:\n  -q, --quiet         Suppress progress output\n  -h, --help          Print help (lode COMMAND --help for a command)\n  -V, --version       Print the version\n\n";
    h += EXAMPLES;
    h += "\n";
    h
}

fn number<T: std::str::FromStr>(m: &Matches, name: &str, default: T) -> Result<T> {
    match m.value(name) {
        None => Ok(default),
        Some(v) => v.parse().map_err(|_| anyhow!("invalid value '{v}' for --{name}")),
    }
}

fn optional<T: std::str::FromStr>(m: &Matches, name: &str) -> Result<Option<T>> {
    m.value(name).map(|v| v.parse().map_err(|_| anyhow!("invalid value '{v}' for --{name}"))).transpose()
}

fn size(m: &Matches, name: &str) -> Result<Option<u64>> {
    m.value(name).map(|v| parse_size(v).map_err(|e| anyhow!("invalid value '{v}' for --{name}: {e}"))).transpose()
}

fn conflict(m: &Matches, a: &str, b: &str) -> Result<()> {
    let set = |n: &str| m.flag(n) || m.has(n);
    if set(a) && set(b) {
        bail!("--{a} cannot be used with --{b}");
    }
    Ok(())
}

fn path(m: &Matches, name: &str) -> PathBuf {
    PathBuf::from(m.positional(name).unwrap_or_default())
}

fn paths(m: &Matches, name: &str) -> Vec<PathBuf> {
    m.positionals(name).iter().map(PathBuf::from).collect()
}

fn key_args(m: &Matches) -> KeyArgs {
    KeyArgs {
        password_file: m.value("password-file").map(PathBuf::from),
        identity: m.values("identity").iter().map(PathBuf::from).collect(),
    }
}

fn write_args(m: &Matches) -> Result<WriteArgs> {
    Ok(WriteArgs {
        recovery: number(m, "recovery", 3.0)?,
        exclude: m.values("exclude").to_vec(),
        one_file_system: m.flag("one-file-system"),
        no_xattrs: m.flag("no-xattrs"),
        threads: number(m, "threads", 0)?,
        memory: size(m, "memory")?.unwrap_or(2 << 30),
        chunk_size: size(m, "chunk-size")?.unwrap_or(256 << 10),
        block_size: size(m, "block-size")?,
        label: m.value("label").unwrap_or_default().to_string(),
    })
}

/// Parse the command line. `Ok(None)` when help or the version was printed.
fn parse_cli() -> Result<Option<(bool, Cmd)>> {
    let argv: Vec<String> = std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let mut quiet = false;
    let mut rest = argv.as_slice();
    // Hidden: the manual page and shell completions (install.sh, release).
    if rest.first().map(String::as_str) == Some("__generate") {
        let cmds = commands();
        let text = match rest.get(1).map(String::as_str) {
            Some("man") => generate::man(&cmds, ABOUT, LONG_ABOUT, EXAMPLES),
            Some("bash") => generate::bash(&cmds),
            Some("zsh") => generate::zsh(&cmds),
            Some("fish") => generate::fish(&cmds),
            _ => bail!("usage: lode __generate man|bash|zsh|fish"),
        };
        print!("{text}");
        return Ok(None);
    }
    // Global options before the command.
    while let Some(first) = rest.first() {
        match first.as_str() {
            "-q" | "--quiet" => quiet = true,
            "-h" | "--help" => {
                print!("{}", top_help());
                return Ok(None);
            }
            "help" => {
                // `lode help` or `lode help COMMAND`.
                match rest.get(1) {
                    None => print!("{}", top_help()),
                    Some(name) => {
                        let cmds = commands();
                        let Some(spec) = cmds.iter().find(|c| c.name == name || c.aliases.contains(&name.as_str()))
                        else {
                            bail!("unknown command '{name}' (see lode --help)");
                        };
                        print!("{}", spec.help());
                    }
                }
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("lode {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            _ => break,
        }
        rest = &rest[1..];
    }
    let Some(name) = rest.first() else {
        eprint!("{}", top_help());
        bail!("no command given");
    };
    let cmds = commands();
    let Some(spec) = cmds.iter().find(|c| c.name == name || c.aliases.contains(&name.as_str())) else {
        bail!("unknown command '{name}' (see lode --help)");
    };
    let m = spec.parse(&rest[1..]).map_err(|e| {
        anyhow!("{e}\n\nUsage: {}\nFor more information, try 'lode {} --help'.", spec.usage(), spec.name)
    })?;
    if m.flag("help") {
        print!("{}", spec.help());
        return Ok(None);
    }
    if m.flag("version") {
        println!("lode {}", env!("CARGO_PKG_VERSION"));
        return Ok(None);
    }
    quiet |= m.flag("quiet");
    let cmd = match spec.name {
        "create" => Cmd::Create(CreateArgs {
            archive: path(&m, "archive"),
            paths: paths(&m, "paths"),
            write: write_args(&m)?,
            encrypt: m.flag("encrypt"),
            password_file: m.value("password-file").map(PathBuf::from),
            recipient: m.values("recipient").to_vec(),
            kdf_memory: number(&m, "kdf-memory", 256)?,
            force: m.flag("force"),
        }),
        "extract" => {
            conflict(&m, "overwrite", "skip-existing")?;
            conflict(&m, "same-owner", "no-same-owner")?;
            Cmd::Extract(ExtractArgs {
                archive: path(&m, "archive"),
                patterns: m.positionals("patterns").to_vec(),
                dest: PathBuf::from(m.value("dest").unwrap_or(".")),
                overwrite: m.flag("overwrite"),
                skip_existing: m.flag("skip-existing"),
                generation: optional(&m, "generation")?,
                same_owner: m.flag("same-owner"),
                no_same_owner: m.flag("no-same-owner"),
                no_xattrs: m.flag("no-xattrs"),
                threads: number(&m, "threads", 0)?,
                keys: key_args(&m),
            })
        }
        "list" => Cmd::List(ListArgs {
            archive: path(&m, "archive"),
            patterns: m.positionals("patterns").to_vec(),
            long: m.flag("long"),
            generation: optional(&m, "generation")?,
            keys: key_args(&m),
        }),
        "append" => Cmd::Append(AppendArgs {
            archive: path(&m, "archive"),
            paths: paths(&m, "paths"),
            snapshot: m.flag("snapshot"),
            rehash: m.flag("rehash"),
            write: write_args(&m)?,
            keys: key_args(&m),
        }),
        "prune" => {
            let remove = m
                .values("generation")
                .iter()
                .map(|v| v.parse().map_err(|_| anyhow!("invalid value '{v}' for --generation")))
                .collect::<Result<Vec<u64>>>()?;
            Cmd::Prune(PruneArgs {
                archive: path(&m, "archive"),
                retention: lode::prune::Retention {
                    keep_last: number(&m, "keep-last", 0)?,
                    keep_daily: number(&m, "keep-daily", 0)?,
                    keep_weekly: number(&m, "keep-weekly", 0)?,
                    keep_monthly: number(&m, "keep-monthly", 0)?,
                    keep_yearly: number(&m, "keep-yearly", 0)?,
                    remove,
                },
                dry_run: m.flag("dry-run"),
                compact: m.flag("compact"),
                keys: key_args(&m),
            })
        }
        "compact" => Cmd::Compact(CompactArgs { archive: path(&m, "archive"), keys: key_args(&m) }),
        "key" => Cmd::Key(KeyCmdArgs {
            action: m.positional("action").unwrap_or_default().to_string(),
            archive: path(&m, "archive"),
            // Slots are numbered from 1 for people (the library counts from 0).
            slot: m
                .positional("slot")
                .map(|v| match v.parse::<usize>() {
                    Ok(n) if n >= 1 => Ok(n - 1),
                    _ => Err(anyhow!("invalid slot number '{v}' (slots are numbered from 1)")),
                })
                .transpose()?,
            add_password: m.flag("password"),
            new_password_file: m.value("new-password-file").map(PathBuf::from),
            recipient: m.values("recipient").to_vec(),
            kdf_memory: optional(&m, "kdf-memory")?,
            force: m.flag("force"),
            keys: key_args(&m),
        }),
        "info" => {
            Cmd::Info(InfoArgs { archive: path(&m, "archive"), root_hash: m.flag("root-hash"), keys: key_args(&m) })
        }
        "sign" => Cmd::Sign(SignArgs {
            archive: path(&m, "archive"),
            key: PathBuf::from(m.value("key").context("sign needs an SSH ed25519 private key: -k FILE")?),
            output: m.value("output").map(PathBuf::from),
            force: m.flag("force"),
        }),
        "verify" => {
            if m.value("sig").is_some() && m.value("signer").is_none() {
                bail!("--sig needs --signer: the public key the signature must be from");
            }
            Cmd::Verify(VerifyArgs {
                archive: path(&m, "archive"),
                physical: m.flag("physical"),
                sig: m.value("sig").map(PathBuf::from),
                signer: m.value("signer").map(str::to_string),
                keys: key_args(&m),
            })
        }
        "repair" => Cmd::Repair(RepairArgs { archive: path(&m, "archive") }),
        "salvage" => Cmd::Salvage(SalvageArgs {
            archive: path(&m, "archive"),
            dest: PathBuf::from(m.value("dest").context("salvage needs a destination: -C DIR")?),
            generation: optional(&m, "generation")?,
            keys: key_args(&m),
        }),
        "protect" => Cmd::Protect(ProtectArgs { archive: path(&m, "archive"), recovery: number(&m, "recovery", 3.0)? }),
        "cat" => Cmd::Cat(CatArgs {
            archive: path(&m, "archive"),
            path: m.positional("path").unwrap_or_default().to_string(),
            generation: optional(&m, "generation")?,
            keys: key_args(&m),
        }),
        #[cfg(feature = "mount")]
        "mount" => Cmd::Mount(MountArgs {
            archive: path(&m, "archive"),
            mountpoint: path(&m, "mountpoint"),
            generation: optional(&m, "generation")?,
            keys: key_args(&m),
        }),
        _ => Cmd::Keygen(KeygenArgs { output: m.value("output").map(PathBuf::from) }),
    };
    Ok(Some((quiet, cmd)))
}

// ---------------------------------------------------------------------------

static CANCEL: AtomicBool = AtomicBool::new(false);
/// The flag the library polls; set directly by the signal handler.
static CANCEL_FLAG: std::sync::OnceLock<Arc<AtomicBool>> = std::sync::OnceLock::new();

extern "C" fn on_sigint(_: std::ffi::c_int) {
    if CANCEL.swap(true, Ordering::SeqCst) {
        // Second Ctrl-C: leave immediately.
        lode::sys::exit_now(130);
    }
    // Only atomic operations here (no locks, no allocation): safe in a
    // signal handler. The flag is set before the handler is installed.
    if let Some(f) = CANCEL_FLAG.get() {
        f.store(true, Ordering::SeqCst);
    }
}

fn install_signal_handler() -> Arc<AtomicBool> {
    let flag = Arc::clone(CANCEL_FLAG.get_or_init(|| Arc::new(AtomicBool::new(false))));
    lode::sys::on_interrupt(on_sigint);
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
    ui::read_password(prompt).context("reading password")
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
                lode::Error::WrongKey => anyhow!("wrong passphrase for {}", path.display()),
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
        if !has_password_slot {
            bail!("this archive is locked to a public key: pass its private key with -i FILE");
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
    if !(0.0..=50.0).contains(&w.recovery) {
        bail!("--recovery must be between 0 and 50 percent");
    }
    let progress = Arc::new(Progress::default());
    let _ = quiet;
    let opts = WriteOptions {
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

fn cmd_prune(a: PruneArgs, quiet: bool, cancel: Arc<AtomicBool>) -> Result<()> {
    let creds = credentials(&a.archive, &a.keys)?;
    let opts = WriteOptions { cancel: Some(Arc::clone(&cancel)), ..Default::default() };
    let gens = lode::reader::Archive::open(&a.archive, &creds)?.index().generations.clone();
    let s = lode::prune::prune(&a.archive, &creds, &a.retention, &opts, a.dry_run)?;
    if !quiet || a.dry_run {
        let mut sorted = gens;
        sorted.sort_by_key(|g| g.number);
        for g in &sorted {
            let what = if s.removed.contains(&g.number) {
                if a.dry_run {
                    "would remove"
                } else {
                    "removed"
                }
            } else if s.rewritten.contains(&g.number) {
                "keep (stored in full)"
            } else {
                "keep"
            };
            println!("  #{:<4} {}  {:<22} {}", g.number, ui::local_time(g.created), what, g.label);
        }
    }
    if s.removed.is_empty() {
        if !quiet {
            println!("Nothing to remove.");
        }
        return Ok(());
    }
    if a.dry_run {
        println!(
            "Would remove {} generation(s); `lode compact` would then free about {}.",
            s.removed.len(),
            human(s.reclaimable_bytes)
        );
        return Ok(());
    }
    if a.compact {
        return cmd_compact(&a.archive, &a.keys, quiet, cancel);
    }
    if !quiet {
        println!(
            "Removed {} generation(s). Their data is still in the file: run `lode compact {}` to free about {} and \
             delete it.",
            s.removed.len(),
            a.archive.display(),
            human(s.reclaimable_bytes)
        );
    }
    Ok(())
}

fn cmd_key(a: KeyCmdArgs, quiet: bool, cancel: Arc<AtomicBool>) -> Result<()> {
    use lode::keyslots::{NewSlot, SlotKind};
    let kdf = |mib: Option<u32>| -> Result<Option<KdfParams>> {
        mib.map(|m| {
            let k = KdfParams { m_kib: m.saturating_mul(1024), ..KdfParams::default() };
            k.validate()?;
            Ok(k)
        })
        .transpose()
    };
    let progress = Arc::new(Progress::default());
    let opts = WriteOptions { cancel: Some(cancel), progress: Some(Arc::clone(&progress)), ..Default::default() };
    let run = |what: &'static str, f: &dyn Fn() -> lode::Result<lode::prune::CompactSummary>| -> Result<()> {
        let meter = (!quiet && io::stderr().is_terminal()).then(|| Meter::start(Arc::clone(&progress), what));
        let r = f();
        if let Some(m) = meter {
            m.stop();
        }
        let s = r?;
        if !quiet {
            println!("Done. The archive was rewritten ({}) and verified.", human(s.bytes_after));
        }
        Ok(())
    };
    match a.action.as_str() {
        "list" => {
            // Only check which slots open when a key or password file was given.
            let creds = if a.keys.identity.is_empty() && a.keys.password_file.is_none() {
                Vec::new()
            } else {
                credentials(&a.archive, &a.keys)?
            };
            let slots = lode::keyslots::list(&a.archive, &creds)?;
            if slots.is_empty() {
                println!("{} is not encrypted: it has no key slots.", a.archive.display());
            }
            for s in &slots {
                let kind = match &s.kind {
                    SlotKind::Password(k) => {
                        format!("password      Argon2id {} MiB, {} passes, {} lanes", k.m_kib / 1024, k.t, k.p)
                    }
                    SlotKind::PublicKey => "public key    (Lode or SSH ed25519; the key itself is not recorded)".into(),
                };
                let mark = if s.opens { "   <- opens with what you gave" } else { "" };
                println!("  {}  {kind}{mark}", s.index + 1);
            }
            Ok(())
        }
        "add" => {
            let mut new = Vec::new();
            for r in &a.recipient {
                new.extend(recipients(r)?.into_iter().map(NewSlot::PublicKey));
            }
            if a.add_password || a.new_password_file.is_some() {
                let pw = new_password(&a.new_password_file)?;
                new.push(NewSlot::Password(pw, kdf(a.kdf_memory)?.unwrap_or_default()));
            }
            if new.is_empty() {
                bail!("give --password or -R KEY to add");
            }
            let creds = credentials(&a.archive, &a.keys)?;
            run("Adding", &|| lode::keyslots::add(&a.archive, &creds, &new, &opts))
        }
        "remove" => {
            let slot = a.slot.context("which slot? see `lode key list`")?;
            let creds = credentials(&a.archive, &a.keys)?;
            run("Removing", &|| lode::keyslots::remove(&a.archive, &creds, slot, &opts, a.force)).map_err(|e| {
                anyhow!("{}", e.to_string().replace(&format!("slot {slot}"), &format!("slot {}", slot + 1)))
            })?;
            if !quiet {
                eprintln!(
                    "note: copies of the archive made before this still open with the removed key, and that key \
                     can then read this one too (the data key is the same). See SECURITY.md."
                );
            }
            Ok(())
        }
        "passwd" => {
            let creds = credentials(&a.archive, &a.keys)?;
            // Check the current credentials before asking for a new password.
            Archive::open(&a.archive, &creds).with_context(|| format!("opening {}", a.archive.display()))?;
            let pw = new_password(&a.new_password_file)?;
            let k = kdf(a.kdf_memory)?;
            run("Changing", &|| lode::keyslots::change_password(&a.archive, &creds, a.slot, pw.clone(), k, &opts))
        }
        other => bail!("unknown key action '{other}': use list, add, remove or passwd"),
    }
}

fn cmd_compact(archive: &Path, keys: &KeyArgs, quiet: bool, cancel: Arc<AtomicBool>) -> Result<()> {
    let creds = credentials(archive, keys)?;
    let progress = Arc::new(Progress::default());
    let opts = WriteOptions { cancel: Some(cancel), progress: Some(Arc::clone(&progress)), ..Default::default() };
    let meter = (!quiet && io::stderr().is_terminal()).then(|| Meter::start(Arc::clone(&progress), "Compacting"));
    let result = lode::prune::compact(archive, &creds, &opts);
    if let Some(m) = meter {
        m.stop();
    }
    let s = result?;
    if !quiet {
        println!(
            "Compacted: {} -> {} ({} records copied, {} rebuilt, {} removed). Verified.",
            human(s.bytes_before),
            human(s.bytes_after),
            s.records_copied,
            s.records_rebuilt,
            s.records_dropped
        );
    }
    Ok(())
}

/// True if `path` is not a Lode archive but libarchive can read it. A file
/// named `.lode` is always read as Lode: if it is damaged beyond recognition,
/// the error should say so (and point to repair) rather than let libarchive
/// make sense of the remains (512 zero bytes are an empty tar archive).
fn is_foreign(path: &Path) -> bool {
    !lode::foreign::named_lode(path)
        && matches!(lode::reader::probe(path), Err(lode::Error::NotAnArchive))
        && lode::foreign::available()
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
    // Other formats do not always say how big their files are (a single .gz
    // does not), so the meter follows the compressed bytes read.
    let progress = Arc::new(Progress::default());
    let meter =
        (!quiet && io::stderr().is_terminal()).then(|| Meter::start_extract(Arc::clone(&progress), "Extracting"));
    let r = with_foreign_password(&a.keys, |pw| {
        progress.set_stage(Stage::Unpacking, std::fs::metadata(&a.archive).map(|m| m.len()).unwrap_or(0));
        let o = lode::foreign::ForeignExtract {
            passphrase: pw,
            overwrite,
            select: Some(&select),
            progress: Some(&progress.bytes_written),
            input_progress: Some(&progress.stage_done),
            cancel: Some(&cancel),
        };
        lode::foreign::extract(&a.archive, &a.dest, &o)
    });
    if let Some(m) = meter {
        m.stop();
    }
    let r = r?;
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
                Kind::CharDevice | Kind::BlockDevice => {
                    format!("{},{}", lode::sys::major(e.rdev), lode::sys::minor(e.rdev))
                }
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
    if a.root_hash {
        // Exactly the message `lode sign` signs.
        let h = lode::reader::root_hash(&a.archive).with_context(|| format!("reading {}", a.archive.display()))?;
        println!("{}", ui::hex(&h));
        return Ok(());
    }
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

/// Sign the root hash of an archive with an SSH ed25519 key.
fn cmd_sign(a: SignArgs, quiet: bool) -> Result<()> {
    let out = a.output.clone().unwrap_or_else(|| sig_path(&a.archive));
    if !a.force && out.exists() {
        bail!("{} already exists (use --force to replace it)", out.display());
    }
    let text = Zeroizing::new(std::fs::read_to_string(&a.key).with_context(|| format!("reading {}", a.key.display()))?);
    if !lode::ssh::looks_like_private(&text) {
        bail!("signing needs an OpenSSH ed25519 private key (ssh-keygen -t ed25519); Lode keys only decrypt");
    }
    let (seed, pk) = match lode::ssh::parse_private_ed25519(&text, None) {
        Err(lode::Error::KeyLocked) => {
            let pass = prompt_password(&format!("Passphrase for {}: ", a.key.display()))?;
            lode::ssh::parse_private_ed25519(&text, Some(&pass)).map_err(|e| match e {
                lode::Error::WrongKey => anyhow!("wrong passphrase for {}", a.key.display()),
                e => e.into(),
            })?
        }
        r => r.with_context(|| format!("reading {}", a.key.display()))?,
    };
    let root = lode::reader::root_hash(&a.archive).with_context(|| format!("reading {}", a.archive.display()))?;
    let sig = lode::sshsig::sign(&seed, lode::sshsig::NAMESPACE, &lode::sshsig::root_hash_message(&root));
    std::fs::write(&out, sig).with_context(|| format!("writing {}", out.display()))?;
    if !quiet {
        println!("Signed root hash {} with {}", ui::hex(&root), fingerprint(&pk));
        println!("Wrote {}", out.display());
    }
    Ok(())
}

fn sig_path(archive: &Path) -> PathBuf {
    let mut s = archive.as_os_str().to_owned();
    s.push(".sig");
    PathBuf::from(s)
}

/// `SHA256:...` of an ed25519 public key, as `ssh-keygen -l` prints it.
fn fingerprint(pk: &[u8; 32]) -> String {
    let mut blob = Vec::with_capacity(51);
    for part in [&b"ssh-ed25519"[..], &pk[..]] {
        blob.extend_from_slice(&(part.len() as u32).to_be_bytes());
        blob.extend_from_slice(part);
    }
    format!("SHA256:{}", lode::crypto::base64::encode(&lode::crypto::sha2::sha256(&blob), false))
}

/// Check `sig` against the archive's root hash and `signer`.
fn check_signature(archive: &Path, sig: &Path, signer: &str, quiet: bool) -> Result<bool> {
    let line = if !lode::ssh::looks_like_public(signer) && Path::new(signer).is_file() {
        std::fs::read_to_string(signer).with_context(|| format!("reading {signer}"))?
    } else {
        signer.to_string()
    };
    let line = line.lines().map(str::trim).find(|l| lode::ssh::looks_like_public(l)).unwrap_or("");
    let pk = lode::ssh::parse_public(line).context("--signer must be an ssh-ed25519 public key")?.ed25519;
    let text = std::fs::read_to_string(sig).with_context(|| format!("reading {}", sig.display()))?;
    let root = lode::reader::root_hash(archive).with_context(|| format!("reading {}", archive.display()))?;
    let result = lode::sshsig::parse(&text)
        .and_then(|s| s.verify(&pk, lode::sshsig::NAMESPACE, &lode::sshsig::root_hash_message(&root)));
    match result {
        Ok(()) => {
            if !quiet {
                eprintln!("Signature: OK (root hash signed by {})", fingerprint(&pk));
            }
            Ok(true)
        }
        Err(e) => {
            let reason = match e {
                lode::Error::AuthFailed(m) => m,
                e => e.to_string(),
            };
            eprintln!("Signature: INVALID ({reason})");
            Ok(false)
        }
    }
}

fn cmd_verify(a: VerifyArgs, quiet: bool) -> Result<ExitCode> {
    let mut bad = false;
    if let Some(signer) = &a.signer {
        let sig = a.sig.clone().unwrap_or_else(|| sig_path(&a.archive));
        if !check_signature(&a.archive, &sig, signer, quiet)? {
            return Ok(ExitCode::from(2));
        }
    }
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
            eprintln!("error: {e}");
            return Ok(ExitCode::from(2));
        }
    };
    let progress = Arc::new(Progress::default());
    progress.total_bytes.store(archive.file_len(), Ordering::Relaxed);
    let meter = (!quiet && io::stderr().is_terminal()).then(|| Meter::start_verify(Arc::clone(&progress), "Verifying"));
    let rep = lode::verify::verify(&archive, Some(&progress.bytes_read));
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
    lode::sys::tune_allocator();
    let (quiet, cmd) = match parse_cli() {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lode: error: {e}");
            return ExitCode::from(2);
        }
    };
    let cancel = install_signal_handler();
    // Where damage stops a command, point to the commands that deal with it.
    let damage_hint = !matches!(cmd, Cmd::Verify(_) | Cmd::Repair(_) | Cmd::Salvage(_));
    let r: Result<ExitCode> = match cmd {
        Cmd::Create(a) => cmd_create(a, quiet, cancel).map(|_| ExitCode::SUCCESS),
        Cmd::Append(a) => cmd_append(a, quiet, cancel).map(|_| ExitCode::SUCCESS),
        Cmd::Extract(a) => cmd_extract(a, quiet, cancel).map(|_| ExitCode::SUCCESS),
        Cmd::List(a) => cmd_list(a).map(|_| ExitCode::SUCCESS),
        Cmd::Prune(a) => cmd_prune(a, quiet, cancel).map(|_| ExitCode::SUCCESS),
        Cmd::Compact(a) => cmd_compact(&a.archive, &a.keys, quiet, cancel).map(|_| ExitCode::SUCCESS),
        Cmd::Key(a) => cmd_key(a, quiet, cancel).map(|_| ExitCode::SUCCESS),
        Cmd::Sign(a) => cmd_sign(a, quiet).map(|_| ExitCode::SUCCESS),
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
            if e.is_cancelled() {
                eprintln!("lode: cancelled");
                return ExitCode::from(130);
            }
            eprintln!("lode: {e}");
            if damage_hint && e.is_corrupt() {
                eprintln!(
                    "lode: the archive is damaged. `lode verify` shows where and whether `lode repair` \
                     can fix it from its recovery data; `lode salvage` recovers every file still readable."
                );
            }
            ExitCode::FAILURE
        }
    }
}
