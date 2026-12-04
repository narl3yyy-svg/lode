<div align="center">

<img src="assets/lode.svg" alt="Lode icon: a layered archive block with a gold ore vein and a shard returning to its corner" width="128" height="128">

# Lode

**Deduplicating, self-healing, encrypted archives for Linux.**

One file. Every byte of metadata. Repairs itself.

[![CI](https://github.com/narl3yyy-svg/lode/actions/workflows/ci.yml/badge.svg)](https://github.com/narl3yyy-svg/lode/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/license-GPLv3-blue.svg)](LICENSE)
[![Rust 1.95+](https://img.shields.io/badge/rust-1.95%2B-orange.svg)](https://www.rust-lang.org)
[![Format: v1](https://img.shields.io/badge/format-v1%20%C2%B7%20documented-brightgreen.svg)](docs/FORMAT.md)

[Install](#install) · [Desktop app](#desktop-app) · [Quick start](#quick-start) · [Benchmarks](#benchmarks) · [How it works](#how-it-works) · [Format spec](docs/FORMAT.md)

</div>

---

Lode combines ideas that until now lived in separate tools into a single archive format:
**zstd compression with filters chosen per block**, **content-defined
deduplication** like borg and restic, **RAR-style recovery records** (on by default),
**authenticated encryption that hides file names**, and **full Linux metadata**. The archive
understands the data it stores, assumes the disk will eventually fail, and assumes someone
untrusted will eventually see the file.

```console
$ lode c project.lode project/
Archived 10594 files, 2546 dirs: 174.6 MiB → 17.6 MiB (9.92:1)
  deduplicated 81.6 MiB · unchanged 0 B · new 93.0 MiB
  recovery data 685.4 KiB

$ lode t project.lode
Recovery data: OK (4471 shards checked)
Content: OK (15 records, 13140 entries, 93.0 MiB verified)
```

## Highlights

| | |
|---|---|
| 🧠 **Adaptive compression** | One setting, nothing to choose: every block gets the treatment that works best for it. Strong zstd, branch-converting **x86/ARM64 filters** for executables, **delta filters** for raw tables and audio, and *store* for data that is already compressed. Decided by real trial compression, not guesswork. |
| ♻️ **Deduplication** | Content-defined chunking with BLAKE3 identifiers. Ten copies of a file, or this week's backup next to last week's, cost almost nothing. |
| 🛟 **Self-healing** | Interleaved Reed–Solomon recovery data (3 % by default) rebuilds damaged sectors, torn writes and bit rot in place with `lode repair`. Shard-level hashes find damage exactly. |
| 🔐 **Encryption** | XChaCha20-Poly1305 for every record, Argon2id for passwords, **SSH ed25519 keys** or X25519 public keys for write-only backup servers. File names, sizes and structure are encrypted too. Tampering is detected, never silently ignored. |
| 🐧 **Complete Linux metadata** | Permissions incl. setuid/sticky, owners (by name and id), nanosecond timestamps, symlinks, hard links, sparse files, device nodes, FIFOs, xattrs, **POSIX ACLs**, **SELinux labels** and **file capabilities**, by default. |
| 🗂️ **Generations & snapshots** | Append to an archive, or take incremental `--snapshot` backups. Unchanged files are not even re-read. Every earlier generation stays restorable until you `prune` it (by number, or with `--keep-daily`/`--keep-weekly`/… rules); `compact` then frees its space. |
| 📂 **Mount it** | `lode mount backup.lode ~/mnt`: browse, grep and copy straight out of the archive with FUSE. |
| 🩺 **Survives the worst** | When damage exceeds the recovery data, `lode salvage` scans for self-describing records and rescues every intact file, even with the index, trailer and header destroyed. |
| 🛡️ **Safe by construction** | Written in Rust. Extraction uses `openat(O_NOFOLLOW)` path walking: no zip-slip, no symlink escapes. Hostile archives are fuzzed against: they produce errors, never crashes. |
| 📖 **Open format** | Fully specified in [`docs/FORMAT.md`](docs/FORMAT.md), so anyone can write a compatible reader. |

## Benchmarks

78 MiB of files: Rust crate sources (5,700 files) plus six system programs (git, python,
perl, vim, gcc, ssh). 20-thread desktop CPU, warm cache. Lode archives include 3 % recovery
data unless noted. Every result was extracted and checked byte for byte against the
original.

| Tool | Size | Ratio | Compress | Extract |
|---|---:|---:|---:|---:|
| `tar` + `zstd -3` | 19.02 MiB | 4.10 : 1 | 0.10 s | 0.10 s |
| `tar` + `zstd -19` | 14.85 MiB | 5.24 : 1 | 9.3 s | 0.07 s |
| `tar` + `xz -9` | 13.98 MiB | 5.57 : 1 | 22.6 s | 0.45 s |
| `7z -mx9` | 13.08 MiB | 5.96 : 1 | 12.5 s | 0.48 s |
| **`lode`** | 17.85 MiB | 4.36 : 1 | 1.3 s | 0.16 s |
| **`lode -r 0`** (no recovery data) | 17.18 MiB | 4.53 : 1 | 1.3 s | 0.17 s |

* Lode is 6 % smaller than `zstd -3` **with** its recovery data, and extracts about as
  fast. The archive also deduplicates, can repair itself, and is checked file by file.
* xz and 7-Zip make smaller files, at 10–17 times the time and with slower extraction;
  they cannot repair damage or deduplicate. Lode has one setting for everything, made to
  be quick in both directions.

**Deduplication** (two copies of the same files, 156 MiB):

| Tool | Size | Time |
|---|---:|---:|
| `tar` + `zstd -19` | 29.72 MiB | 12.9 s |
| `7z -mx9` | 13.78 MiB | 30 s |
| **`lode`** | 17.81 MiB: **the second copy costs nothing** | **2.0 s** |

**Incremental backup:** after editing 20 source files, `lode a --snapshot` took
**0.07 s** and grew the archive by 393 KiB.

Reproduce with [`scripts/bench.sh`](scripts/bench.sh) on your own data.

## Desktop app

<div align="center">
<img src="docs/screenshots/create.png" alt="Lode: Create archive page" width="49%">
<img src="docs/screenshots/browse.png" alt="Lode: browsing an archive" width="49%">
</div>

A clean, modern desktop application for KDE Plasma (and other Linux desktops) with a dark and
light theme that follows your system:

* **Create archives** by dropping files on the window. Lode has one compression setting
  for everything and chooses the best method for each kind of data automatically. You choose the
  recovery data and how it is locked: a password (with a strength meter), an **SSH key**, or
  both. Every new archive is **read
  back from disk and verified** before Lode reports success, so a failing drive is caught
  immediately. The result is short and clear: a green check, the size before and after side by
  side, and buttons to open the archive or show it in its folder.
* **Opens other archives too:** zip, 7z, rar, tar (.gz, .xz, .zst, .bz2, …), single .gz/.xz/.zst
  files, ISO images, cpio, cab, deb, lha and more, through the system's libarchive (the same
  library KDE's Ark uses). Browse them, extract all or a selection, *Test* their checksums,
  and **Convert to .lode** to add recovery data, deduplication and verification. A converted
  password-protected archive keeps the same password. Extraction uses the same protections
  as `.lode` archives (no `../` or absolute paths, never writing through symlinks).
* **Your desktop's own file dialogs** (KDE's on Plasma, GNOME's on GNOME, through the XDG
  desktop portal) for adding files, saving and extracting. Where no portal runs, Lode's own
  dialogs take over, in the same look as the rest of the app, with your Desktop/Documents/
  Downloads folders and drives in the sidebar and a **New folder** button.
* **Browse archives** like folders, search them, open a file with a double-click, extract
  everything or just a selection, switch between saved versions, remove old ones and free their
  space (**Manage versions…**), change the passwords and keys of an encrypted archive
  (**Keys…**), and **Verify** or **Repair** with one click.
* **Right-click menu in Dolphin.** A **Lode** submenu offers
  *Compress here (.lode)*, *Compress with password…* and *Compress to…* on any files, and
  *Extract here*, *Extract to…*, *Open with Lode* and *Verify archive* on `.lode` files, and
  *Extract here*, *Extract to…*, *Open with Lode* and *Convert to .lode* on zip, 7z, rar, tar and
  other archives. It works in Dolphin and on the desktop.
  These quick actions run in a small progress window. *Extract here* is smart: an archive with a single
  folder is extracted as that folder, anything else goes into a new folder named after the archive.
* **Private by design.** With a password or key, file names, folders, sizes and dates are
  encrypted together with the contents: without it nobody can even see the list of files.
  Use *Protect with password or SSH key* when creating an archive, or *Compress with
  password…* in the right-click menu.
* **Lock with your SSH key.** Paste an `ssh-ed25519` public key, or load its `.pub` file
  from wherever you keep it, and choose *SSH key* or *Both*. Only the matching private key
  opens the archive, so there is no password to guess. When opening, you choose the private
  key file (Lode remembers where it is, never searches for keys and never copies them), and a
  key protected with a passphrase asks for that passphrase. With *Both*, either the password
  or the key opens it.
* **Opens where you work.** New windows, including *Open with Lode* and the right-click
  progress windows, open on the screen where you last used Lode instead of the first monitor,
  and the main window remembers its size.
* **First-run setup wizard** that explains what Lode does and lets you choose the recovery data
  and whether Lode is added to the app menu and the right-click menu. Everything can be changed
  later in **Settings**.

<div align="center">
<img src="docs/screenshots/created.png" alt="Lode: archive created and verified" width="32%">
<img src="docs/screenshots/encryption.png" alt="Lode: lock an archive with a password or an SSH key" width="32%">
<img src="docs/screenshots/wizard.png" alt="Setup wizard: welcome" width="32%">
</div>

## Install

### Kubuntu and other KDE Plasma systems (desktop app + command line)

```bash
git clone https://github.com/narl3yyy-svg/lode.git
cd lode
./install.sh
```

The installer checks for what Lode needs and offers to install anything that is missing: a C
compiler (`build-essential`), Rust 1.95 or newer (for your user only, via the official
[rustup](https://rustup.rs) installer), and FUSE 3 for `lode mount`. It then builds Lode and
installs it **for your user only, no root needed**:

| What | Where |
|---|---|
| `lode` (command line) and `lode-gui` (desktop app) | `~/.local/bin` |
| App menu entry, icon, `.lode` file type | `~/.local/share` |
| Right-click menu (only if you turn it on) | `~/.local/share/kio/servicemenus` |
| Settings | `~/.config/lode` |

Start **Lode** from the application menu. The setup wizard opens the first time.
Options: `./install.sh --yes` (no questions), `--context-menu` (enable the right-click menu
right away), `--no-launch`.

**Try it without installing:** `./run.sh` builds Lode in this folder and starts it (with the
setup wizard on first start). `./run.sh archive.lode` opens an archive directly.

**Uninstall:** `./uninstall.sh` removes the programs, the app menu entry, icons, file type,
right-click menu, settings, caches and the build output, plus the dependencies that the
installer installed for Lode. It records them in `~/.local/share/lode/install.manifest`, so
software you already had is never removed. Your `.lode` archives are never touched. Use
`--keep-deps` to keep Rust and the system packages.

### From a release download (no git, no internet needed to build)

Each [release](https://github.com/narl3yyy-svg/lode/releases) has
`lode-VERSION-source.zip`: the complete source together with every crate the desktop app
needs. Unpack it and run the installer as above:

```bash
unzip lode-0.7.1-source.zip
cd lode-0.7.1-source
./install.sh
```

The release also has a static `lode` binary (`lode-vVERSION-x86_64-linux.tar.gz`) for the
command line alone: unpack it and put `lode` anywhere on your `PATH`.

### Flatpak (any Linux)

`packaging/flatpak/build.sh` builds a Flatpak of the desktop app and the `lode` command
(`flatpak install --user packaging/flatpak/lode.flatpak`; run the command as
`flatpak run --command=lode io.github.narl3yyy_svg.Lode`). It may read and write your home
folder and removable drives. Inside the sandbox `lode mount` (FUSE) and the Dolphin
right-click menu are not available, and other archive formats open only if the runtime
provides libarchive.

### Command line only (any Linux)

```bash
cargo install --path crates/lode-cli          # Rust 1.85 or newer
```

This downloads nothing: the `lode` command and its library use only the Rust standard
library. Every release also has a ready-made static binary that runs on any x86-64 Linux.

`lode mount` needs FUSE 3 (`fusermount3`, package `fuse3`). To build without it:
`cargo install --path crates/lode-cli --no-default-features`.

`install.sh` also installs the manual page (`man lode`) and completions for bash, zsh and
fish; the static binary's archive carries them under `share/`. For a `cargo install`, write
them yourself, for example:

```bash
lode __generate man > ~/.local/share/man/man1/lode.1
lode __generate bash > ~/.local/share/bash-completion/completions/lode
lode __generate fish > ~/.local/share/fish/vendor_completions.d/lode.fish
lode __generate zsh > ~/.local/share/zsh/site-functions/_lode   # and add that folder to fpath
```

### What does "Recovery 3 %" mean?

Recovery data is extra information stored in the archive that lets Lode **repair** it if part
of the file gets damaged later: bad sectors on a disk, a dying USB stick or SD card, or a copy
that was interrupted. With 3 %, damage to up to about 3 % of the archive can be rebuilt with
*Repair*; the archive is about 3 % bigger. More is safer but larger: 3 % suits everyday use,
5–10 % long-term storage, and more for unreliable media. With 0 %, damage is still detected by
*Verify* but cannot be repaired. Small archives show a slightly higher value (for example
3.5 %) because some recovery data is always kept as a minimum.

### Why is my archive about the same size as the original (or a little bigger)?

Photos, videos, music, game data and other archives (zip, 7z, …) are **already compressed**. No
compressor can shrink them much: on such data zstd and xz save about 1 %. Lode notices this,
stores the data as it is (only spending effort where it pays off), and adds the recovery data
you chose. The archive is then about the original size plus that recovery data (3 % by default).
Lode's result window shows the size before and after, so you can see it at a glance.

### Lode and Ark

Lode can be your archive manager: choose it in *System Settings › Default Applications ›
Archive manager*, and archives open in Lode when double-clicked. The *Compress* submenu in the
right-click menu belongs to Ark (it is part of the Ark package) and stays as long as Ark is
installed. Lode adds its own *Lode* submenu next to it. To hide Ark's entries, uncheck them in
*Dolphin › Configure › Context Menu*, or uninstall Ark.

### Troubleshooting

* **Drag and drop / window icon on Wayland.** The windowing library Lode uses (winit 0.30)
  supports dropping files and window icons only on X11, so on a Wayland session Lode runs
  through XWayland (built into KDE Plasma and GNOME). winit 0.31, still in beta, adds both on
  Wayland; Lode will switch to native Wayland once its interface library moves to it. To force
  native Wayland anyway: `LODE_WAYLAND=1 lode-gui`.
* **The window does not open.** Lode draws with OpenGL and falls back to software rendering
  automatically, for example when there is no working GPU driver.
  To force software rendering: `LODE_RENDERER=software lode-gui`.
* **The right-click menu does not show up.** Make sure it is on in Lode › Settings, then restart
  Dolphin. The files are `~/.local/share/kio/servicemenus/lode-*.desktop`.
* **`lode` is not found in a terminal.** Log out and back in once after installing, so that
  `~/.local/bin` is added to your `PATH`.

## Quick start

```bash
# Create, list, extract
lode c project.lode ~/code/project
lode l -l project.lode
lode x project.lode -C ~/restore

# Encrypt with a password (file names are encrypted too)
lode c -e secrets.lode ~/Documents/taxes

# Encrypt to an SSH key; open with its private key (asks for its passphrase)
lode c -R ~/keys/laptop_ed25519.pub secrets.lode ~/Documents/taxes
lode x -i ~/keys/laptop_ed25519 secrets.lode -C ~/restore
lode c -e -R "ssh-ed25519 AAAA… friend@laptop" shared.lode ./photos   # password or key

# Verify everything: recovery data, checksums, decryption, every chunk
lode t backup.lode

# Repair damage in place, or rescue what is left of a wrecked archive
lode repair backup.lode
lode salvage backup.lode -C ./rescued

# Incremental backups: only changes are stored, all versions remain
lode c home.lode ~/
lode a --snapshot home.lode ~/        # tomorrow
lode l -g 1 home.lode                 # what it looked like on day one
lode x -g 1 home.lode -C /tmp/old
lode prune --keep-daily 7 --keep-weekly 4 --keep-monthly 12 --compact home.lode

# Browse without extracting
lode mount home.lode ~/mnt            # Ctrl-C to unmount

# Write-only backups: the server can create archives but not read them
lode keygen -o ~/.lode/backup.key     # prints the public key
lode c -R lodepk1… nightly.lode /srv/data
lode x -i ~/.lode/backup.key nightly.lode -C /restore

# Sign an archive with your SSH key; anyone with the public key can check it
lode sign backup.lode -k ~/.ssh/id_ed25519            # writes backup.lode.sig
lode verify backup.lode --signer ~/.ssh/id_ed25519.pub
lode info --root-hash backup.lode | ssh-keygen -Y verify -f allowed_signers -I me -n lode -s backup.lode.sig

# Change what opens an archive later (a laptop key, a new password)
lode key add secret.lode -R ~/.ssh/id_ed25519.pub
lode key passwd secret.lode
lode key list secret.lode

# Streams
lode c - ./dir | ssh host 'cat > dir.lode'
lode cat archive.lode path/in/archive.txt | less
```

Run `lode help <command>` or `man lode` for all options.

| Command | Alias | Purpose |
|---|---|---|
| `create` | `c` | Create an archive (`-` for stdout) |
| `extract` | `x` | Extract all or selected paths/globs |
| `list` | `l`, `ls` | List contents (`-l` for details, `-g N` for a generation) |
| `append` | `a` | Add a generation; `--snapshot` for backups |
| `prune` | | Remove generations (`-g N`, or `--keep-last/daily/weekly/monthly/yearly`); `--dry-run` shows what would go |
| `compact` | | Rewrite the archive with only the data its generations use (verified before it replaces the old file) |
| `info` | `i` | Statistics, codecs, encryption, generations, root hash (`--root-hash` alone) |
| `sign` | | Sign the root hash with an SSH ed25519 key, writing `ARCHIVE.sig` (OpenSSH SSHSIG) |
| `verify` | `t` | Full integrity check (`--physical` for a keyless fast check; `--signer KEY` also checks `ARCHIVE.sig`) |
| `repair` | | Rebuild damaged data from the recovery records |
| `salvage` | | Rescue intact files from an archive beyond repair |
| `protect` | | Add or resize recovery data (e.g. after streaming) |
| `cat` | | Write one file to stdout |
| `mount` | | Read-only FUSE mount |
| `keygen` | | Create an X25519 key pair (or use an SSH ed25519 key) |
| `key` | | `list`, `add` (`--password`, `-R KEY`), `remove SLOT`, `passwd [SLOT]`: change what opens an encrypted archive |

## How it works

```
files ─► scan ─► chunk ─► dedup ─► classify ─► group ─► filter+compress ─► encrypt ─► seal
        lstat   content   BLAKE3   magic,      per-     trial-selected     XChaCha20  Reed-Solomon
        xattrs  defined   ids      entropy     class    zstd /             Poly1305   recovery,
        ACLs    (gear)             ELF/PE      solid    x86 / delta /                 Merkle root
                                               blocks   store
```

**1. Scan.** Everything Linux cares about is recorded: see [Highlights](#highlights). Sparse
files are read with `SEEK_DATA`/`SEEK_HOLE` and stored as holes, and source access times are
left untouched where the kernel allows it (`O_NOATIME`).

**2. Content-defined chunking.** A gear rolling hash with FastCDC-style normalisation cuts
data at content-dependent boundaries (256 KiB average). Inserting a line at the top of a file
changes one chunk, not all of them. In encrypted archives the gear table is keyed, so chunk
sizes reveal nothing about the plaintext.

**3. Deduplication.** Each chunk is identified by BLAKE3 (keyed in encrypted archives); a
chunk already stored, in this generation or any earlier one, is referenced instead of stored.

**4. Classification and grouping.** Files are classified as text, binary, x86 or ARM64 code,
or already compressed. Same-class data is packed into semi-solid blocks, sorted by
extension. Blocks are 16 MiB, or as small as 4 MiB when there is little data, so that every
CPU core has a block to compress. You get most of the gain of solid compression, but damage stays local and a single
file can be read without decoding the whole archive.

**5. Codec selection.** Per block, by trial compression on samples:

| Data | Treatment |
|---|---|
| Already compressed (JPEG, video, zip...) | detected and stored, no CPU wasted |
| Executables | reversible x86 `CALL`/`JMP` or ARM64 `BL` address conversion, then compression |
| Raw tables, audio, images | delta filter (stride chosen by trial) |
| Everything else | zstd at level 12 |

Archives from Lode 0.1–0.5 may also contain blocks compressed with **LCM**, the context-mixing
compressor of their former "smallest" mode. Lode still reads them, and the format spec
describes LCM completely.

**6. Encryption.** A random data key per archive, wrapped in password slots (Argon2id, 256 MiB)
and/or X25519 public-key slots (Lode keys or SSH ed25519 keys). Every record is sealed with XChaCha20-Poly1305, bound to the
archive id, its type, sequence number and length, so records cannot be modified, reordered,
truncated or transplanted between archives without detection.

**7. Seal.** Each record carries a BLAKE3 hash; the index lists every record hash, and its own
hash is the archive's **root hash**, printed by `lode info`, which you can publish or sign
with an SSH key (`lode sign`, checked by `lode verify --signer` or `ssh-keygen -Y verify`). The
index, header and trailer are written so that a damaged or truncated archive can still be
opened at its last consistent state or salvaged record by record. Finally, the whole archive
is cut into shards, interleaved into stripes, and protected by Reed–Solomon parity (GF(2¹⁶),
O(n log n)). Because stripes are interleaved, a **contiguous** burst of damage up to roughly
the recovery percentage of the whole archive is repairable, while scattered damage is
repairable as long as no stripe loses more shards than it has parity.

More detail: [`docs/DESIGN.md`](docs/DESIGN.md) · normative spec: [`docs/FORMAT.md`](docs/FORMAT.md)

## Reliability and security

* **Crash-safe writes.** New archives are written to a temporary file and renamed into place
  only when complete. Appends keep the previous version readable if interrupted.
* **End-to-end verification.** Every chunk is verified against its BLAKE3 id on extraction.
  Corruption is reported, never silently written to disk.
* **Hostile input.** All parsing is bounds-checked and allocation-limited (no decompression
  bombs, no unbounded KDF parameters). The test suite includes property tests for every
  codec and filter and randomised corruption of plain and encrypted archives.
* **Safe extraction.** Absolute paths, `..`, NUL bytes and symlinked path components are
  refused; existing files are never overwritten unless you pass `--overwrite`.
* **Owners** are restored when running as root (or with `--same-owner`), mapped by user and
  group *name* first, as with tar.

Found a security issue? Please see [SECURITY.md](SECURITY.md).

## Built to last

An archive is only useful if something can still open it in twenty years. Lode is built so
that its source alone is enough:

* **No dependencies where it matters.** The archive library and the `lode` command use
  nothing but the Rust standard library. Lode carries its own implementations, written
  from the published specifications and checked against their official test vectors, of
  the following. The cryptography is also checked against the Project Wycheproof attack
  vectors, fuzzed against independent implementations, and tested for constant-time
  behaviour in the compiled code (see [SECURITY.md](SECURITY.md#cryptography)):
  - zstd (RFC 8878) and BLAKE3;
  - XChaCha20-Poly1305, Argon2id and X25519;
  - the OpenSSH key format;
  - the Reed–Solomon recovery code.
* **A complete specification.** [docs/FORMAT.md](docs/FORMAT.md) describes every byte and
  every algorithm, including the context-mixing codec of earlier releases, so another program can read
  `.lode` files from the document alone. This is tested: `tools/lode-read.py`, a reader in
  plain Python written from FORMAT.md without looking at Lode's code, must read the
  archives of the corpus and the archives the current `lode` writes exactly as `lode` does
  (on every push in CI).
* **Old archives keep working.** Archives written by earlier releases are kept in the
  repository (`crates/lode-core/tests/corpus`). Every build must extract them byte for byte,
  decrypt them and repair them after damage.
* **Builds without the internet.** Each release includes `lode-VERSION-source.zip` (and the
  same files as `.tar.xz`): the source plus that of every crate the desktop app's window
  toolkit uses. It builds with `cargo build --release --offline` (see `BUILDING-OFFLINE.md`
  inside).
  `rust-toolchain.toml` names the exact Rust release used; every Rust release stays
  downloadable from the Rust project.
* **A binary that runs anywhere.** The static `lode` binary attached to each release needs
  no libraries at all. Keep a copy next to your backups.

## Status and versioning

Lode is at **0.7.1**. Version 0.2 added the desktop app; 0.3 opens other archive formats; 0.4
locks archives with SSH keys; 0.5 removed every third-party dependency from the library and the
command line; 0.6 has one compression setting instead of three; 0.7 removes old versions, changes
passwords and keys after the fact, signs archives, and uses far less memory. The on-disk format is
**version 1** and
fully documented. Format changes before 1.0 will remain readable by newer releases or come
with a migration path. See [CHANGELOG.md](CHANGELOG.md).

### Roadmap

* **Lossless JPEG recompression** (DCT-domain re-encoding, ~20 % smaller, bit-exact)
* **Deflate recompression** for PNG/zip/gzip/PDF streams (*precomp*-style)
* Nautilus (GNOME Files) right-click integration
* Desktop app: mount from the browser
* Faster compression: SIMD match finding in Lode's zstd encoder

## Contributing

Issues and pull requests are welcome. Please run `cargo fmt`, `cargo clippy --all-targets`
and `cargo test --workspace` before submitting. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Lode is free software, licensed under the [GNU General Public License v3.0 or later](LICENSE).
