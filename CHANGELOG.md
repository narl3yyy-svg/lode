# Changelog

All notable changes to Lode are documented here. The project follows
[Semantic Versioning](https://semver.org/). The on-disk format has its own version
number, documented in [docs/FORMAT.md](docs/FORMAT.md).

## [Unreleased]

## [0.7.1] - 2026-12-03

### Performance
- Compression is up to 2.4 times faster on data that compresses well (text, logs,
  CSV, databases, source code, programs). On every kind of real data tested, the
  archives come out the same size or slightly smaller. Lode's zstd encoder now
  finds matches with a binary tree sorted by content, instead of trying up to 64
  earlier positions one by one. A 1.1 GB text file now takes 38 s instead of 89 s.
- Data made of very few distinct byte values, like DNA sequences or mostly empty
  disk images, keeps the previous method, which is faster there.
- Every match the tree reports is measured again against the data before it is
  written, so the faster search cannot produce a wrong archive.
- Archives stay in the same format and stay readable by 0.7.0 and earlier.

  | MB/s (16 threads) | before | after | size |
  |---|---|---|---|
  | random-word text | 5.3 | 10.7 | −0.1 % |
  | CSV log | 7.5 | 13.7 | −3.3 % |
  | SQLite database | 7.9 | 10.7 | −1.7 % |
  | shared libraries | 35.5 | 47.0 | −0.1 % |
  | Rust source | 55.0 | 60.0 | −0.8 % |
  | icon themes (tar) | 81.0 | 92.1 | −0.8 % |

### Fixed
- An archive whose first bytes were damaged could be refused or misread, even
  though its recovery data could repair it.
  - With one flipped byte at the start, `lode extract` and the desktop app said
    "not a Lode archive". They now use the copy of the header that every archive
    keeps near its end.
  - With the first 512 bytes zeroed, the file was handed to libarchive, which took
    it for an empty tar archive, and `lode extract` reported success with 0 files.
    A file named `.lode` is now always read as Lode and gets an honest error.
- `lode repair` could report a rare kind of damage as repaired when it was not.
  This needed both copies of the recovery checksum table to be damaged, and the
  same change at the same place in two data shards of one stripe. With one parity
  shard per stripe (small archives, or a low recovery setting), such changes cancel
  out in the parity check. Repair then rebuilt the checksums from the damaged data,
  which made the damage permanent and hidden. Data that only parity can vouch for
  is now trusted only if the archive's own record checksums agree; otherwise it is
  reported as unrecoverable and left as it was. Found by the `repair` fuzz target.
- When damage stops `lode extract` partway through a file, the half-written file
  is removed instead of being left behind looking like the real one.
- Errors caused by damage now point to `lode verify`, `lode repair` and
  `lode salvage`.

### Testing
- A new fuzz target, `extract`, writes hostile file lists to disk, the kind a
  crafted archive could contain. It tries `..` and absolute paths, symlinks that
  point outside the destination with files, folders and links written through
  them, hard links to files outside, and names reused with a different kind. Each
  list is extracted twice under every overwrite policy, and the target checks that
  nothing outside the destination was created, changed or removed. It runs every
  night with the other targets.
- A new test runs the same tricks on every build, including the hard-link and
  replaced-link cases.

## [0.7.0] - 2026-12-02

### Security
- AES no longer uses lookup tables. A table indexed by secret bytes can leak them
  through the processor cache; the S-box is now computed in constant time. GHASH,
  hex decoding of `lodesk1` keys, base64 decoding of OpenSSH keys, the key checksum and
  the check for an all-zero X25519 result are now constant time as well. AES is used
  only to open a passphrase-protected OpenSSH key; no archive data was affected.
- A constant-time checker (`scripts/ctgrind.sh`) runs on every push. It runs the
  cryptography under Valgrind with every secret marked, and fails on any branch or
  memory access that depends on a secret in the compiled release build.
- Statistical timing tests (`tests/ct_timing.rs`), the Project Wycheproof test vectors
  (1,571 cases), and differential fuzz targets that compare every primitive with the
  RustCrypto crates. The fuzzer and timing tests run every night. Lode itself still has
  no dependencies. See SECURITY.md.

### Added
- `lode prune` removes generations: by number (`-g N`, repeatable) or with retention rules
  (`--keep-last`, `--keep-daily`, `--keep-weekly`, `--keep-monthly`, `--keep-yearly`, which
  count independently, as in restic). `--dry-run` shows what would be removed. Kept
  generations show exactly what they showed before.
- `lode compact` rewrites an archive with only the data its generations use, so removed
  generations free their space and leave nothing behind. It keeps the archive id, key slots
  and recovery setting, and checks the new archive in full before it replaces the old one.
  `lode prune --compact` does both.
- Desktop app: **Manage versions…** next to the version switcher removes versions and frees
  their space, or compacts.
- `lode key list|add|remove|passwd` changes what opens an encrypted archive after it was
  created: add a password or a public key (`-R`, Lode or SSH), remove a slot, change a
  password. It refuses to remove the last slot, and (unless `--force`) one whose removal
  would lock out the key you are using. The archive is rewritten and verified, so a removed
  password leaves no trace in old header copies; the contents and the data key stay the
  same. Copies made before still open with the old password (see SECURITY.md).
- Desktop app: **Keys…** in the archive browser does the same.
- `lode sign ARCHIVE -k SSH_KEY` signs the archive's root hash with an SSH ed25519 key
  (OpenSSH SSHSIG format, namespace `lode`), writing `ARCHIVE.sig`. `lode verify --signer
  KEY [--sig FILE]` checks it, and so does `ssh-keygen -Y verify` with
  `lode info --root-hash`. Repairing or resizing the recovery data keeps a signature valid.
  Lode's own Ed25519 is checked against RFC 8032, Wycheproof (210 cases), `ed25519-dalek`
  (fuzzing) and `ssh-keygen` in both directions, and its signing is constant time.
- `tools/lode-read.py`: an independent reader for unencrypted archives in plain Python
  (plus `zstandard`), written from FORMAT.md without looking at Lode's code, to prove the
  specification is complete. CI checks that it reads the corpus and archives the current
  `lode` writes exactly as `lode` does.
- A manual page (`man lode`) and bash, zsh and fish completions, generated from the same
  tables as `--help` by `lode __generate man|bash|zsh|fish`. `install.sh` installs them,
  `uninstall.sh` removes them, and the static binary's release archive carries them.
- The library and the command line are ready for crates.io as `lode-archive` and
  `lode-archive-cli` (the names `lode`, `lode-core` and `lode-cli` belong to other
  projects): metadata, a versioned dependency between them, warning-free documentation for
  docs.rs, and a CI check that both package and build on their own. The library is still
  imported as `lode` and the command is still `lode`; inside the workspace, use
  `cargo … -p lode-archive` / `-p lode-archive-cli`. (Not published yet.)
- Library: `prune::{plan, prune, compact}`, `keyslots`, `sshsig`, `crypto::ed25519`,
  `recovery::ppm`, `reader::root_hash`, `reader::Archive::credentials`,
  `ssh::parse_private_ed25519`, `ssh::SshPublic::ed25519`.

### Changed (desktop app)
- File dialogs are now your desktop's own (KDE, GNOME…), through the XDG desktop portal.
  Lode's own dialogs remain the fallback when no portal runs (`LODE_FILE_DIALOG=own` forces
  them). No new dependency: the D-Bus client was already in the app.

- A Flatpak (`packaging/flatpak`, built by `build.sh` and every night in CI): the desktop
  app and the command line on the freedesktop runtime, built offline from the source
  bundle. Inside it, the app leaves the host's desktop integration to the Flatpak.
- Native Wayland stays opt-in (`LODE_WAYLAND=1`): winit 0.30, which the interface library
  uses, has no drag and drop or window icons on Wayland. winit 0.31 (beta) adds both.

### Documentation
- FORMAT.md, corrected and completed where writing that reader showed gaps: a hard link's
  target may come after the link (the text said "earlier"); what a valid trailer is and
  which header to fall back to; that header copies and trailers of earlier versions lie
  between records; that records may appear in any order; what "next free sequence
  number" means and which records the index lists; the exact rules for empty files, holes,
  symlinks, whiteouts, entry order and extended attributes; and several details of the
  LCM codec (Appendix A) and the filters (Appendix B).

### Fixed
- Desktop app: the SSH public key used for one archive no longer shows up for the next.
  The key box is emptied after an archive is created and after an extraction, and keys
  are no longer saved in the settings file; keys earlier versions saved there are removed
  when the app starts.
- `lode repair` could make damage permanent. When the damage also hit the same part of
  both copies of the recovery table, the data it describes could not be checked, yet
  repair rebuilt the recovery data from it and reported success. Such data is now first
  compared with the stored parity; when that is not possible, repair reports the part as
  beyond repair and changes nothing. `lode verify` always caught the damage itself.
- `lode repair` found no recovery data when both copies of the recovery header were
  damaged. It now rebuilds the header from the archive's trailer and repairs as usual.
  Both problems were found by the new `repair` fuzz target.

### Performance
- Lode uses much less memory. Peak memory on a 717 MiB folder (20 threads):

  | | before | after |
  |---|---|---|
  | `lode extract` | 873 MiB | 264 MiB |
  | `lode extract`, encrypted | 911 MiB | 260 MiB |
  | `lode verify` | 637 MiB | 243 MiB (and about 10 % faster) |
  | `lode create` | 870 MiB | 641 MiB |
  | desktop app, extracting | 1022 MiB, all kept afterwards | 420 MiB, back to 170 MiB |

  Creating and extracting run at the same speed as before.
  Records are read, checked, decrypted and decoded in place instead of copied at each
  step; a block stored as is becomes its own output. Extraction and verification run as
  many blocks at once as fit in 512 MiB, and extraction keeps a block only until its last
  use instead of filling the archive's cache (now 64 MiB, was 512 MiB, which the desktop
  app kept for as long as an archive was open). Compression no longer copies a block that
  needs no filter, and recovery data is computed in smaller batches.
- Large buffers go straight back to the system when freed (glibc otherwise kept hundreds
  of MiB in per-thread pools), and the desktop app returns free memory after every job.
- Valgrind finds no memory leaks in any command. The one thread that ran for a program's
  whole life, watching for Ctrl-C, is gone: the signal handler sets the flag itself.
  Extraction now waits for its read-ahead thread, so nothing keeps reading the archive
  after an extraction ends or fails.

### Changed
- SECURITY.md lists 0.7.x as the supported version.
- Fuzzing runs every night in CI: every target for 10 minutes, keeping its corpus. New
  targets cover the zstd decoder (also against libzstd in both directions), the LCM
  decoder, the filters, the OpenSSH key parsers, Reed–Solomon, and repair of damaged
  archives.
- Miri checks the pure-Rust modules every night (`scripts/miri.sh`).
- Fewer `unsafe` blocks (the secret wipes share one helper; the `Vec`, `String` and
  FUSE code needs none), every remaining one documented, enforced by
  `unsafe_op_in_unsafe_fn` and `clippy::undocumented_unsafe_blocks`. The desktop app
  forbids `unsafe`.
- Library: the LCM decoder moved to `codec::legacy::lcm` (it was `codec::cm`); its
  compressor is compiled only with the new `lcm-encoder` feature, since Lode no longer writes
  LCM. The roadmap no longer lists creating zip and tar archives: Lode converts to `.lode`.
- Library: `crypto::ct` (constant-time helpers). `aes::Aes::gcm_open` takes the
  associated data.

## [0.6.2] - 2026-11-30

### Fixed
- Progress no longer stops at 100 % while work is still going on. After the files are
  archived, the desktop app and the command line show *Adding recovery data* with its own
  bar, then *Saving to disk*, and the desktop app shows *Checking the new archive* while it
  reads the new archive back. On a 2 GB file these steps took several seconds with no
  sign of progress.
- Extracting a single compressed file (`.gz`, `.xz`, `.bz2`, `.zst`) showed only a
  spinner labelled "deriving keys and reading the index", because such a file does not
  record its size. The bar now follows how much of the compressed file has been read.
  The same applies to *Test* and to opening other formats.
- *Convert to .lode* showed only a spinner for the whole job. It now shows the
  unpacking, the archiving and the checking, each with a bar.
- The command line shows a progress meter when extracting other formats (zip, 7z, tar, …).
- The progress of sparse files (disk images, some game files) stopped short of 100 %,
  because their holes were not counted. A mostly empty 32 MB file ended at about 6 %.
- Time left is shown in minutes and hours for long jobs, instead of thousands of seconds.

### Changed
- Library: `writer::Progress` has a `stage` (`writer::Stage`) with `stage_done` and
  `stage_total`. `verify::verify` takes the counter to add to (`Option<&AtomicU64>`).
  `foreign::test` and `ForeignExtract` take an `input_progress` counter, and
  `foreign::list_with_progress` and `recovery::protect_with_progress` are new.

## [0.6.1] - 2026-11-29

### Changed
- Desktop app: in the *Extract to* and *Save archive* dialogs, **+ New folder** moved from
  the top bar to the bottom left, where it replaces the hint text.

## [0.6.0] - 2026-11-29

### Removed
- **The fast and smallest modes.** Lode has one compression setting: strong zstd after
  the best filter for each block. There is nothing to choose, in the desktop app or on
  the command line.
  - Command line: `--mode`, `--fast`, `--smallest` and `--level` are gone.
  - Library: `codec::Mode`, `codec::CodecSettings` and `WriteOptions::codec` are gone.
  - Archives made in those modes still open, verify, extract and repair: every codec of
    format v1 is still read, including LCM context mixing.

### Changed
- Compression uses every CPU core on small and medium inputs too. Each block is
  compressed by one thread, so the block size now follows the amount of data: 16 MiB as
  before once there is about 16 MiB per thread, down to 4 MiB below that. On a 93 MB set of
  source code and programs, creating an archive takes 1.3 s instead of 3.4 s on 20
  threads, and the archive is 1.4 % larger. The format is unchanged.

### Added
- Every release has `lode-VERSION-source.zip`: the same files as the `.tar.xz` (the
  source with every crate the desktop app needs, building without internet access).
  Release notes come from this changelog.

### Fixed
- Desktop app: a `.lode` archive without encryption could not be opened (since 0.4.0).
  *Open an archive…*, double-clicking, dropping it on the window, the recent list and
  the right-click *Extract here*, *Extract to…* and *Verify archive* all did nothing, with
  no error. Encrypted archives and other formats were not affected. An unexpected "wrong
  password" now always shows an error instead of being ignored.
- `lode help COMMAND` printed the general help instead of that command's options
  (since 0.5.0).

## [0.5.0] - 2026-11-29

### Changed
- **Lode no longer depends on third-party code for anything that touches archives.** The
  library and the `lode` command use only the Rust standard library (89 and 134 crates
  before; 0 now). Written for Lode, from the published specifications:
  - zstd compression and decompression (RFC 8878) and BLAKE3 (with an AVX2 path);
  - SHA-2, BLAKE2b, XChaCha20-Poly1305, Argon2id, X25519 and AES;
  - the OpenSSH private-key reader (every cipher `ssh-keygen` offers) with bcrypt_pbkdf;
  - the Reed–Solomon recovery code, producing exactly the recovery data of earlier
    releases;
  - the command-line parser, password prompt and the FUSE server behind `lode mount`.
- Archives are fully compatible in both directions: 0.4.1 reads, verifies and repairs
  archives made by 0.5.0 and the other way round. Sizes are the same or slightly smaller;
  Smallest mode is up to 8 % larger on binary data that context mixing does not suit.
- The desktop app draws with OpenGL only (the Vulkan renderer and its 70 crates are gone)
  and needs 216 crates instead of 342. Settings files and the logo no longer need
  parsing or SVG libraries.
- Binaries are smaller: `lode` 1.7 MB (was 3.2 MB), `lode-gui` 15 MB (was 26 MB).

### Added
- `docs/FORMAT.md` now specifies everything: the LCM context-mixing codec, the filters
  and the Reed–Solomon code are described completely, and the standards used are cited.
- A golden corpus of archives written by 0.4.1 (every codec, filter, encryption type,
  generations, recovery data) that every release must extract, decrypt and repair exactly.
- Each release includes `lode-VERSION-source.tar.xz`, which builds without internet
  access; `rust-toolchain.toml` pins the Rust release. CI builds it offline.

## [0.4.1] - 2026-11-28

### Changed
- Lode no longer looks in `~/.ssh` for keys. Keys can live anywhere, and you say where:
  - Creating: paste the public key or use *Load from file…* to read a `.pub` file. Picking
    a private key there is refused with a hint to choose the `.pub` file.
  - Opening: the unlock dialog has a *Private key* row with *Choose…*/*Change…*. Lode
    remembers the path of the chosen key (never the key itself) and asks for its
    passphrase when it has one.
  - Command line: pass the private key with `-i FILE`; nothing is tried automatically.

## [0.4.0] - 2026-11-28

### Added
- **Lock archives with an SSH key.** Any `ssh-ed25519` public key can encrypt an archive;
  the matching OpenSSH private key opens it, including keys protected with a passphrase.
  - Desktop app: *Protect with password or SSH key*, then choose *Password*, *SSH key* or
    *Both* (either one opens it). Paste one or more public keys, or click *+ id_ed25519* to
    add your own; each key is checked as you type and shown with its fingerprint.
  - Opening: if one of the ed25519 keys in `~/.ssh` opens the archive, it opens without a
    prompt; a passphrase-protected key asks for its passphrase. *Use a key file…* accepts
    OpenSSH private keys too.
  - Command line: `-R` takes `ssh-ed25519 …` keys or a file such as `~/.ssh/id_ed25519.pub`;
    `-i` takes OpenSSH private keys (asking for the passphrase); without `-i`, the keys in
    `~/.ssh` are tried.
  - The archive format is unchanged: an SSH key is stored as an ordinary public-key slot.
- New archives locked only to a public key are still read back and verified after creating.

## [0.3.2] - 2026-11-28

### Added
- **New folder** in the *Extract to* and *Save archive as* dialogs: name it, press Enter or
  *Create*. When extracting, the new folder is selected so the button reads
  *Extract into “name”*; when saving, Lode opens the new folder. Names with “/”, empty names
  and existing names are refused with a clear message; Escape closes the row only.

## [0.3.1] - 2026-11-28

### Fixed
- The password dialog could freeze (no typing, no clicks), most often with several Lode
  windows open: the password field asked for the keyboard focus on every frame, which on
  X11 kept the window from receiving its events. It now asks once (and again after a wrong
  password). The location field of the file dialog had the same problem.
- Long archive names ran out of the sidebar item; they are now cut with "…" (full name on
  hover). Long names in the archive header and the recent list are cut the same way.

### Changed
- New windows open on the screen where Lode was last used, centred on that spot, instead of
  always on the first monitor. This includes *Open with Lode* and the small windows from the
  right-click menu. The main window also remembers its size.
  (X11/XWayland; saved in `~/.local/state/lode/window.toml`.)
- Every button reacts to the mouse: outlined buttons light up with an accent outline, the
  accent button brightens with a soft ring, close buttons turn red, and the theme switch,
  breadcrumbs, check boxes (*Hidden files*, *Show password*) and recent archives highlight.
- The "Created" window is now short: a green check (the archive was read back and every file
  verified; details on hover) or a red cross, the original and archive size side by side with
  a change badge and bars to scale, and the buttons *Open archive*, *Show in folder*, *Done*.
  The right-click windows use the same layout and button names.
- Dialogs have more padding.

## [0.3.0] - 2026-11-28

### Added
- **Open other archive formats**: zip, 7z, rar, tar (.gz, .xz, .zst, .bz2, .lz4, …), single
  compressed files, ISO, cpio, cab, deb, rpm, lha, xar and more, through the system's
  libarchive (loaded at run time; no build dependency). Works in the desktop app (browse,
  search, extract all or a selection, Test, preview) and in `lode list` / `lode extract`.
  Password-protected zips are supported.
- **Convert to .lode** for other formats (app button and right-click), verified after writing;
  a password-protected original produces a password-protected `.lode`.
- Extraction of other formats uses the same safe writer as `.lode` archives: absolute paths
  are made relative, `..` entries and writes through symlinks are skipped with a warning.
- Right-click menu for other archive formats (Extract here, Extract to…, Open with Lode,
  Convert to .lode), and Lode registers those formats so it can be the system archive manager.
- `install.sh` checks for libarchive.

### Fixed
- The right-click menu did not appear for files on the Plasma desktop (only in Dolphin):
  desktop icons use `desktop:/` addresses, which the menu now accepts.

## [0.2.2] - 2026-11-28

### Changed
- The desktop app always uses Balanced compression: the Fast/Smallest choice is gone from the
  Create page, Settings and the setup wizard. (The `lode` command line keeps `--fast` and
  `--smallest` for scripts.)
- Settings now has a single *Recovery data* section; the *Defaults for new archives* and
  *Privacy* (always encrypt) sections were removed. Encrypt per archive with *Protect with a
  password* or *Compress with password…* in the right-click menu.
- The setup wizard's third step is now *Protect against damage* (recovery data).
- Nearly incompressible data (game data, media) gets a cheap fast pass instead of being stored
  raw whenever that still saves at least 0.5 %; a 883 MB game pack now ends up smaller than the
  original (before recovery data) at the same speed.

### Added
- Lode's own file dialog, matching the app's theme, for adding files and folders, saving,
  opening archives, choosing where to extract and picking key files: places sidebar with the
  XDG folders and mounted drives, back/up, editable location, multi-select, hidden files.
  The `rfd` dependency (and its D-Bus stack) is gone.
- Every new archive is read back from disk and fully verified before success is reported.
- The result window explains when files were already compressed and why the archive is about
  their original size.

### Fixed
- "1 files and 0 folders" wording, and a confusing ratio below 1:1, in result windows.
- A flaky test: its damage helper overwrote bytes with random values, which left a byte
  unchanged 1 time in 256 (so no damage existed to detect). It now always changes the bytes.

## [0.2.1] - 2026-11-28

### Fixed
- Dropping files onto the window did not work on Wayland sessions (the cursor showed a "not
  allowed" sign), and the window had a generic icon when started with `./run.sh`. The
  windowing library supports both only on X11, so Lode now runs through XWayland by default
  (`LODE_WAYLAND=1` forces native Wayland).
- The drop area's text overflowed its border once files were added; it is now drawn
  precisely centred, as a slim bar when files are listed, and highlights while dragging.
- Option labels on the Create page are aligned with the top of their row.

### Added
- **Privacy setting** "Always protect new archives with a password" (Settings, and the setup
  wizard). Compress here in the right-click menu then asks for a password first.
- The Create page states clearly that file names, folders, sizes and dates are hidden in
  encrypted archives; the Encrypted badge explains it on hover.
- Plain-language explanations of recovery data under each recovery slider and on the
  archive's Recovery badge.

### Changed
- Removed the WinRAR comparison from the setup wizard.

## [0.2.0] - 2026-11-28

### Added
- **Lode desktop app** (`lode-gui`), a clean, modern interface with dark and light themes:
  create archives by drag and drop (compression mode, recovery data, password with a strength
  meter), browse archives as folders with search, open files with a double-click, extract all
  or a selection, switch between versions, and verify or repair with one click.
- **First-run setup wizard** that explains Lode and sets default compression, recovery data,
  app-menu integration and the right-click menu.
- **Dolphin right-click menu** (KDE Plasma): a *Lode* submenu with *Compress here*,
  *Compress with password…*, *Compress to…*, *Extract here*, *Extract to…*,
  *Open with Lode* and *Verify archive*. Quick actions show a compact progress window.
- **`.lode` file type** with icon and magic-number detection; double-click opens Lode.
- **`install.sh`**, **`run.sh`** and **`uninstall.sh`**: per-user install with dependency
  checks; run from source with the wizard; complete removal including the dependencies the
  installer added (tracked in an install manifest) but never your archives.
- Rendering falls back from Vulkan to OpenGL to software rendering automatically.

### Changed
- Release binaries are built without debug symbols (`strip = true`).
- The desktop app needs Rust 1.95 or newer to build; the library and CLI still build with 1.85.

## [0.1.0] - 2026-11-28

First public release. Archive format version 1.

### Added
- **Archive format v1**: self-describing, hash-chained records; documented in
  `docs/FORMAT.md`.
- **Content-defined chunking** (gear hash, FastCDC-style normalisation) and
  **BLAKE3 deduplication** across files and generations.
- **Adaptive compression**: per-block codec selection by trial compression; zstd with
  long-distance matching; **LCM**, a new context-mixing compressor for `--smallest`;
  x86 and ARM64 branch filters; delta filters; automatic storing of incompressible data.
- **Encryption**: XChaCha20-Poly1305 records, Argon2id password slots, X25519
  public-key slots, keyed chunk ids and chunker; file names and metadata encrypted.
- **Recovery data**: interleaved Reed–Solomon parity (3 % by default), `lode repair`,
  duplicated recovery metadata.
- **Salvage**: rebuild an archive view from surviving records, `lode salvage`.
- **Full Linux metadata**: permissions, owners, nanosecond times, symlinks, hard links,
  sparse files, devices, FIFOs, xattrs, ACLs, SELinux labels, capabilities.
- **Generations**: `lode append`, incremental `--snapshot` backups that skip unchanged
  files, extraction of any earlier generation.
- **Safe extraction** with `openat(O_NOFOLLOW)` path walking and explicit overwrite policy.
- **FUSE mount** (`lode mount`), `lode cat`, streaming to stdout, `lode protect`,
  `lode keygen`, `lode info` with archive root hash.

[0.5.0]: https://github.com/narl3yyy-svg/lode/releases/tag/v0.5.0
[0.4.1]: https://github.com/narl3yyy-svg/lode/releases/tag/v0.4.1
[0.4.0]: https://github.com/narl3yyy-svg/lode/releases/tag/v0.4.0
[0.3.2]: https://github.com/narl3yyy-svg/lode/releases/tag/v0.3.2
[0.3.1]: https://github.com/narl3yyy-svg/lode/releases/tag/v0.3.1
[0.3.0]: https://github.com/narl3yyy-svg/lode/releases/tag/v0.3.0
[0.2.2]: https://github.com/narl3yyy-svg/lode/releases/tag/v0.2.2
[0.2.1]: https://github.com/narl3yyy-svg/lode/releases/tag/v0.2.1
[0.2.0]: https://github.com/narl3yyy-svg/lode/releases/tag/v0.2.0
[0.1.0]: https://github.com/narl3yyy-svg/lode/releases/tag/v0.1.0
