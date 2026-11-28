# Changelog

All notable changes to Lode are documented here. The project follows
[Semantic Versioning](https://semver.org/). The on-disk format has its own version
number, documented in [docs/FORMAT.md](docs/FORMAT.md).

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

[0.2.0]: https://github.com/narl3yyy-svg/lode/releases/tag/v0.2.0
[0.1.0]: https://github.com/narl3yyy-svg/lode/releases/tag/v0.1.0
