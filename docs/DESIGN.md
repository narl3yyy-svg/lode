# Lode design notes

This document explains *why* Lode works the way it does. The byte-level format is in
[FORMAT.md](FORMAT.md).

## Goals

1. **Never lose data.** Assume disks rot, writes tear and transfers truncate. Detect all
   damage, repair what can be repaired, and rescue the rest.
2. **Never leak data.** Assume the archive will be seen by someone untrusted. Encrypt
   contents *and* names, and authenticate everything.
3. **Store as little as possible**, without making everyday use slow: fast by default,
   maximum ratio on request.
4. **Restore exactly what was there**, with all Linux metadata.
5. **Be an open, documented format**, not a trap.

## Architecture

```
crates/lode-core   library: format, chunker, classifier, codecs, crypto,
                   writer, reader, extractor, recovery, verify/salvage
crates/lode-cli    the `lode` binary and the FUSE filesystem
crates/lode-gui    the desktop app (egui): wizard, browser, Dolphin integration
fuzz/              cargo-fuzz targets for every parser and decoder
```

### A log of self-describing records

An archive is a header, a sequence of **records** (data blocks, catalogs, indexes), and
a trailer. Every record starts with a sync magic and carries a BLAKE3 hash of itself.
This one decision makes several features fall out naturally:

* **Salvage**: records can be found by scanning, even when the index is gone.
* **Append**: a new generation is just more records plus a newer index; old trailers act
  as checkpoints, so an interrupted append leaves the previous version readable.
* **Keyless verification**: anyone can check record hashes and recovery data without the
  password.
* **A Merkle root**: the index lists every record hash, so the index's own hash commits
  to the complete archive.

Catalog records (file metadata) are flushed every time a data block is sealed. File names
therefore sit next to the data they describe, and a truncated archive keeps the names of
everything that survived.

### Chunks, blocks and generations

Files are split into content-defined **chunks** (gear hash; FastCDC-style normalisation
narrows the size distribution). A chunk is stored once, however many files or generations
contain it. Chunks are packed into **semi-solid blocks** of 4–16 MiB per data class, in
extension-sorted order, which yields most of the ratio of fully solid archives (`tar.xz`)
while keeping random access and damage local to one block.

Why both chunks *and* blocks? Chunks are the right granularity for deduplication (small
enough to find shared data), blocks are the right granularity for compression (large
enough for context). Keeping them separate lets each be tuned independently.

### Prune and compact

Removing generations is split in two, like `git` and borg/restic do, and neither needs a
format change:

* **Prune** is logical. It appends a new index that lists fewer generations, through the
  same crash-safe path as appending. A kept generation that only listed changes against a
  removed one gets a new catalog with its complete view and becomes a snapshot, so every
  kept generation shows exactly what it showed before. Retention rules count independently
  (as in restic): a generation is kept if any rule keeps it.
* **Compact** is physical. It writes a new file next to the archive with the header (archive
  id, key slots) unchanged, copies data records whose chunks are all still used byte for
  byte (their encryption binds the archive id and sequence number, not the offset), rebuilds
  partly used blocks from the used chunks, so no data of a removed generation survives, and
  writes fresh catalogs, index and recovery data. Before replacing the old file it reads
  the new one back, verifies every record and compares every generation entry by entry,
  down to the chunk identifiers, so a bug or a disk error cannot lose data.

Until compaction, pruned data is still in the file (and in any copy of it); `lode prune`
says so and `--compact` does both in one go.

### Codec routing

Most archivers apply one algorithm to everything. Lode decides per block:

1. A cheap classifier (magic numbers, ELF/PE headers, text detection, entropy) assigns a
   class and decides which block a file joins.
2. A quick zstd-1 probe on samples detects incompressible data, which is stored as is.
3. Filters are chosen by trial on samples, and must win by 2 % to be used.
4. The block is compressed with zstd at level 12. Each block is compressed by one
   thread, so the block size follows the amount of data: 16 MiB once there is about
   16 MiB per thread, down to 4 MiB for smaller inputs, so that every core has work.

There is one setting, not a choice of modes, so there is nothing to choose and every
archive is made the same way. Lode 0.1–0.5 also had a fast mode (zstd-3) and a smallest
mode that tried LCM context mixing on every block, which made extraction as slow as
compression (1–3 MB/s per core); 0.6 removed both. Every archive they wrote still opens:
readers support every codec of format v1.

### LCM, the context-mixing compressor

Lode no longer writes LCM blocks (see above), but reads them, so it stays part of the
format and is specified in FORMAT.md, appendix A. Its decoder lives apart from the current
codecs, in `codec::legacy::lcm`; the compressor is compiled only for tests and with the
`lcm-encoder` feature (fuzzing, benchmarks), so the library cannot write LCM.

LCM predicts one bit at a time from ten context models plus a long-range match model:

| Model | Context |
|---|---|
| order 0–4, 6 | the previous 0, 1, 2, 3, 4, 6 bytes |
| word / bigram | the current word (case-folded), and the previous word too |
| column | the byte above in the previous line, plus the column (tables, code, logs) |
| sparse | bytes 3–4 back, skipping the last two (binary structures, machine code) |
| match | the byte that followed the last occurrence of the previous 6 bytes |

Each context model slot packs **two estimators into 32 bits**: a fast one (rate 1/4,
reacts to recent change) and a slow one (rate 1/(n+1.5) down to 1/32, precise on
stationary data). The mixer receives both in the logistic ("stretch") domain and learns
per context which to trust. That single change was worth about 6 % over single-rate
counters.

Two **gated linear mixers** (online gradient descent on coding cost) combine the 22
inputs. One selects its weight set by match length and partial byte, the other by the
previous byte and bit position. Their logits are averaged, then refined by two SSE stages
(order-0 and order-1), and coded by a 32-bit carry-less binary arithmetic coder.

The mixer learning rate was the most sensitive parameter: an initial version that was
about 10× too aggressive only matched zstd-19. Tuned, LCM is 15 % smaller than `xz -9` on
source code. On an x86-64 executable, even before its own x86 filter is applied, it is 11 %
smaller than `xz -9` and 3 % smaller than `xz --x86`.

All arithmetic is integer, so output is bit-identical everywhere. Decoding a hostile
stream cannot read out of bounds: all table indexes are masked, sizes are bounded by the
block header, and chunk hashes verify the result.

### Filters

* **x86**: `E8`/`E9` operands with a top byte of `00`/`FF` (25-bit displacements) are
  made absolute modulo 2²⁵. Mapping into the same 25-bit window keeps the "is this
  transformed?" test identical on decode, and *always* skipping the 4 operand bytes means
  encoder and decoder visit exactly the same opcode positions. A property test found a
  subtle reversibility bug in an earlier version that skipped operands only when it
  transformed them.
* **ARM64**: `BL` immediates at 4-aligned positions, modulo 2²⁶; trivially bijective. The
  chunker keeps ARM64 chunk boundaries 4-aligned so instructions stay aligned within
  chunks.
* **delta**: stride 1, 2 or 4, chosen by trial.

Filters run per chunk with chunk-local positions, so a deduplicated chunk filters
identically wherever it appears.

### Recovery data

The protected region is cut into shards (4 KiB–1 MiB, scaled with archive size) and
**interleaved** into stripes: stripe *s* holds shards *s, s+S, s+2S…*. Each stripe gets
Reed–Solomon parity over GF(2¹⁶) with an additive FFT (O(n log n); `crates/lode-core/src/rs.rs`, format appendix C).

* Interleaving spreads a contiguous burst of damage over all stripes, so bursts up to
  about the parity percentage *of the whole archive* are repairable. Bursts are what real
  storage failures look like.
* Per-shard BLAKE3 hashes turn damage into *erasures*, which Reed–Solomon repairs at full
  efficiency (one parity shard per bad shard; error *correction* without locations would
  need two).
* Parity shards are interleaved too, and the shard hash table is stored twice in
  checksummed groups, so the recovery data protects its own metadata.
* Generation and repair work in memory-bounded batches (≤ 256 MiB) with contiguous reads.

### Encryption

* Per-archive random data key, wrapped in password (Argon2id, default 256 MiB, t=3, p=4)
  and/or X25519 slots, like LUKS key slots. Adding recipients never weakens other slots.
  Slots can be added, removed or changed later (`lode key`). The data key stays the same, so
  data records are untouched, but the archive is rewritten as `compact` does: every append
  left a header copy with the slots of its time, and a removed password must not survive
  in one of them.
* SSH ed25519 keys are converted to X25519 (as `age` does), so an archive can be locked to
  a key people already have; the OpenSSH private key file, with its passphrase, opens it.
* Sub-keys via BLAKE3 `derive_key` with distinct contexts: record encryption, chunk ids,
  chunker gear table.
* XChaCha20-Poly1305 with random 192-bit nonces (no nonce-reuse risk across appends or
  machines). Associated data binds each record to the archive id, type, sequence number and
  length.
* **Keyed chunk ids and a keyed chunker**: without this, chunk boundaries and identical-chunk
  patterns would let an observer confirm whether a known file is in an encrypted archive.
* **Constant time where secrets are handled.** Secrets never decide a branch or a memory
  address (`crypto::ct` holds the helpers). This is checked on the compiled release build
  by running the cryptography under Valgrind with every secret marked undefined
  (`scripts/ctgrind.sh`), and statistically by timing (`tests/ct_timing.rs`). The
  exceptions (Argon2id's second half, Blowfish in bcrypt_pbkdf) are inherent to those
  algorithms; see SECURITY.md.

**What an observer without the key can see**: that it is a Lode archive, the archive id,
the number of key slots and their types, the number, types and sizes of records, and the
recovery layout. Everything else (names, sizes, metadata, contents, codec choices) is
encrypted.

### Signatures

`lode sign` signs the root hash (the index record's hash, a Merkle root over every record)
rather than the file: recovery data and header copies are outside it, so `lode repair` and
`lode protect` keep a signature valid, while any change to the contents or history does not.
The signed message is the hex root hash and a newline, exactly what `lode info
--root-hash` prints, in OpenSSH's SSHSIG format (namespace `lode`), so OpenSSH alone can
check it. Ed25519 is Lode's own (RFC 8032), on the field arithmetic X25519 already uses.

### Extraction safety

Paths are untrusted. Each component is opened with `openat(O_NOFOLLOW | O_DIRECTORY)`
from a directory descriptor of the destination, and absolute paths, `.`/`..` and NUL bytes
are rejected outright. A symlink in the destination, pre-existing or extracted, can
therefore never redirect a write. Files are created with `O_EXCL` unless overwriting is
requested. Metadata is applied in the order that preserves it: owner (which clears
capabilities), permissions, extended attributes, then times. Directory metadata is applied
last, deepest first, so read-only directories can still be filled.

### Desktop app and integration

The desktop app links the library directly; it never shells out to the CLI. Long operations run
on background threads that report through the same atomic progress counters the CLI uses, so
the window stays responsive and Cancel works everywhere.

Desktop integration is plain freedesktop files written per user (launcher, icon, a MIME type
with magic-number detection, and two KDE service menus that share one *Lode* submenu). The app
writes and removes them itself, so the wizard, Settings, `install.sh` and `uninstall.sh` all use
one implementation (`lode-gui integrate …`). Service menus point at the absolute path of the
running binary, and `install.sh` re-points them after installing.

The Flatpak (`packaging/flatpak`) uses the freedesktop runtime rather than the KDE one: the
app draws its own interface with egui and needs neither Qt nor GTK. It builds from the
offline source bundle, since Flatpak builds have no network. Inside the sandbox the app leaves
the host's desktop integration alone (the Flatpak exports its own launcher and file type), and
the command line is built without `lode mount`. An AppImage is not provided: its tools are
published only as rolling "continuous" builds that cannot be pinned, which does not fit a
project whose release must build from its own source bundle.

File dialogs go through the XDG desktop portal (`org.freedesktop.portal.FileChooser`), so
people get their desktop's dialog with its bookmarks and network places, and a sandboxed build
(Flatpak) gets file access through it. The D-Bus client is `zbus`, already in the build for
accessibility, so this adds no crates. Lode's own dialog stays as the fallback when no portal
answers (or with `LODE_FILE_DIALOG=own`).

The app keeps two small home-grown pieces where a crate would cost more than it saves: the
settings files are a TOML subset read and written by `kv.rs` (about 250 lines; any TOML reader
can read them), and `png.rs` (about 160 lines) writes the PNGs of the screenshot developer
feature. Replacing them would add serde, a TOML parser and an image crate to the vendored
source bundle for code that rarely changes.

The installer records every package it adds (including automatic dependencies, by diffing the
package list before and after) and whether it installed Rust. `uninstall.sh` removes exactly
that, so it can never remove software the user already had.

### Trade-offs

* The format is more complex than tar's, which is why it has a specification and an
  extensive test suite.
* One compression setting for everything: it is not the smallest possible archive (in the
  README's benchmark xz and 7-Zip are 19–24 % smaller, taking 10–17 times as long), but it
  is quick in both directions and needs no decisions.
* Recovery data protects against media damage, not deletion: keep backups in more than
  one place.
* Incremental snapshots skip files whose size, mtime, ctime, inode and device are unchanged
  (as borg does); `--rehash` disables this.
