# The Lode archive format, version 1

This document specifies the on-disk format written by Lode 0.1. It is
normative: an independent implementation that follows it can read and write
archives compatible with the reference implementation.

Conventions: all integers are **little-endian**. `varint` is unsigned LEB128
(at most 10 bytes, value ≤ 2⁶⁴−1). `svarint` is a zig-zag encoded `varint`.
`bytes` is a `varint` length followed by that many bytes. `H(x)` is BLAKE3-256.
Offsets are absolute byte offsets from the start of the file.

## 1. File layout

```
Header                    offset 0
Record*                   data, catalog and (superseded) index records
Index record              the current index
Header copy               byte-identical copy of the header
Trailer                   128 bytes; ends the protected region
[ Recovery section ]      optional Reed–Solomon data (section 8)
[ Trailer ]               optional final trailer, a copy with recovery fields set
```

The **protected region** is bytes `0 .. protected_len`, ending with the first
trailer. Readers locate the archive from the end: the last 128 bytes are tried
as a trailer; if invalid, the file is scanned backwards for the trailer magic
and the most recent trailer whose index record verifies is used. This also
gives crash consistency for appends (section 9).

## 2. Header

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `89 4C 4F 44 45 0D 0A 1A` (`\x89LODE\r\n\x1a`) |
| 8 | 2 | format version (1) |
| 10 | 2 | minimum reader version (1) |
| 12 | 4 | total header length in bytes, including the checksum (≤ 65536) |
| 16 | 8 | flags; bit 0 = encrypted. Other bits must be 0 |
| 24 | 16 | archive id (random) |
| 40 | 2 | key slot count |
| 42 | … | key slots (section 7) |
| end−32 | 32 | `H(all preceding header bytes)` |

A reader must reject a header whose minimum reader version exceeds the
version it implements. The encrypted flag is set if and only if there is at
least one key slot.

## 3. Records

Every record is a 64-byte header followed by `payload_len` payload bytes.

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `F0 4C 52 45 43 0D 0A 00` |
| 8 | 1 | type: 1 = data, 2 = catalog, 3 = index |
| 9 | 1 | flags; bit 0 = payload encrypted. Other bits must be 0 |
| 10 | 6 | reserved, must be 0 |
| 16 | 8 | sequence number (unique within the archive) |
| 24 | 8 | payload length |
| 32 | 32 | `H(record header bytes 0..32 ‖ payload)` |

The hash lets any reader check every record without a key and lets salvage
tools find records by scanning for the magic.

**Encrypted payloads** are `nonce[24] ‖ ciphertext ‖ tag[16]` produced by
XChaCha20-Poly1305 with the record key (section 7), a fresh random nonce, and
associated data `archive_id[16] ‖ record header bytes 0..32`. This binds each
record to its archive, type, sequence number and length. Unencrypted payloads
are the body itself. The *body* is the plaintext payload.

### 3.1 Data body (type 1)

| Size | Field |
|---|---|
| 1 | body version (1) |
| 1 | codec: 0 = store, 1 = zstd, 2 = LCM |
| 1 | filter: 0 = none, 1 = x86, 2 = arm64, 3 = delta |
| 1 | filter parameter (delta stride 1–16, else 0) |
| 4 | codec parameter (zstd: level, informational; LCM: table bits 12–22) |
| 8 | raw length (≤ 256 MiB) |
| 4 | chunk count *n* |
| 36·n | chunk table: `id[32] ‖ length u32` per chunk |
| … | compressed data |

The sum of chunk lengths must equal the raw length. Decoding: decompress to
exactly *raw length* bytes, then undo the filter **separately on each chunk**
using chunk-local positions, then verify each chunk against its id (section
6). The raw block is the concatenation of the chunks.

### 3.2 Metadata body (types 2 and 3)

| Size | Field |
|---|---|
| 1 | version (1) |
| 1 | 0 = stored, 1 = zstd |
| 8 | raw length |
| … | data |

Readers should reject raw lengths above 16 GiB, or zstd data claiming an
expansion of more than 1000:1 when the raw length exceeds 1 MiB.

### 3.3 Catalog (raw content of a type-2 record)

```
u8      version (1)
varint  generation number
varint  entry count
Entry*
```

Entry:

```
u8      kind: 0 file, 1 dir, 2 symlink, 3 hard link, 4 char device,
              5 block device, 6 fifo, 7 whiteout (path deleted)
bytes   path: relative, '/'-separated, raw bytes; no empty, "." or ".."
        components, no NUL, no leading '/'
varint  mode & 0o7777 (permission, setuid, setgid, sticky bits)
varint  uid
varint  gid
bytes   user name (may be empty)
bytes   group name (may be empty)
3 × (svarint seconds, varint nanoseconds < 10⁹): mtime, atime, ctime
varint  source device     (informational; used to skip unchanged files)
varint  source inode      (informational)
kind-specific:
  file:            varint size, varint segment count, segments
  symlink:         bytes target
  hard link:       bytes path of the linked entry (an earlier file entry)
  char/block dev:  varint rdev (Linux dev_t encoding)
varint  extended attribute count
        (bytes name, bytes value)*
```

A segment is either `u8 0, varint data-record seq, varint chunk index, varint
length` (a chunk) or `u8 1, varint length` (a hole, read as zeros and restored
sparse). Segment lengths must add up to `size`. Extended attributes include
POSIX ACLs (`system.posix_acl_access`, `system.posix_acl_default`), SELinux
labels (`security.selinux`) and file capabilities (`security.capability`).

### 3.4 Index (raw content of a type-3 record)

```
u8      version (1)
varint  next free sequence number
varint  generation count
  per generation:
    varint  number
    u8      flags: 1 = snapshot (replaces the view of earlier generations)
    svarint creation time (Unix seconds)
    bytes   label (UTF-8)
    varint  catalog count, then varint catalog record seq*
varint  record count
  per record:
    u8      type
    varint  seq
    varint  file offset
    varint  total length (header + payload)
    [32]    record hash (as in the record header)
    data records only:
      varint raw length, u8 codec, u8 filter,
      varint chunk count, then (id[32], varint length)* (copy of the chunk table)
```

The index record's own hash commits to every record hash and is therefore a
Merkle root of the archive; `lode info` prints it as *Root hash*.

**View of generation g.** Take generations with number ≤ g in ascending order,
starting from the last one flagged *snapshot* (or the first). Apply their
catalogs in the listed order; a later entry replaces an earlier entry with the
same path, and a whiteout removes it.

## 4. Header copy and trailer

The header copy follows the index record. The 128-byte trailer:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `F0 4C 54 52 4C 0D 0A 00` |
| 8 | 2 | format version |
| 10 | 6 | reserved (0) |
| 16 | 16 | archive id |
| 32 | 8 | index record offset |
| 40 | 8 | index record length |
| 48 | 8 | header copy offset |
| 56 | 8 | protected length (end of the first trailer) |
| 64 | 8 | recovery section offset (0 = none) |
| 72 | 8 | recovery section length |
| 80 | 8 | latest generation number |
| 88 | 8 | reserved (0) |
| 96 | 32 | `H(trailer bytes 0..96)` |

## 5. Chunking

Chunk boundaries are content defined. With target size *A* (a power of two,
default 256 KiB), *min = A/4*, *max = 4A*, and a gear table *G* of 256 64-bit
words, a chunk starting at offset 0 of buffer *d* ends at the first *i* ≥ *min*
such that, with `h = 0` and `h = (h << 1) + G[d[i]]` (wrapping) evaluated from
`i = min`, the top `log2(A)+2` bits of *h* are zero while `i < A`, or the top
`log2(A)−2` bits are zero while `A ≤ i < max`; else at *max* or end of data.
Chunks never span files. For arm64 code, cuts that are not at end of file are
rounded down to a multiple of 4.

The gear table is the first 2048 bytes of the BLAKE3 XOF of keyed hash
`H_key(seed, "lode gear table")`, read as 256 little-endian `u64`. The seed is
derived as in section 7. Writers may choose any chunking; readers do not
depend on it.

## 6. Chunk identifiers

`id = H(chunk)` for unencrypted archives, `id = H_keyed(K_id, chunk)` for
encrypted ones. Chunks with equal ids are stored once (deduplication).

## 7. Encryption and key slots

A random 32-byte data key `DK` is generated per archive. Sub-keys are
`BLAKE3.derive_key(context, DK)` with the contexts:

| Key | Context string |
|---|---|
| record key | `lode 2026-11 v1 record encryption key` |
| chunk id key `K_id` | `lode 2026-11 v1 chunk identifier key` |
| gear seed | `lode 2026-11 v1 chunker gear seed` |

Unencrypted archives use `derive_key("lode 2026-11 v1 public chunker gear seed", "")`
as gear seed.

`DK` is stored wrapped in key slots; the AEAD associated data of a slot is
`"lode key slot v1" ‖ archive_id ‖ prefix`, where *prefix* is given below.
The wrapped key is `XChaCha20-Poly1305(KEK, nonce, DK)` = 32 bytes ciphertext
+ 16 bytes tag.

**Password slot** (type 1): `u8 1, u32 m_kib, u32 t, u32 p, salt[16],
nonce[24], wrapped[48]`. `KEK = Argon2id(password, salt, m_kib, t, p, 32 bytes,
version 0x13)`. Prefix = `u8 1 ‖ m_kib ‖ t ‖ p ‖ salt`. Readers must bound the
parameters (reference: m ≤ 4 GiB, t ≤ 64, p ≤ 64).

**Public-key slot** (type 2): `u8 2, ephemeral_public[32], nonce[24],
wrapped[48]`. The writer draws an ephemeral X25519 key, computes
`S = X25519(e, R)` with the recipient public key `R` (rejecting an all-zero
result), and `KEK = derive_key("lode 2026-11 v1 x25519 key wrapping", S ‖ E ‖ R)`.
Prefix = `u8 2 ‖ E ‖ R`.

An OpenSSH `ssh-ed25519` key can be used as `R`: the Ed25519 point is mapped to
its X25519 (Montgomery) u-coordinate, and the secret is the first 32 bytes of
SHA-512 of the Ed25519 seed, as in libsodium's `crypto_sign_ed25519_*_to_curve25519`.
Such a slot is an ordinary type 2 slot; it does not record which key was used.

Public keys are written as `lodepk1` + hex(key[32] ‖ checksum[4]), secret keys
as `lodesk1` + hex(…), where checksum is the first 4 bytes of
`H("lode key checksum" ‖ prefix ‖ key)`.

## 8. Recovery section

The protected region of length *L* is divided into *N = ⌈L/Z⌉* data shards of
*Z* bytes (the last one zero-padded), with
`Z = clamp(next_pow2(⌈L/65536⌉), 4096, 1 MiB)`. With
`K = min(1024, 64 MiB / Z)` there are `S = ⌈N/K⌉` stripes; stripe *s* holds
data shards `s, s+S, s+2S, …` (interleaving), i.e. `count(s) = ⌈(N−s)/S⌉`
shards, and `parity(s) = max(1, ⌈count(s)·ppm/10⁶⌉)` parity shards computed
with the Reed–Solomon code of `reed-solomon-simd` 3.x (GF(2¹⁶), Leopard
construction) over the stripe's shards in order. Parity shard *j* of stripe *s*
is stored at parity position `P_j + s`, where `P_j = Σ_{i<j} A_i` and `A_i` is
the number of stripes with more than *i* parity shards.

Layout from offset *L*:

```
RecoveryHeader(128) | Table | Parity shards (P·Z) | RecoveryHeader | Table
```

RecoveryHeader: magic `F0 4C 52 43 56 0D 0A 00`, u16 version 1, u16 0,
u32 Z, u64 L, u64 N, u64 S, u64 P, u32 ppm, u32 0, archive id[16],
u64 table length, 16 zero bytes, `H(bytes 0..96)`.

Table: one 16-byte entry per shard (N data shards, then P parity shards in
position order), each the first 16 bytes of `H(shard)` over the zero-padded
shard. Entries are grouped by 256; each group is padded to 256 entries and
followed by `H(group bytes)`, so the two table copies can repair each other
group by group.

## 9. Appending

To append a generation, a writer truncates the file to `protected_len`
(dropping recovery data and the final trailer, which leaves a valid archive),
writes new records after the old trailer, then a new index, header copy and
trailer, and finally new recovery data over the whole new protected region.
If interrupted, the previous trailer is found by the backward scan and the
previous version remains readable.
