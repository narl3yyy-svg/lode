# The Lode archive format, version 1

This document specifies the on-disk format written by Lode 0.1 and every
later release. It is normative and complete: an independent implementation
that follows it can read, write and repair archives compatible with the
reference implementation. Every algorithm is either a published standard
(cited) or specified here in full, in appendices A to C. `tools/lode-read.py`,
a Python reader written from this document alone, checks that claim in CI for
reading unencrypted archives; the gaps it found are fixed here. The reference
implementation (`crates/lode-core`) needs nothing but the Rust standard
library.

Standards used: BLAKE3 (its specification, 2020), Zstandard (RFC 8878),
XChaCha20-Poly1305 (RFC 8439 and draft-irtf-cfrg-xchacha), Argon2id
(RFC 9106), X25519 (RFC 7748), and for SSH keys the OpenSSH private key
format (PROTOCOL.key) with bcrypt_pbkdf.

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

Between the header and the current index, the records of earlier versions
may be interleaved with their header copies and trailers (section 9): at any
position of that span there is a record (record magic), a header copy (header
magic, total length as stored in it) or a trailer (128 bytes, trailer magic).

The **protected region** is bytes `0 .. protected_len`, ending with the first
trailer. Readers locate the archive from the end: the last 128 bytes are tried
as a trailer; if invalid, the file is scanned backwards for the trailer magic
and the most recent trailer whose index record verifies is used. This also
gives crash consistency for appends (section 9). A trailer is *valid* if its
magic and hash are right, its archive id equals the header's, and the record
at *index record offset* is a type-3 record of *index record length* bytes
(header included) whose hash verifies. If the header at offset 0 is damaged,
readers use the copy at *header copy offset* of a valid trailer.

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
version it implements, and must accept a higher format version otherwise.
Without key slots the header is 74 bytes (42 + the 32-byte checksum). The encrypted flag is set if and only if there is at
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

Sequence numbers identify records; they say nothing about position. Records
may appear in the file in any order, and a catalog may come before the data
records it refers to.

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
| 4 | codec parameter (store: 0; zstd: level, informational, any value; LCM: table bits 12–22) |
| 8 | raw length (≤ 256 MiB) |
| 4 | chunk count *n* |
| 36·n | chunk table: `id[32] ‖ length u32` per chunk |
| … | compressed data |

Codec 1 data is one Zstandard frame (RFC 8878) with the content size in its
header and no dictionary; any conforming decoder reads it. Codec 2 is LCM
(appendix A). The filters are specified in appendix B.

For codec 0 the stored data is exactly *raw length* bytes. The chunk table
and the fields before it are repeated in the index (section 3.4); the two
must be equal, and readers may reject a mismatch. A data record holds chunks
of many files, and its filter applies to all of them.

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

With 1 the data is one Zstandard frame (no dictionary) that decompresses to
exactly *raw length* bytes; readers must not depend on the frame recording
its content size. Writers store the body uncompressed when zstd does not make
it smaller. Readers should reject raw lengths above 16 GiB, or zstd data
claiming an expansion of more than 1000:1 when the raw length exceeds 1 MiB.

### 3.3 Catalog (raw content of a type-2 record)

```
u8      version (1)
varint  generation number (equals the number of the generation that lists
        this catalog; readers reject a mismatch)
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
  hard link:       bytes path of the linked entry: a *file* entry of the same
                   view, anywhere in it (often after the link)
  char/block dev:  varint rdev (Linux dev_t encoding)
varint  extended attribute count
        (bytes name, bytes value)*
```

Directories, FIFOs and whiteouts have no kind-specific field. All strings are
raw bytes; user and group names are usually UTF-8. Symlink targets are stored
verbatim and may be absolute or dangling; readers must not resolve or
rewrite them, and ignore a symlink's mode. `atime` is restored, `ctime` is
informational. A whiteout's other fields are zero and ignored. A hard-link
entry repeats its target's metadata (same inode); readers create hard links
after every file of the view exists, skip with a warning a link whose target
is not a file in the view, and may restore the target's contents as a copy
when the target itself is not being extracted. Entries appear in any order
(the reference writer stores directories, links and special files before
files, which it groups by extension); readers create missing parent
directories and must not rely on parents preceding children. If a catalog
lists a path twice, the later entry wins. Extended attribute names carry no
NUL terminator; values are arbitrary bytes; their order carries no meaning.
The reference reader restores them on files and directories, not on
symlinks.

A segment is either `u8 0, varint data-record seq, varint chunk index, varint
length` (a chunk) or `u8 1, varint length` (a hole, read as zeros and restored
sparse). The chunk index is 0-based in that record's chunk table, and the
length equals that chunk's length. Segment lengths must add up to `size`: a
file of size 0 has no segments, and holes may lie anywhere, including at the
end (the restored file has length `size`). Extended attributes include
POSIX ACLs (`system.posix_acl_access`, `system.posix_acl_default`), SELinux
labels (`security.selinux`) and file capabilities (`security.capability`).

### 3.4 Index (raw content of a type-3 record)

```
u8      version (1)
varint  next free sequence number: one more than the largest sequence number
        used in the file, this index record and superseded ones included
varint  generation count
  per generation:
    varint  number
    u8      flags: 0, or 1 = snapshot (replaces the view of earlier
            generations); any other value is an error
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

The record table lists every data and catalog record the archive uses, but
neither this index record nor superseded ones (nor header copies and
trailers). Writers list records in file order and generations by number;
readers must not rely on either order and sort generations by number. The
label may be empty.

The index record's own hash commits to every record hash and is therefore a
Merkle root of the archive; `lode info` prints it as *Root hash*.

Generation numbers increase from one generation to the next but need not be
contiguous: removing generations (`lode prune`) leaves gaps. A reader must
look generations up by number.

**View of generation g.** Take generations with number ≤ g in ascending order,
starting from the last one flagged *snapshot* (or the first). Apply their
catalogs in the listed order; a later entry replaces an earlier entry with the
same path, and a whiteout removes it. Each entry affects exactly its own
path: a whiteout or a replacement of a directory does not remove the entries
below it, and a directory need not be in the view for entries below it to
be. (The reference writer does not currently emit whiteouts; snapshot
generations express deletions.)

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

The index record length includes the record header. In the first trailer the
recovery fields are 0; the final trailer, written after the recovery section,
is identical except for them. *Latest generation number* is informational;
the index is authoritative.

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
encrypted ones, over the raw chunk bytes (decompressed and unfiltered). Chunks with equal ids are stored once (deduplication).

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

Key slots may be added, removed or replaced after creation; `DK` never
changes. The header and every header copy in the file carry the slots of
the time they were written, so a writer that removes a slot rewrites the
whole archive with one header copy (records may be copied unchanged, see
section 9).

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
with the Reed–Solomon code of appendix C over the stripe's shards in order. Parity shard *j* of stripe *s*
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

Removing generations uses the same procedure with no new data: the new index
lists only the kept generations (a kept generation whose view depended on a
removed one gets a new catalog with its complete view and the snapshot flag).
Rewriting an archive without unused data (compaction) produces an ordinary
archive; existing records may be copied unchanged, keeping their sequence
numbers, because their authentication does not depend on their offset.


---

## Appendix A. LCM, the context-mixing codec (codec 2)

Lode 0.1–0.5 wrote LCM blocks in their "smallest" mode; Lode 0.6 and later
only write `store` and `zstd` blocks. Readers must still decode codec 2.

LCM codes a block bit by bit, most significant bit of each byte first, with
a binary arithmetic coder driven by a model that predicts each bit. Encoder
and decoder run the same model, so this appendix specifies the model, the
coder and the order of every step. All arithmetic is on integers; `>>` on a
signed value rounds toward minus infinity (arithmetic shift); `clamp(x, a, b)`
limits x to [a, b]. The codec parameter `tb` (12 ≤ tb ≤ 22) sets table sizes;
Lode's encoder uses `clamp(bitlen(len) − 3, 12, 22)` where `bitlen(n)` is the
number of significant bits of max(n, 1).

**A.1 Helpers.**

```
h32(a, b) = let x = (a·0x9E3779B1) ^ ((b + 0x7F4A7C15)·0x85EBCA77)   (mod 2³²)
            let x = (x ^ (x >> 15))·0xC2B2AE3D
            x ^ (x >> 13)
SQ = [1,2,3,6,10,16,27,45,73,120,194,310,488,747,1101,1546,2047,
      2549,2994,3348,3607,3785,3901,3975,4024,4050,4068,4079,4085,4089,4092,4093,4094]
squash(d) = 4095 if d > 2047; 0 if d < −2047;
            else with w = d & 127, i = (d >> 7) + 16:
            (SQ[i]·(128 − w) + SQ[i+1]·w + 64) >> 7
stretch[p], p = 0..4095: the smallest d in −2047..2047 with squash(d) ≥ p,
            or 2047 if there is none.
dt[n], n = 0..1023: ⌊131072 / (2n + 3)⌋
```

**A.2 Adaptive counters.** A *dual slot* (u32) holds a fast 12-bit
probability `pf` (bits 31..20), a slow 15-bit probability `ps` (bits 19..5)
and a count `n` (bits 4..0); initial value `(2048 << 20) | (16384 << 5)`.
Update with bit y: `ps += ((y ? 32767 : 0) − ps)·dt[n] >> 16` (64-bit
product), `pf += ((y ? 4095 : 0) − pf) >> 2`, then `n = min(n + 1, 31)`
(dt[n] uses n before the increment).
A *match counter* (u32) holds a 22-bit probability `p` (bits 31..10) and a
count `n` (bits 9..0), initially `1 << 31`; update:
`p += ((y ? 2²²−1 : 0) − p)·dt[n] >> 16`, then `n = min(n + 1, 1023)` (again
with n before the increment).

**A.3 State.** `c0` = 1 followed by the bits of the current byte so far (1
at a byte start); `bpos` = bits so far (0..7); `c4` = the last four bytes
(newest in the low byte); `c8` = the four bytes before those; `hist` = all
bytes so far; `word`, `word_prev` (u32, initially 0); `line_start`,
`prev_line_start` (positions in `hist`, initially 0). Match model: table
`mtab` of 2^tb u32 (zeros), `mlen`, `mptr`, `mbyte` (0), `m_ok` (false).

Ten context tables `T[i]` of `2^min(CAP[i], tb)` dual slots, with
`CAP = [17, 22, 22, 22, 22, 22, 22, 22, 12, 20]`; `mask[i]` = size − 1.
Context hashes (recomputed after every byte, and once at the start):

```
col   = min(len(hist) − line_start, 255)
above = hist[prev_line_start + col] if prev_line_start + col < line_start, else 0
hash = [h32(1, c4 & 0xFF), h32(2, c4 & 0xFFFF), h32(3, c4 & 0xFFFFFF), h32(4, c4),
        h32(h32(6, c4), c8 & 0xFFFF), h32(7, word), h32(h32(8, word), word_prev),
        h32(9, (above << 8) | col), 0, h32(10, c4 & 0xFFFF0000)]
```

At `bpos` 0 and 4: `base[i] = (h32(hash[i], salt) << 4) & mask[i]` with
`salt = 0` at bpos 0 and at the very start, and `salt = c0` at bpos 4.

Mixer weights: `W1` of 4·256·22 and `W2` of 256·8·22 entries (i32, all 8192).
Match counters `M[0..64]`. Two APMs: `A1` with 256 contexts and `A2` with
65536, each context 33 u16 entries, entry j = `squash((j − 16)·128)·16`.

**A.4 Predicting one bit.**

1. `j = c0` if bpos < 4, else `(1 << (bpos−4)) | (c0 & ((1 << (bpos−4)) − 1))`.
   For each i: `idx[i] = base[i] | j`, e = `T[i][idx[i]]`;
   `s[2i] = stretch[(e >> 8) & 0xFFF]`, `s[2i+1] = stretch[e >> 20]`.
2. If `mlen > 0` and `m_ok`: `expected = (mbyte >> (7 − bpos)) & 1`,
   `mc = min(mlen, 15)·2 + expected`, `s[20] = stretch[M[mc] >> 20]`;
   otherwise `s[20] = 0` and there is no `mc`. `s[21] = 256`.
3. `mlb = 0` if not `m_ok`, else 0, 1, 2, 3 for mlen = 0, 1..15, 16..31, ≥ 32.
   Mixer 1 uses the 22 weights of `W1` at `(mlb·256 + c0)·22`, mixer 2 those
   of `W2` at `((c4 & 0xFF)·8 + bpos)·22`. With 64-bit dot products:
   `d1 = clamp(Σ s[k]·w1[k] >> 16, −2047, 2047)`, likewise `d2`;
   `pm1 = clamp(squash(d1), 1, 4095)`, `pm2 = clamp(squash(d2), 1, 4095)`,
   `pm = clamp(squash((d1 + d2) >> 1), 1, 4095)`.
4. APM refinement, for A1 with context `c0` and A2 with context
   `c0 | (c4 & 0xFF) << 8`: `v = stretch[pm] + 2048`, `lo = v >> 7`,
   `w = v & 127`; with `t` the context's 33 entries,
   `p = (t[lo]·(128 − w) + t[lo+1]·w) >> 11`; remember `t[lo + (w >> 6)]`
   for the update. Final `P = clamp((3·p1 + 5·p2 + 4) >> 3, 1, 4095)`: the
   probability, in 1/4096, that the bit is 1.

**A.5 Coding a bit** y with probability P. Coder state `x1 = 0`,
`x2 = 2³²−1` (u32); the decoder also keeps `x` (u32), the first four input
bytes read big-endian (bytes past the end read as 0). The compressed data is
the rest of the data body, without a length prefix; decoding stops after
*raw length* bytes. All shifts of x1, x2 and x keep 32 bits.
`xmid = x1 + ((x2 − x1)·P >> 12)` (64-bit product). The decoder sets
`y = 1 if x ≤ xmid`. Then `x2 = xmid` if y = 1, else `x1 = xmid + 1`. While
the top bytes of x1 and x2 are equal: the encoder outputs `x2 >> 24`; both
shift: `x1 = x1 << 8`, `x2 = (x2 << 8) | 255`, and the decoder sets
`x = (x << 8) | next input byte`. After the last bit the encoder outputs
`x1` as four big-endian bytes.

**A.6 Updating after bit y.**

1. Update every `T[i][idx[i]]` (dual slot) and, if there is an `mc`, `M[mc]`.
2. With `e1 = (y << 12) − pm1`: each mixer-1 weight
   `w = clamp(w + (s[k]·e1 >> 13), −2²², 2²²)`; mixer 2 likewise with
   `e2 = (y << 12) − pm2`.
3. Each APM: `t += ((y ? 65535 : 0) − t) >> 7` on the remembered entry.
4. `c0 = (c0 << 1) | y`, `bpos += 1`. If `m_ok`, `mlen > 0` and
   `(mbyte >> (8 − bpos)) ≠ c0`, set `m_ok = false`.
5. If bpos = 8: the byte b = `c0 & 0xFF` is complete; do A.7, then
   `c0 = 1`, `bpos = 0`, recompute the hashes and bases. Else if bpos = 4,
   recompute the bases.

**A.7 After each byte** b (with p = len(hist) after appending b):

1. Append b to `hist`; `c8 = (c8 << 8) | (c4 >> 24)`; `c4 = (c4 << 8) | b`.
2. If b is an ASCII letter or digit or b ≥ 0x80:
   `word = h32(word ^ lowercase(b), 0x5BD1E995)` (lowercase maps only A–Z;
   bytes ≥ 0x80 are unchanged); else if `word ≠ 0`:
   `word_prev = word`, `word = 0`. If b = 0x0A: `prev_line_start = line_start`,
   `line_start = p`.
3. If `mlen > 0`, `mptr < p − 1` and `hist[mptr] = b`: `mlen = min(mlen+1, 65535)`,
   `mptr += 1`; else `mlen = 0`.
4. If p ≥ 6: h = 0, then `h = h32(h, x)` for each of the last six bytes, oldest
   first; `slot = h & (2^tb − 1)`. If `mlen = 0`: `c = mtab[slot]`; if
   0 < c < p, let l be the number of equal bytes going backwards,
   `hist[c−1−k] = hist[p−1−k]` for k = 0.., stopping at 64 or at k = c; if
   l ≥ 6: `mlen = l`, `mptr = c`. Then `mtab[slot] = p`.
5. If `mlen > 0` and `mptr < p`: `mbyte = hist[mptr] | 256`, `m_ok = true`;
   else `mlen = 0`, `m_ok = false`.

## Appendix B. Filters

Filters are applied to each chunk separately, with positions counted from the
chunk's start; decoding undoes them after decompression.

**x86 (filter 1).** Scan positions i = 0, 1, … while i + 5 ≤ length. If the
byte at i is E8 or E9: read the little-endian u32 x at i+1 (as it is in the
input being transformed: the stored operand when decoding). If `x >> 24` is 00
or FF, replace it by y: `y = x + (i + 5)` when encoding, `x − (i + 5)` when
decoding (mod 2³²), then `y &= 0x01FFFFFF` and, if bit 24 of y is set,
`y |= 0xFE000000`. In either case continue at i + 5 (the four operand bytes
are never examined as opcodes). Otherwise continue at i + 1.

**arm64 (filter 2).** For every 4-byte aligned word w (little-endian) with
`w >> 26 = 0b100101` (the BL instruction) at chunk offset i: with `pc = i / 4`, replace the low
26 bits by `(imm + pc) mod 2²⁶` when encoding, `(imm − pc) mod 2²⁶` when
decoding. A trailing partial word is left alone.

**delta(n) (filter 3, parameter n = 1..16).** Encoding replaces each byte at
i ≥ n by `byte[i] − byte[i−n]` (mod 256), working from the end; decoding adds
`byte[i−n]` from the start.

## Appendix C. The Reed–Solomon code of the recovery section

Shards are byte strings of Z bytes (Z a multiple of 64). Each 64-byte block of
a shard holds 32 elements of GF(2¹⁶): the low bytes of elements 0..31, then
their high bytes. The code is the "Leopard" construction (Lin–Chung–Han
additive FFT over a Cantor basis); this appendix defines it completely.

**C.1 Field and tables.** GF(2¹⁶) with the polynomial `x¹⁶ + x⁵ + x³ + x² + 1`
(0x1002D). Let MOD = 65535, `addm(a,b)` = (a + b) folded once
(`s = a + b; (s + (s >> 16)) & 0xFFFF`), `subm(a,b)` likewise for a − b
(`d = a − b mod 2³²; (d + (d >> 16)) & 0xFFFF`). Logarithms are taken in the
Cantor basis
`B = [0x0001, 0xACCA, 0x3C0E, 0x163E, 0xC582, 0xED2E, 0x914C, 0x4012,
0x6C98, 0x10D8, 0x6A72, 0xB900, 0xFDB8, 0xFB34, 0xFF38, 0x991E]`:

```
state = 1; for i in 0..MOD: exp[state] = i; state <<= 1;
           if state ≥ 65536: state ^= 0x1002D
exp[0] = MOD
log[0] = 0; for i in 0..16: for j in 0..2^i: log[j + 2^i] = log[j] ^ B[i]
for i in 0..65536: log[i] = exp[log[i]]
for i in 0..65536: exp[log[i]] = i
exp[MOD] = exp[0]
mul(x, logm) = 0 if x = 0, else exp[addm(log[x], logm)]
```

Skew factors `skew[0..MOD]`:

```
temp[i] = 2^(i+1) for i in 0..15
for m in 0..15:
    step = 2^(m+1); skew[2^m − 1] = 0
    for i in m..15:
        s = 2^(i+1)
        for j = 2^m − 1, j + step, … while j < s: skew[j + s] = skew[j] ^ temp[i]
    temp[m] = MOD − log[mul(temp[m], log[temp[m] ^ 1])]
    for i in m+1..15: temp[i] = mul(temp[i], addm(log[temp[i] ^ 1], temp[m]))
for i in 0..MOD: skew[i] = log[skew[i]]
```

`logwalsh = log` with `logwalsh[0] = 0`, transformed by `fwht(·, 65536)`, where
`fwht(d, t)` is the Walsh–Hadamard transform modulo MOD: for dist = 1, 4, 16,
… while 4·dist ≤ 65536, for each r = 0, 4·dist, … below t, for each
o in r..r+dist with indices a = o, b = o+dist, c = o+2dist, e = o+3dist:
`s0 = addm(d[a], d[b]), d0 = subm(d[a], d[b]), s1 = addm(d[c], d[e]),
d1 = subm(d[c], d[e])`, then `d[a] = addm(s0, s1)`, `d[b] = addm(d0, d1)`,
`d[c] = subm(s0, s1)`, `d[e] = subm(d0, d1)`.

**C.2 Transforms** on a working array `W` of shards, applied elementwise.
`muladd(X, Y, logm)`: X ^= mul(Y, logm) for each element pair.

```
FFT(pos, size, trunc, delta):
    for dist = size/2, size/4, …, 1:
        for r = 0, 2·dist, … below trunc:
            logm = skew[r + dist + delta − 1]
            for i in r..r+dist: a = W[pos+i], b = W[pos+i+dist]
                if logm ≠ MOD: muladd(a, b, logm)
                b ^= a
IFFT(pos, size, trunc, delta): the same with dist = 1, 2, …, size/2, and in
    each pair first b ^= a, then (if logm ≠ MOD) muladd(a, b, logm)
```

**C.3 Rate.** With k original and m recovery shards and K, M the powers of
two at or above them: the code uses *high rate* if K > M, or K = M and k ≤ m;
otherwise *low rate*. (Lode requires k, m ≤ 65536 and min(K, M) + max(k, m)
≤ 65536.)

**C.4 Encoding.** Recovery shards are `W[0..m]` after:

- *High rate*, chunk C = M: `W` holds the originals at 0..k, padded with zero
  shards to a multiple of C. `IFFT(0, C, min(k, C), C)`; then for each further
  full chunk at c: `IFFT(c, C, C, c + C)`, `W[0..C] ^= W[c..c+C]`; for a final
  partial chunk with l = k mod C originals at c: `IFFT(c, C, l, c + C)` and the
  same XOR. Finally `FFT(0, C, m, 0)`.
- *Low rate*, chunk C = K: originals at 0..k, zeros to C. `IFFT(0, C, k, 0)`;
  copy `W[0..C]` to every further chunk below m; for each full chunk at c below
  m: `FFT(c, C, C, c + C)`; for a final partial chunk (m mod C = l > 0):
  `FFT(c, C, l, c + C)`.

**C.5 Decoding** (restoring lost originals; at least k shards survive).
Positions: high rate puts recovery shards at 0..m and originals at M..M+k
(E = M + k, the gap is m..M); low rate puts originals at 0..k and recovery
shards at K..K+m (E = K + m, the gap is k..K). Let N be the power of two at or
above E. `er[0..65536]` is 1 at every lost original or recovery position,
0 at every present one and 0 elsewhere, except: for high rate the gap
positions are 1; for low rate every position from E on is 1 (its gap stays
0). Evaluate the error locator: `fwht(er, E)` (high rate) or
`fwht(er, 65536)` (low rate), then `er[i] = addm(p mod 2¹⁶, p >> 16)` with
`p = er[i]·logwalsh[i]` for all i, then `fwht(er, 65536)`. Multiply each
present shard by `er[i]` (as a logarithm: mul(x, er[i])), zero the lost shards,
the gap and positions E..N; `IFFT(0, N, E, 0)`; take the formal derivative
(for i = 1..N−1: `W[i − w .. i] ^= W[i .. i + w]` with w the lowest set bit
of i); `FFT(0, N, E, 0)`; then each lost original at position q is
`mul(W[q], MOD − er[q])`.
