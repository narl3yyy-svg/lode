# Security policy

Lode reads untrusted archives and protects confidential data, so security reports are
taken seriously.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private
vulnerability reporting instead: open the repository's **Security** tab and choose
**Report a vulnerability**. Include a description, affected versions and, if possible, a
proof-of-concept archive.

You can expect an acknowledgement within a few days. Fixes are released as soon as they
are ready and credited in the changelog unless you prefer otherwise.

## Scope

In scope: memory-safety issues, crashes or hangs on malformed archives, extraction
writing outside the destination, cryptographic weaknesses, ways to modify an encrypted
archive without detection, and leaks of plaintext or metadata from encrypted archives
beyond what `docs/FORMAT.md` documents (record count, types, sizes and the archive id are
visible by design).

## Untrusted input

Every parser and decoder that reads archive data is fuzzed every night in CI
(`fuzz/README.md` lists the targets): the record, catalog and index parsers, whole archives
through open, verify and salvage, the zstd decoder (also against libzstd), the LCM
decoder, the filters, the OpenSSH key parsers, Reed–Solomon, and repair of damaged
archives, which must restore every byte whenever it reports success. Inputs that crash are
kept as CI artifacts. The pure-Rust modules also run under Miri every night, which
detects undefined behaviour and data races.

`unsafe` code is limited to system calls, loading libarchive, SIMD and Argon2's shared lane
memory. Every block states why it is sound, which the compiler and Clippy enforce; the
desktop app forbids `unsafe` altogether.

## Removing data

`lode prune` removes generations from the archive's index, but their data stays in the
file until `lode compact` (or `prune --compact`) rewrites it. Compaction leaves nothing of
a removed generation in the new file: partly used blocks are rebuilt, not copied. Copies of
the archive made earlier (backups, synced copies) and disk blocks the old file occupied are
not affected; for those, only deleting the copies helps.

## Changing passwords and keys

`lode key` adds, removes and changes the passwords and public keys of an encrypted archive.
The archive's data key never changes, so a removed password or key only stops working for
the new file. Someone who kept a copy of the archive from before and knows a removed
password (or holds a removed key) can unwrap the data key from that copy, and the data key
opens the new file too, including anything added later. To lock someone out for good,
extract the archive, create a new one (it gets a new data key) and delete every old copy.

## Signatures

`lode sign` signs an archive's root hash with an SSH ed25519 key, in OpenSSH's SSHSIG
format with the namespace `lode`, so `ssh-keygen -Y verify` checks it too. The root hash is
the hash of the index record, which lists the hash of every record, so the signature covers
the archive's whole content and history. It does not cover the recovery data (so repairing
or resizing it keeps the signature valid) or the key slots in the header (so changing
passwords does not either; the contents cannot change without the root hash changing). A
signature shows who vouched for an archive's contents, not that the signer wrote them.
Signing is constant time in the key (checked by `scripts/ctgrind.sh`); Ed25519 is tested
against RFC 8032, the Wycheproof vectors and `ed25519-dalek`, and interoperates with
`ssh-keygen` in both directions.

## Cryptography

Since 0.5, Lode uses its own implementations of the primitives it needs (BLAKE3, SHA-2,
BLAKE2b, XChaCha20-Poly1305, Argon2id, X25519, Ed25519, AES and bcrypt_pbkdf, in
`crates/lode-core/src/crypto`), so that it depends on no third-party code. They have not
been audited independently. Instead, every change is checked in four independent ways:

1. **Test vectors.** The official vectors of each specification, and the
   [Project Wycheproof](https://github.com/C2SP/wycheproof) vectors for X25519,
   XChaCha20-Poly1305, ChaCha20-Poly1305, AES-GCM, AES-CBC and Ed25519 (1,781 cases of
   edge conditions and known attacks: low-order points, non-canonical encodings, forged
   and truncated tags, malleable signatures). They run with `cargo test` (`src/crypto/wycheproof.rs`).
2. **Differential fuzzing.** `fuzz/` compares every primitive with the RustCrypto crates
   (`chacha20poly1305`, `x25519-dalek`, `curve25519-dalek`, `ed25519-dalek`, `aes`, `aes-gcm`, `sha2`,
   `blake2`, `blake3`, `argon2`, `bcrypt-pbkdf`) on random inputs, every night in CI.
   Those crates are used only by the fuzzer, never by Lode itself.
3. **A constant-time checker on the compiled code** (`scripts/ctgrind.sh`, on every push
   in CI). It marks keys, passwords, plaintext and shared secrets as *undefined* in
   Valgrind's memcheck, which then reports every branch and memory address that depends
   on them, in the optimised machine code the compiler actually produced. Source review
   cannot see what the optimiser does; this can. A deliberately leaky function and the
   old table-based AES are both caught by it, which shows that the check works.
4. **Statistical timing tests** (`tests/ct_timing.rs`, the dudect method, every night in
   CI). They time each operation on fixed and random secret inputs and fail if the two
   can be told apart (|t| > 10). On the development machine all operations measure
   |t| < 3, while an early-exit comparison measures about 1,000.

**What runs in constant time.** X25519 (the ladder, the field arithmetic and the
conditional swaps), ChaCha20, Poly1305, tag comparisons, AES (the S-box is computed, not
looked up in a table), GHASH, SHA-2, BLAKE2b, BLAKE3 (also its AVX2 path),
and the encodings of secrets: hex in `lodesk1` key files and base64 in OpenSSH key files.
Masks pass through an optimisation barrier so the compiler cannot turn them back into
branches.

**What does not, by design.**
- Argon2id is data-independent only in its first half; its second half uses
  password-dependent memory access, as the standard specifies. This is what makes it
  resistant to GPU cracking, and the trade-off every Argon2id implementation makes.
- bcrypt_pbkdf (Blowfish), used only to open a passphrase-protected OpenSSH key on the
  user's own machine, looks up key-dependent S-boxes by design of the algorithm.
- The structure of an OpenSSH key file (field lengths, key type, the check words) is
  parsed with ordinary code. Only the key bytes themselves are handled in constant time.
- Debug builds check arithmetic for overflow, which adds branches. Release builds, which
  is what Lode ships and what the checker tests, have none.

The checks show the absence of the leaks they look for, on the machines they run on.
They are not a substitute for an independent audit, which is welcome.

## Supported versions

| Version | Supported |
|---|---|
| 0.6.x | ✅ |
| 0.1.x – 0.5.x | ❌ (please upgrade; archives stay compatible) |
