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

## Cryptography

Since 0.5, Lode uses its own implementations of the primitives it needs (BLAKE3, SHA-2,
BLAKE2b, XChaCha20-Poly1305, Argon2id, X25519, AES and bcrypt_pbkdf, in
`crates/lode-core/src/crypto`), so that it depends on no third-party code. They follow the
published specifications and are tested against the official test vectors, against the
libraries Lode used before (on thousands of random inputs), and against `ssh-keygen` and
archives written by earlier releases. They have not been audited independently.

Code that handles secrets is written to run in constant time: the X25519 ladder, field
arithmetic and tag comparisons have no secret-dependent branches or memory accesses.
Exceptions are by design or harmless: Argon2id's second half uses data-dependent memory
access as the standard specifies, and AES (used only to read a passphrase-protected SSH key
file on the local machine) uses table lookups.

## Supported versions

| Version | Supported |
|---|---|
| 0.5.x | ✅ |
| 0.1.x – 0.4.x | ❌ (please upgrade; archives stay compatible) |
