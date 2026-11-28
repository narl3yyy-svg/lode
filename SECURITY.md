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

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | ✅ |
