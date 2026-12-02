# Fuzzing

Requires a nightly toolchain and `cargo-fuzz` (`cargo install cargo-fuzz`).

```bash
cd fuzz
cargo +nightly fuzz run metadata    # header/trailer/record/catalog/index parsers
cargo +nightly fuzz run blocks      # codecs and filters (decode + exact round trips)
cargo +nightly fuzz run archive     # whole files through open/verify/salvage
```

Differential targets compare Lode's own cryptography with the RustCrypto crates
(which only the fuzzer depends on):

```bash
cargo +nightly fuzz run crypto_aead     # XChaCha20-Poly1305 vs chacha20poly1305
cargo +nightly fuzz run crypto_x25519   # X25519, Ed25519 -> X25519 vs x25519-dalek, curve25519-dalek
cargo +nightly fuzz run crypto_aes      # AES-128/192/256 block, CTR, CBC, GCM vs aes, ctr, cbc, aes-gcm
cargo +nightly fuzz run crypto_hash     # SHA-256/512, BLAKE2b, BLAKE3 vs sha2, blake2, blake3
cargo +nightly fuzz run crypto_kdf      # Argon2id, bcrypt_pbkdf vs argon2, bcrypt-pbkdf
```

Seed `archive` with real archives for best coverage, e.g.
`mkdir -p corpus/archive && lode c corpus/archive/seed.lode some-dir`.
