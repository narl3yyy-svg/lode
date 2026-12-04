# Fuzzing

Requires a nightly toolchain and `cargo-fuzz` (`cargo install cargo-fuzz`). Every
target runs for 10 minutes each night in CI (`.github/workflows/nightly.yml`), which keeps
the corpus between runs and uploads any input that crashes as an artifact.

```bash
cd fuzz
cargo +nightly fuzz run metadata    # header/trailer/record/catalog/index parsers
cargo +nightly fuzz run blocks      # codecs and filters (decode + exact round trips)
cargo +nightly fuzz run archive     # whole files through open/verify/salvage
cargo +nightly fuzz run zstd        # zstd decoder; both directions against libzstd
cargo +nightly fuzz run lcm         # the LCM decoder of earlier releases, round trips
cargo +nightly fuzz run filters     # x86/ARM64/delta filters, round trips
cargo +nightly fuzz run ssh         # OpenSSH public and private key parsers
cargo +nightly fuzz run rs          # Reed–Solomon: lose up to m shards, get the data back
cargo +nightly fuzz run repair      # damage corpus archives, repair, compare byte for byte
cargo +nightly fuzz run extract     # hostile entry lists extracted to disk: nothing outside changes
```

Differential targets compare Lode's own cryptography with the RustCrypto crates
(which only the fuzzer depends on):

```bash
cargo +nightly fuzz run crypto_aead     # XChaCha20-Poly1305 vs chacha20poly1305
cargo +nightly fuzz run crypto_x25519   # X25519, Ed25519 -> X25519 vs x25519-dalek, curve25519-dalek
cargo +nightly fuzz run crypto_aes      # AES-128/192/256 block, CTR, CBC, GCM vs aes, ctr, cbc, aes-gcm
cargo +nightly fuzz run crypto_hash     # SHA-256/512, BLAKE2b, BLAKE3 vs sha2, blake2, blake3
cargo +nightly fuzz run crypto_kdf      # Argon2id, bcrypt_pbkdf vs argon2, bcrypt-pbkdf
cargo +nightly fuzz run crypto_ed25519  # Ed25519 keys, signatures and verdicts vs ed25519-dalek
```

Seed `archive` with real archives for best coverage, e.g.
`mkdir -p corpus/archive && lode c corpus/archive/seed.lode some-dir`.
