# Fuzzing

Requires a nightly toolchain and `cargo-fuzz` (`cargo install cargo-fuzz`).

```bash
cd fuzz
cargo +nightly fuzz run metadata    # header/trailer/record/catalog/index parsers
cargo +nightly fuzz run blocks      # codecs and filters (decode + exact round trips)
cargo +nightly fuzz run archive     # whole files through open/verify/salvage
```

Seed `archive` with real archives for best coverage, e.g.
`mkdir -p corpus/archive && lode c corpus/archive/seed.lode some-dir`.
