# Contributing to Lode

Thank you for helping. A few guidelines keep the project reliable:

1. **Correctness first.** Every codec, filter and parser needs round-trip and
   malformed-input tests. Changes to the archive format must update
   `docs/FORMAT.md` and keep older archives readable.
2. **Before submitting**, run:
   ```bash
   cargo fmt --all
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
3. **Fuzzing** (needs nightly): `cargo +nightly fuzz run <target>` in `fuzz/`.
4. **Benchmarks**: changes to compression must report results from
   `scripts/bench.sh` on representative data.

Lode is licensed under GPL-3.0-or-later; contributions are accepted under the same
license.
