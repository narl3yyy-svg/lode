# Contributing to Lode

Thank you for helping. A few guidelines keep the project reliable:

1. **Correctness first.** Every codec, filter and parser needs round-trip and
   malformed-input tests. Changes to the archive format must update
   `docs/FORMAT.md` and keep older archives readable.
2. **No dependencies in `lode-core` and `lode-cli`.** They use only the Rust standard
   library, so Lode can always be built and archives can always be read. CI checks this.
   The desktop app may use crates; they are shipped in the offline source bundle
   (`scripts/source-bundle.sh`).
3. **Never regenerate the golden corpus.** `crates/lode-core/tests/corpus` holds archives
   written by earlier releases; every release must read them exactly. New format features
   get new fixtures (`cargo test -p lode-core --test corpus -- --ignored generate` only
   writes missing ones).
4. **Before submitting**, run:
   ```bash
   cargo fmt --all
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
5. **Desktop app**: `./run.sh` builds and starts it from the source tree. For layout work,
   build with `--features screenshot` and run with `LODE_SHOT=out.png` (and optionally
   `LODE_SCENE=wizard:N|settings|result|result:fail|dialog:save|dialog:newfolder|create:ssh|unlock:ssh`) to render a screen to a PNG;
   `LODE_HOVER=x,y` places the mouse there to check hover effects.
6. **Fuzzing** (needs nightly): `cargo +nightly fuzz run <target>` in `fuzz/`.
7. **Benchmarks**: changes to compression must report results from
   `scripts/bench.sh` on representative data.

Lode is licensed under GPL-3.0-or-later; contributions are accepted under the same
license.
