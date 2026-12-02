# Contributing to Lode

Thank you for helping. A few guidelines keep the project reliable:

1. **Correctness first.** Every codec, filter and parser needs round-trip and
   malformed-input tests. Changes to the archive format must update
   `docs/FORMAT.md` and keep older archives readable.
2. **No dependencies in the library and the command line** (`crates/lode-core`, published as
   `lode-archive`, and `crates/lode-cli`, published as `lode-archive-cli`). They use only the Rust standard
   library, so Lode can always be built and archives can always be read. CI checks this.
   The desktop app may use crates; they are shipped in the offline source bundle
   (`scripts/source-bundle.sh`).
3. **Format changes go into docs/FORMAT.md first**, precisely enough to implement from the
   text alone; `tools/lode-read.py` (written from it, not from the Rust code) must keep
   passing `tools/test-lode-read.py target/debug/lode`.
4. **Never regenerate the golden corpus.** `crates/lode-core/tests/corpus` holds archives
   written by earlier releases; every release must read them exactly. New format features
   get new fixtures (`cargo test -p lode-archive --test corpus -- --ignored generate` only
   writes missing ones).
5. **Before submitting**, run:
   ```bash
   cargo fmt --all
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
6. **Desktop app**: `./run.sh` builds and starts it from the source tree. For layout work,
   build with `--features screenshot` and run with `LODE_SHOT=out.png` (and optionally
   `LODE_SCENE=wizard:N|settings|result|result:fail|dialog:save|dialog:newfolder|create:ssh|unlock:ssh`) to render a screen to a PNG;
   `LODE_HOVER=x,y` places the mouse there to check hover effects.
7. **Fuzzing** (needs nightly): `cargo +nightly fuzz run <target>` in `fuzz/` (targets
   are listed in `fuzz/README.md`; CI runs each for 10 minutes every night).
8. **`unsafe` code** needs a reason: system calls, the libarchive bridge, SIMD and the
   Argon2 lane memory have one. Every block carries a `// SAFETY:` comment saying why it
   is sound (enforced by `clippy::undocumented_unsafe_blocks`), and unsafe functions put
   each unsafe operation in its own block (`unsafe_op_in_unsafe_fn`). The desktop app
   forbids `unsafe` entirely. CI also runs the pure-Rust modules under Miri every
   night (`scripts/miri.sh`), which detects undefined behaviour and data races in them.
9. **Cryptography** changes must pass `scripts/ctgrind.sh` (constant time, needs
   Valgrind); see SECURITY.md.
10. **Releases** bump `version` in the workspace `Cargo.toml` and the `lode-archive` version
    under `[workspace.dependencies]` together (CI checks they match), and add a CHANGELOG
    section. The manual page and completions are generated from the command tables in
    `crates/lode-cli/src/main.rs`; there is nothing to edit by hand.
11. **Benchmarks**: changes to compression must report results from
   `scripts/bench.sh` on representative data.

Lode is licensed under GPL-3.0-or-later; contributions are accepted under the same
license.
