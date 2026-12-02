#!/bin/sh
# Run the pure-Rust modules of lode-core under Miri, which detects undefined
# behaviour: out-of-bounds or dangling pointers, data races, invalid values.
# Its real targets are the modules with `unsafe` code (Argon2's lane memory,
# the volatile wipes, BLAKE3) and the multi-threaded paths (Argon2 lanes,
# parallel BLAKE3); the codecs, Reed–Solomon and parsers come along cheaply.
#
# Not run: system calls and FFI (sys, foreign, extract, scan, tmp: Miri cannot
# run them), and modules without unsafe code whose tests take hours under
# Miri (the chunker, the LCM codec). Tests too slow for Miri use smaller
# inputs there (`cfg!(miri)`) or say why they are skipped.
#
# Usage: scripts/miri.sh   (needs: rustup toolchain install nightly --component miri)
set -eu
cd "$(dirname "$0")/.."
cargo +nightly miri test -p lode-core --lib -- \
    bytes:: catalog:: codec:: crypto:: blake3:: format:: rs:: zeroize:: zstd:: \
    --skip codec::cm::
