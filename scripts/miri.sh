#!/bin/sh
# Run the pure-Rust modules of the library (lode-archive) under Miri, which detects undefined
# behaviour: out-of-bounds or dangling pointers, data races, invalid values.
# Its real targets are the modules with `unsafe` code (Argon2's lane memory,
# the volatile wipes, BLAKE3) and the multi-threaded paths (Argon2 lanes,
# parallel BLAKE3); the codecs, Reed–Solomon and parsers come along cheaply.
#
# Not run: system calls and FFI (sys, foreign, extract, scan, tmp: Miri cannot
# run them), and modules without unsafe code whose tests take hours under
# Miri: the chunker, the LCM codec, Reed-Solomon (whose 4-million-entry
# multiplication table alone takes Miri hours to build) and the zstd encoder
# (megabytes at every level). The fuzz targets cover those. Other tests too slow for Miri use smaller inputs there
# (`cfg!(miri)`) or say why they are skipped.
#
# Usage: scripts/miri.sh   (needs: rustup toolchain install nightly --component miri)
set -eu
cd "$(dirname "$0")/.."
cargo +nightly miri test -p lode-archive --lib -- \
    bytes:: catalog:: codec:: crypto:: blake3:: format:: zeroize:: zstd:: \
    --skip codec::legacy::lcm:: --skip zstd::encode::
