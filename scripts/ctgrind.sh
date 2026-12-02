#!/bin/sh
# Lode's constant-time checker: build crates/lode-core/tests/ctgrind.rs with
# --cfg lode_ctgrind and run it under Valgrind's memcheck, which reports every
# branch and memory address that depends on data marked secret. Then prove the
# checker works by running a deliberately leaky function, which must be caught.
#
# Usage: scripts/ctgrind.sh            (needs valgrind on PATH)
set -eu
cd "$(dirname "$0")/.."

export RUSTFLAGS="--cfg lode_ctgrind"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-target/ctgrind}"
# The release profile, as shipped, with line tables so reports name the line.
# (Debug builds add overflow checks: a branch after every addition, which on
# secret data is itself a leak. Release builds have none.)
export CARGO_PROFILE_RELEASE_DEBUG=line-tables-only CARGO_PROFILE_RELEASE_STRIP=false
VALGRIND="valgrind --tool=memcheck --error-exitcode=99 --error-limit=no --leak-check=no --track-origins=yes -q"

binary() {
    # --color never: CI sets CARGO_TERM_COLOR=always, which would wrap the line in escapes.
    cargo test --release -p lode-archive --test "$1" --no-run --color never 2>&1 | sed -n 's/.*Executable [^(]*(\(.*\))$/\1/p'
}

echo "== constant-time checks (release build)"
bin=$(binary ctgrind)
test -x "$bin" || { echo "build failed" >&2; cargo test --release -p lode-archive --test ctgrind --no-run; exit 1; }
$VALGRIND "$bin" --test-threads=1 -q

echo "== the checker catches a leak"
bin=$(binary ctgrind_selftest)
log=$(mktemp)
if $VALGRIND "$bin" --test-threads=1 -q > "$log" 2>&1; then
    cat "$log"
    echo "FAILED: a secret-dependent branch and table lookup went unnoticed" >&2
    exit 1
fi
grep -q "Conditional jump or move depends on uninitialised value" "$log" || { cat "$log"; echo "FAILED: branch not reported" >&2; exit 1; }
grep -q "Use of uninitialised value of size" "$log" || { cat "$log"; echo "FAILED: table lookup not reported" >&2; exit 1; }
rm -f "$log"
echo "   both leaks caught, as they should be"
echo "constant-time checks passed"
