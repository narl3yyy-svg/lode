#!/usr/bin/env bash
# Compare Lode with tar+zstd, tar+xz and 7z on a directory.
# Usage: scripts/bench.sh DIR [LODE_BINARY]
set -euo pipefail
src=${1:?usage: bench.sh DIR [lode-binary]}
lode=${2:-lode}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
src=$(cd "$src" && pwd)
name=$(basename "$src")

time_it() { local s e; s=$(date +%s.%N); "$@" >/dev/null 2>&1; e=$(date +%s.%N); echo "$e - $s" | bc; }
size() { stat -c%s "$1"; }
row() { printf '%-26s %12s B %8.2f s %8.2f s\n' "$1" "$2" "$3" "$4"; }

printf '%-26s %14s %10s %10s\n' tool size compress extract
cd "$(dirname "$src")"
if command -v zstd >/dev/null; then
  for l in 3 19; do
    c=$(time_it sh -c "tar cf - '$name' | zstd -$l -T0 > '$work/z$l.tar.zst'")
    mkdir "$work/xz$l"; x=$(time_it sh -c "zstd -dc '$work/z$l.tar.zst' | tar xf - -C '$work/xz$l'")
    row "tar+zstd -$l" "$(size "$work/z$l.tar.zst")" "$c" "$x"
  done
fi
if command -v xz >/dev/null; then
  c=$(time_it sh -c "tar cf - '$name' | xz -9 -T0 > '$work/a.tar.xz'")
  mkdir "$work/xx"; x=$(time_it sh -c "xz -dc '$work/a.tar.xz' | tar xf - -C '$work/xx'")
  row "tar+xz -9" "$(size "$work/a.tar.xz")" "$c" "$x"
fi
if command -v 7z >/dev/null; then
  c=$(time_it 7z a -mx9 "$work/a.7z" "$name")
  x=$(time_it 7z x -o"$work/x7" "$work/a.7z")
  row "7z -mx9" "$(size "$work/a.7z")" "$c" "$x"
fi
for mode in fast balanced smallest; do
  c=$(time_it "$lode" c -q --mode "$mode" "$work/$mode.lode" "$name")
  x=$(time_it "$lode" x -q "$work/$mode.lode" -C "$work/x-$mode")
  diff -r "$name" "$work/x-$mode/$name" >/dev/null || { echo "MISMATCH in $mode" >&2; exit 1; }
  row "lode --mode $mode" "$(size "$work/$mode.lode")" "$c" "$x"
done
