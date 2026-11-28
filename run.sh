#!/usr/bin/env bash
# Build (if needed) and start Lode straight from this folder, without
# installing it. The setup wizard opens the first time.
#
#   ./run.sh                 open Lode
#   ./run.sh FILE.lode       open an archive
#   ./run.sh --help          all options of lode-gui
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/scripts/common.sh"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
  exit 0
fi

has_display || fail "No graphical session found. Run this from your desktop (KDE Plasma)."

BIN="$LODE_ROOT/target/release/lode-gui"
needs_build=0
if [[ ! -x "$BIN" ]]; then
  needs_build=1
elif find_cargo && [[ -n "$(find "$LODE_ROOT/crates" "$LODE_ROOT/assets" "$LODE_ROOT/Cargo.toml" "$LODE_ROOT/Cargo.lock" \
                              -newer "$BIN" -print -quit 2>/dev/null)" ]]; then
  needs_build=1   # sources changed since the last build
fi

if (( needs_build )); then
  banner "run $LODE_VERSION"
  ensure_cc
  ensure_rust
  build_lode
  echo
fi

exec "$BIN" "$@"
