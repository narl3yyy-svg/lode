# shellcheck shell=bash
# Shared helpers for run.sh, install.sh and uninstall.sh. Sourced, not run.

LODE_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LODE_VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$LODE_ROOT/Cargo.toml" | head -n1)"

DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
CACHE_HOME="${XDG_CACHE_HOME:-$HOME/.cache}"
STATE_HOME="${XDG_STATE_HOME:-$HOME/.local/state}"
BIN_DIR="$HOME/.local/bin"
LODE_DATA="$DATA_HOME/lode"
MANIFEST="$LODE_DATA/install.manifest"
LOG_DIR="$CACHE_HOME/lode"

ASSUME_YES=0
# The desktop app (egui) needs this Rust version or newer.
MIN_RUST_MINOR=95

# ── Output ────────────────────────────────────────────────────────────────
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_RESET=$'\e[0m'; C_BOLD=$'\e[1m'; C_DIM=$'\e[2m'
  C_TEAL=$'\e[38;5;43m'; C_GOLD=$'\e[38;5;214m'; C_RED=$'\e[38;5;203m'; C_GREEN=$'\e[38;5;78m'
else
  C_RESET=""; C_BOLD=""; C_DIM=""; C_TEAL=""; C_GOLD=""; C_RED=""; C_GREEN=""
fi

banner() {
  printf '\n  %s◆ Lode%s %s%s%s\n' "$C_BOLD$C_TEAL" "$C_RESET" "$C_DIM" "$1" "$C_RESET"
  printf '  %s%s%s\n\n' "$C_DIM" "────────────────────────────────────────────" "$C_RESET"
}
section() { printf '\n  %s%s%s\n' "$C_BOLD" "$1" "$C_RESET"; }
step()    { printf '  %s→%s %s\n' "$C_TEAL" "$C_RESET" "$1"; }
ok()      { printf '  %s✔%s %s\n' "$C_GREEN" "$C_RESET" "$1"; }
warn()    { printf '  %s!%s %s\n' "$C_GOLD" "$C_RESET" "$1" >&2; }
fail()    { printf '\n  %s✖ %s%s\n\n' "$C_RED" "$1" "$C_RESET" >&2; exit 1; }
note()    { printf '    %s%s%s\n' "$C_DIM" "$1" "$C_RESET"; }

# ask "Question" y|n  → returns 0 for yes. Honors --yes (takes the default).
ask() {
  local q="$1" def="${2:-n}" hint reply
  if [[ "$def" == y ]]; then hint="[Y/n]"; else hint="[y/N]"; fi
  if (( ASSUME_YES )) || [[ ! -t 0 ]]; then
    [[ "$def" == y ]]; return
  fi
  printf '  %s?%s %s %s%s%s ' "$C_GOLD" "$C_RESET" "$q" "$C_DIM" "$hint" "$C_RESET"
  read -r reply || reply=""
  reply="${reply,,}"
  if [[ -z "$reply" ]]; then [[ "$def" == y ]]; return; fi
  [[ "$reply" == y || "$reply" == yes ]]
}

# run_logged "Message" logfile cmd...  — spinner while a long command runs;
# shows the end of the log if it fails.
run_logged() {
  local msg="$1" log="$2"; shift 2
  mkdir -p "$(dirname "$log")"
  : >"$log"
  if [[ -t 1 ]]; then
    "$@" >>"$log" 2>&1 &
    local pid=$! frames='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏' i=0 start=$SECONDS
    while kill -0 "$pid" 2>/dev/null; do
      printf '\r  %s%s%s %s %s(%ss)%s' "$C_TEAL" "${frames:i++%10:1}" "$C_RESET" "$msg" "$C_DIM" "$((SECONDS - start))" "$C_RESET"
      sleep 0.1
    done
    printf '\r\e[K'
    if wait "$pid"; then ok "$msg"; return 0; fi
  else
    step "$msg"
    if "$@" >>"$log" 2>&1; then ok "$msg"; return 0; fi
  fi
  printf '\n%s\n' "$(tail -n 25 "$log")" >&2
  fail "$msg failed. Full log: $log"
}

# ── Manifest: what the installer added, so uninstall removes exactly that ─
manifest_add() {
  mkdir -p "$LODE_DATA"
  touch "$MANIFEST"
  grep -qxF "$1" "$MANIFEST" 2>/dev/null || printf '%s\n' "$1" >>"$MANIFEST"
}
manifest_has() { [[ -f "$MANIFEST" ]] && grep -qxF "$1" "$MANIFEST"; }

# ── Prerequisites ─────────────────────────────────────────────────────────
CARGO=""
find_cargo() {
  # Prefer the user's rustup toolchain: it is current, while a distribution
  # package earlier in PATH may be too old.
  if [[ -x "$HOME/.cargo/bin/cargo" ]]; then CARGO="$HOME/.cargo/bin/cargo"
  elif command -v cargo >/dev/null 2>&1; then CARGO="$(command -v cargo)"
  else CARGO=""; fi
  [[ -n "$CARGO" ]]
}

rust_version_ok() {
  local v major minor
  v="$("${CARGO%/cargo}/rustc" --version 2>/dev/null || rustc --version 2>/dev/null)" || return 1
  v="${v#rustc }"; v="${v%% *}"
  major="${v%%.*}"; minor="${v#*.}"; minor="${minor%%.*}"
  (( major > 1 || (major == 1 && minor >= MIN_RUST_MINOR) ))
}

# Output is captured first: `cmd | grep -q` can fail with SIGPIPE under pipefail.
pkg_installed() { grep -q "install ok installed" <<<"$(dpkg-query -W -f='${Status}' "$1" 2>/dev/null)"; }

apt_install() {
  command -v apt-get >/dev/null 2>&1 || fail "Please install these packages with your package manager: $*"
  local missing=()
  for p in "$@"; do pkg_installed "$p" || missing+=("$p"); done
  (( ${#missing[@]} )) || return 0
  step "Installing ${missing[*]} (needs your password for sudo)"
  # Record every package that gets newly installed (including dependencies
  # apt pulls in), so uninstall.sh removes exactly those and nothing else.
  local before after
  before="$(dpkg-query -W -f='${Package}\n' 2>/dev/null | sort)"
  sudo apt-get update -qq && sudo apt-get install -y -qq "${missing[@]}" || fail "Could not install ${missing[*]}"
  after="$(dpkg-query -W -f='${Package}\n' 2>/dev/null | sort)"
  while IFS= read -r p; do
    if [[ -n "$p" ]]; then manifest_add "dep apt $p"; fi
  done < <(comm -13 <(printf '%s\n' "$before") <(printf '%s\n' "$after"))
  ok "Installed ${missing[*]}"
}

ensure_cc() {
  if command -v cc >/dev/null 2>&1; then ok "C compiler found"; return; fi
  warn "A C compiler is needed to build Lode (package build-essential)."
  ask "Install build-essential now?" y || fail "Cannot build without a C compiler."
  apt_install build-essential
}

ensure_rust() {
  if find_cargo && rust_version_ok; then
    ok "Rust found ($("${CARGO%/cargo}/rustc" --version | cut -d' ' -f2))"
    return
  fi
  if [[ -x "$HOME/.cargo/bin/rustup" ]]; then
    # rustup-managed Rust that is too old: update it.
    run_logged "Updating Rust to a current version" "$LOG_DIR/rustup.log" "$HOME/.cargo/bin/rustup" update stable
    CARGO="$HOME/.cargo/bin/cargo"
    rust_version_ok || fail "Rust is still older than 1.$MIN_RUST_MINOR after updating; run: rustup default stable"
    return
  fi
  if [[ -n "$CARGO" ]]; then
    warn "Your Rust ($("${CARGO%/cargo}/rustc" --version 2>/dev/null | cut -d' ' -f2)) is older than the 1.$MIN_RUST_MINOR Lode needs."
    note "A current version can be installed for your user only, next to it, without changing the system one."
  else
    warn "Rust is needed to build Lode."
    note "It will be installed for your user only with the official installer (rustup.rs)."
  fi
  ask "Install Rust now?" y || fail "Cannot build Lode without Rust 1.$MIN_RUST_MINOR or newer. See https://rustup.rs"
  local installer="$LOG_DIR/rustup-init.sh"
  mkdir -p "$LOG_DIR"
  if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    apt_install curl
  fi
  if command -v curl >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o "$installer" || fail "Download of the Rust installer failed."
  else
    wget -q --https-only -O "$installer" https://sh.rustup.rs || fail "Download of the Rust installer failed."
  fi
  run_logged "Installing Rust" "$LOG_DIR/rustup.log" sh "$installer" -y --profile minimal --no-modify-path
  rm -f "$installer"
  manifest_add "dep rustup"
  CARGO="$HOME/.cargo/bin/cargo"
  rust_version_ok || fail "The Rust installation did not succeed; see $LOG_DIR/rustup.log"
}

build_lode() {
  run_logged "Building Lode $LODE_VERSION (first build takes a few minutes)" "$LOG_DIR/build.log" \
    "$CARGO" build --release --locked --manifest-path "$LODE_ROOT/Cargo.toml" -p lode-archive-cli -p lode-gui
}

has_display() { [[ -n "${WAYLAND_DISPLAY:-}" || -n "${DISPLAY:-}" ]]; }
