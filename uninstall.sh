#!/usr/bin/env bash
# Remove Lode and everything it created:
#   programs in ~/.local/bin, app menu entry, icons, the .lode file type,
#   the right-click menu, settings, caches, the build output in this folder,
#   and the dependencies that install.sh / run.sh installed for Lode
#   (recorded in ~/.local/share/lode/install.manifest).
# Your .lode archives are never touched.
#
# Options:
#   -y, --yes        do not ask for confirmation
#   --keep-deps      keep Rust and system packages that were installed for Lode
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/scripts/common.sh"

KEEP_DEPS=0
for arg in "$@"; do
  case "$arg" in
    -y|--yes) ASSUME_YES=1 ;;
    --keep-deps) KEEP_DEPS=1 ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) fail "Unknown option: $arg (see --help)" ;;
  esac
done
[[ $EUID -ne 0 ]] || fail "Run this as your normal user, not with sudo."

banner "uninstaller"

is_lode_binary() { [[ -x "$1" ]] && grep -q '^lode' <<<"$("$1" --version 2>/dev/null)"; }

# ── What is there ─────────────────────────────────────────────────────────
binaries=()
for b in "$BIN_DIR/lode" "$BIN_DIR/lode-gui"; do
  if is_lode_binary "$b"; then binaries+=("$b"); fi
done
integration=(
  "$DATA_HOME/applications/lode.desktop"
  "$DATA_HOME/icons/hicolor/scalable/apps/lode.svg"
  "$DATA_HOME/icons/hicolor/scalable/mimetypes/application-x-lode.svg"
  "$DATA_HOME/mime/packages/lode.xml"
  "$DATA_HOME/kio/servicemenus/lode-compress.desktop"
  "$DATA_HOME/man/man1/lode.1"
  "$DATA_HOME/bash-completion/completions/lode"
  "$DATA_HOME/zsh/site-functions/_lode"
  "$DATA_HOME/fish/vendor_completions.d/lode.fish"
  "$DATA_HOME/kio/servicemenus/lode-archive.desktop"
  "$DATA_HOME/kio/servicemenus/lode-other-archives.desktop"
)
present_integration=()
for f in "${integration[@]}"; do
  if [[ -e "$f" ]]; then present_integration+=("$f"); fi
done
dirs=()
for d in "$CONFIG_HOME/lode" "$CACHE_HOME/lode" "$STATE_HOME/lode" "$LODE_DATA"; do
  if [[ -e "$d" ]]; then dirs+=("$d"); fi
done
apt_deps=()
rustup_dep=0
if [[ -f "$MANIFEST" ]]; then
  while read -r kind what name; do
    if [[ "$kind" == dep && "$what" == apt && -n "${name:-}" ]] && pkg_installed "$name"; then
      apt_deps+=("$name")
    fi
    if [[ "$kind" == dep && "$what" == rustup && -x "$HOME/.cargo/bin/rustup" ]]; then
      rustup_dep=1
    fi
  done <"$MANIFEST"
fi
build_dir=""
if [[ -d "$LODE_ROOT/target" ]]; then build_dir="$LODE_ROOT/target"; fi

total=$(( ${#binaries[@]} + ${#present_integration[@]} + ${#dirs[@]} ))
if (( total == 0 )) && [[ -z "$build_dir" ]] && (( ${#apt_deps[@]} == 0 && rustup_dep == 0 )); then
  ok "Lode is not installed. Nothing to remove."
  exit 0
fi

section "This will remove"
for f in "${binaries[@]}"; do note "program       $f"; done
if (( ${#present_integration[@]} )); then note "desktop       app menu entry, icons, .lode file type, right-click menu, manual page, shell completions"; fi
for d in "${dirs[@]}"; do note "folder        $d"; done
if [[ -n "$build_dir" ]]; then note "build output  $build_dir"; fi
if (( ! KEEP_DEPS )); then
  if (( rustup_dep )); then note "dependency    Rust toolchain (installed by Lode's installer: ~/.rustup, ~/.cargo)"; fi
  if (( ${#apt_deps[@]} )); then note "dependency    system packages: ${apt_deps[*]}"; fi
fi
printf '\n    %sYour .lode archives are not deleted.%s\n\n' "$C_DIM" "$C_RESET"
if (( ! ASSUME_YES )) && ! ask "Uninstall Lode?" n; then
  ok "Nothing was changed."
  exit 0
fi

# ── Remove ────────────────────────────────────────────────────────────────
section "Removing"
gui=""
for candidate in "$BIN_DIR/lode-gui" "$LODE_ROOT/target/release/lode-gui"; do
  if is_lode_binary "$candidate"; then gui="$candidate"; break; fi
done
if [[ -n "$gui" ]]; then
  "$gui" integrate remove >/dev/null 2>&1 || warn "Some desktop integration files could not be removed."
fi
# Fallback (and double check) without the program.
for f in "${integration[@]}"; do rm -f -- "$f"; done
if [[ -f "$CONFIG_HOME/mimeapps.list" ]]; then
  sed -i -e '/^application\/x-lode=lode\.desktop;\{0,1\}$/d' -e 's/\(=\|;\)lode\.desktop;/\1/' "$CONFIG_HOME/mimeapps.list"
  # Lode's default-app setting may have created this file; drop it if it now
  # holds no associations at all.
  if ! grep -q '=' "$CONFIG_HOME/mimeapps.list"; then rm -f -- "$CONFIG_HOME/mimeapps.list"; fi
fi
if command -v update-mime-database >/dev/null && [[ -d "$DATA_HOME/mime/packages" ]]; then
  update-mime-database "$DATA_HOME/mime" >/dev/null 2>&1 || true
fi
if command -v kbuildsycoca6 >/dev/null; then kbuildsycoca6 >/dev/null 2>&1 || true; fi
ok "Removed the app menu entry, icons, file type and right-click menu"

if (( ${#binaries[@]} )); then
  for f in "${binaries[@]}"; do rm -f -- "$f"; done
  ok "Removed the programs"
fi

# Dependencies are removed before the manifest that lists them.
if (( ! KEEP_DEPS )); then
  if (( ${#apt_deps[@]} )); then
    note "Removing system packages needs your password (sudo)."
    if sudo apt-get remove -y -qq "${apt_deps[@]}"; then
      ok "Removed system packages: ${apt_deps[*]}"
    else
      warn "Could not remove: ${apt_deps[*]}"
    fi
  fi
  if (( rustup_dep )); then
    if "$HOME/.cargo/bin/rustup" self uninstall -y >/dev/null 2>&1; then
      ok "Removed the Rust toolchain"
    else
      warn "Could not remove Rust; run: rustup self uninstall"
    fi
  fi
fi

if (( ${#dirs[@]} )); then
  for d in "${dirs[@]}"; do rm -rf -- "$d"; done
  ok "Removed settings, caches and install records"
fi

if [[ -n "$build_dir" ]]; then
  rm -rf -- "$build_dir"
  ok "Removed the build output in this folder"
fi

section "Done"
ok "Lode has been uninstalled."
note "This source folder is still here; delete it yourself if you no longer need it."
echo
