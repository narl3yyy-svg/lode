#!/usr/bin/env bash
# Install Lode for the current user (no root needed for Lode itself):
#   ~/.local/bin/lode        command-line tool
#   ~/.local/bin/lode-gui    desktop application
#   app menu entry, icon and the .lode file type
# The setup wizard opens on first start and offers the right-click menu.
#
# Options:
#   -y, --yes          accept the defaults without asking
#   --context-menu     also add Lode to Dolphin's right-click menu now
#   --no-launch        do not start Lode at the end
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/scripts/common.sh"

WANT_MENU=0
LAUNCH=1
for arg in "$@"; do
  case "$arg" in
    -y|--yes) ASSUME_YES=1 ;;
    --context-menu) WANT_MENU=1 ;;
    --no-launch) LAUNCH=0 ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) fail "Unknown option: $arg (see --help)" ;;
  esac
done

[[ "$(uname -s)" == Linux ]] || fail "Lode supports Linux only."
[[ $EUID -ne 0 ]] || fail "Run this as your normal user, not with sudo. It installs into your home folder."

banner "installer $LODE_VERSION"
if [[ -r /etc/os-release ]]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  ok "System: ${PRETTY_NAME:-Linux}"
fi
if [[ "${XDG_CURRENT_DESKTOP:-}" == *KDE* ]]; then
  plasma_version="$(plasmashell --version 2>/dev/null | awk '{print $2}' || true)"
  ok "Desktop: KDE Plasma${plasma_version:+ $plasma_version}"
else
  warn "Desktop: ${XDG_CURRENT_DESKTOP:-unknown}. Lode works here, but the right-click menu is made for KDE's Dolphin."
fi

section "Requirements"
ensure_cc
ensure_rust
if grep -q 'libarchive\.so\.13' <<<"$(ldconfig -p 2>/dev/null)"; then
  ok "libarchive found (for opening zip, 7z, rar, tar and other archives)"
else
  warn "libarchive is missing. It is needed to open zip, 7z, rar, tar and other formats."
  if ask "Install libarchive?" y; then
    if apt-cache show libarchive13t64 >/dev/null 2>&1; then apt_install libarchive13t64; else apt_install libarchive13; fi
  fi
fi
if command -v fusermount3 >/dev/null 2>&1; then
  ok "FUSE 3 found (for browsing archives as folders)"
else
  warn "FUSE 3 is missing. It is only needed for 'lode mount'."
  if ask "Install fuse3?" y; then apt_install fuse3; fi
fi

section "Build"
build_lode

section "Install"
mkdir -p "$BIN_DIR"
for b in lode lode-gui; do
  install -m 0755 "$LODE_ROOT/target/release/$b" "$BIN_DIR/$b.new"
  mv -f "$BIN_DIR/$b.new" "$BIN_DIR/$b"
  manifest_add "file $BIN_DIR/$b"
done
ok "Installed lode and lode-gui to $BIN_DIR"
"$BIN_DIR/lode-gui" integrate desktop || fail "Could not add Lode to the application menu."
ok "Added Lode to the application menu and registered .lode files"
# Re-point a right-click menu set up earlier (for example by ./run.sh).
"$BIN_DIR/lode-gui" integrate refresh >/dev/null 2>&1 || true
if (( WANT_MENU )); then
  "$BIN_DIR/lode-gui" integrate context-menu on && ok "Added Lode to the right-click menu"
fi
manifest_add "version $LODE_VERSION"

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) warn "$BIN_DIR is not in your PATH yet. Log out and back in, or run: export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
esac

section "Done"
ok "Lode $LODE_VERSION is installed."
note "Start it from the application menu (Lode) or run: lode-gui"
note "The command-line tool is: lode --help"
note "To remove everything later: ./uninstall.sh"
echo
if (( LAUNCH )) && has_display && ask "Start Lode now to finish setup?" y; then
  nohup "$BIN_DIR/lode-gui" >/dev/null 2>&1 &
  disown || true
  ok "Lode is starting. The setup wizard will guide you."
fi
