#!/bin/sh
# Build the Flatpak from this source tree: make the offline source bundle,
# then run flatpak-builder (installing the runtime and Rust SDK extension
# from Flathub if needed). Produces packaging/flatpak/lode.flatpak.
#
# Needs: flatpak, flatpak-builder, and the Flathub remote:
#   flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cd "$root"
scripts/source-bundle.sh
cp dist/lode-*-source.tar.xz "$here/lode-source.tar.xz"
cd "$here"
flatpak-builder --user --install-deps-from=flathub --force-clean --repo=repo build \
    io.github.narl3yyy_svg.Lode.yml
flatpak build-bundle repo lode.flatpak io.github.narl3yyy_svg.Lode
echo "Built $here/lode.flatpak (install: flatpak install --user lode.flatpak)"
