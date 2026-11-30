#!/usr/bin/env bash
# Make dist/lode-VERSION-source.tar.xz and dist/lode-VERSION-source.zip (the
# same files): Lode's source plus the source of every crate the desktop app
# uses, so Lode builds with no internet access.
# (The library and the command-line tool need no crates at all.)
#
# Crates that only other operating systems use (Windows, macOS, the web)
# keep their Cargo.toml, which Cargo needs to resolve the dependency graph,
# but their code is replaced by an empty stub.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)"
name="lode-$version-source"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
dest="$work/$name"

echo "Exporting the source of $(git rev-parse --short HEAD)..."
mkdir -p "$dest"
git archive --format=tar HEAD | tar -x -C "$dest"

echo "Vendoring crates..."
mkdir -p "$dest/.cargo"
(cd "$dest" && cargo vendor --locked --quiet vendor > /dev/null)
cat > "$dest/.cargo/config.toml" <<'TOML'
# Build from the crates in vendor/ instead of downloading them.
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"
TOML

echo "Stubbing crates no Linux build uses..."
keep="$work/keep.txt"
for target in x86_64-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-gnu; do
  (cd "$dest" && cargo tree --offline --locked --workspace --target "$target" -e normal,build,dev \
      --prefix none --format '{p}' 2>/dev/null) | sed 's/ (.*//; s/ v/ /' >> "$keep"
done
sort -u "$keep" -o "$keep"
stubbed=0
for dir in "$dest"/vendor/*/; do
  manifest="$dir/Cargo.toml"
  pkg="$(sed -n '/^\[package\]/,/^\[/{s/^name = "\(.*\)"/\1/p}' "$manifest" | head -n1)"
  ver="$(sed -n '/^\[package\]/,/^\[/{s/^version = "\(.*\)"/\1/p}' "$manifest" | head -n1)"
  if ! grep -qx "$pkg $ver" "$keep"; then
    find "$dir" -mindepth 1 ! -name Cargo.toml ! -name .cargo-checksum.json -delete
    mkdir -p "$dir/src"
    echo "// Not used on Linux; removed from Lode's source bundle." > "$dir/src/lib.rs"
    # Cargo checks the listed files; keep only the package checksum.
    sed -i 's/"files":{[^}]*}/"files":{}/' "$dir/.cargo-checksum.json"
    stubbed=$((stubbed + 1))
  fi
done
echo "  $stubbed of $(ls "$dest/vendor" | wc -l) crates stubbed"

cat > "$dest/BUILDING-OFFLINE.md" <<TXT
# Building Lode $version without internet access

Everything needed is in this folder: Lode's source in crates/, and the
source of every crate the desktop app uses in vendor/ (.cargo/config.toml
points Cargo there). The library and the \`lode\` command need no crates.

1. Install Rust. rust-toolchain.toml names the exact release Lode was tested
   with (rustup fetches it); any later release works too. Without rustup, use
   the standalone installers from https://forge.rust-lang.org/infra/other-installation-methods.html
2. Build:

       cargo build --release --offline --locked

   The programs are target/release/lode and target/release/lode-gui.
   The desktop app also needs the usual system libraries at run time
   (OpenGL/EGL and X11 or Wayland), present on every Linux desktop.
3. Optionally run the tests: cargo test --offline --workspace

docs/FORMAT.md describes the archive format completely, should anyone ever
want to write another reader.
TXT

mkdir -p dist
echo "Compressing..."
tar -C "$work" -cf - "$name" | xz -T0 -9 > "dist/$name.tar.xz"
rm -f "dist/$name.zip"
(cd "$work" && zip -q -X -r -9 -y "$OLDPWD/dist/$name.zip" "$name")
(cd dist && sha256sum "$name.tar.xz" > "$name.tar.xz.sha256" && sha256sum "$name.zip" > "$name.zip.sha256")
ls -lh "dist/$name.tar.xz" "dist/$name.zip"
