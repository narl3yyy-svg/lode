#!/usr/bin/env bash
# Print the CHANGELOG.md section of a version (default: the workspace
# version), followed by a list of the release files, for the GitHub release.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
version="${1:-$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)}"
version="${version#v}"
notes="$(awk -v v="$version" '
  $0 ~ "^## \\[" v "\\]" { on = 1; next }
  on && /^## \[/ { exit }
  on { print }
' CHANGELOG.md)"
if [ -z "$(printf '%s' "$notes" | tr -d '[:space:]')" ]; then
  echo "CHANGELOG.md has no section for $version" >&2
  exit 1
fi
printf '%s\n' "$notes" | sed -e '/./,$!d'
cat <<TXT

### Downloads

| File | What it is |
|---|---|
| \`lode-v$version-x86_64-linux.tar.gz\` | The \`lode\` command as one static binary for any x86-64 Linux; needs no libraries. With its manual page and bash, zsh and fish completions under \`share/\`. |
| \`lode-$version-source.zip\` | The complete source, with the source of every crate the desktop app uses; builds without internet access (see \`BUILDING-OFFLINE.md\` inside). |
| \`lode-$version-source.tar.xz\` | The same files as the .zip, smaller. |
| \`*.sha256\` | Checksums: \`sha256sum -c FILE.sha256\` |

To install the desktop app, unpack the source and run \`./install.sh\`; see the [README](https://github.com/narl3yyy-svg/lode#install).
TXT
