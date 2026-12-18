#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Downloads the pinned OWASP CRS release into ./crs (or $1), verifying its checksum.
# CRS is Apache-2.0; see NOTICE. To upgrade: change both values below, run the
# tests, and note the new version in your PR.
set -eu

CRS_VERSION="4.31.0"
CRS_SHA256="ee97340420db67e0c090240dd1ece46a1e0636e959c0d4747491c971538da886"

dest="${1:-crs}"
if [ -f "$dest/.crs-version" ] && [ "$(cat "$dest/.crs-version")" = "$CRS_VERSION" ]; then
    echo "CRS $CRS_VERSION already present in $dest"
    exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/crs.tar.gz" \
    "https://github.com/coreruleset/coreruleset/archive/refs/tags/v${CRS_VERSION}.tar.gz"
echo "$CRS_SHA256  $tmp/crs.tar.gz" | sha256sum -c - >/dev/null \
    || { echo "CRS checksum mismatch" >&2; exit 1; }

mkdir -p "$tmp/x"
tar -xzf "$tmp/crs.tar.gz" -C "$tmp/x" --strip-components=1
rm -rf "$dest"
mkdir -p "$dest"
cp -R "$tmp/x/rules" "$dest/rules"
cp "$tmp/x/LICENSE" "$dest/LICENSE"
cp "$tmp/x/crs-setup.conf.example" "$dest/crs-setup.conf.example"
echo "$CRS_VERSION" > "$dest/.crs-version"
echo "CRS $CRS_VERSION installed in $dest"
