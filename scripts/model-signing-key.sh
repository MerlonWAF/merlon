#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Creates the Ed25519 key pair that signs Community model releases (ADR 0027).
#
#   scripts/model-signing-key.sh ~/keys/merlon-model-signing.pem
#
# The private key is encrypted with a passphrase you choose and must stay outside the repository,
# ideally on an offline machine or in a password manager. The public key is written into the
# model-pull add-on, where the pull Job reads it; commit that file. Set MERLON_SIGNING_PASS_FILE
# to read the passphrase from a file instead of the terminal (tests, automation).
set -eu

priv="${1:?usage: $0 PRIVATE_KEY_PATH (outside the repository)}"
repo=$(cd "$(dirname "$0")/.." && pwd)
pub="$repo/deploy/k8s/addons/model-pull/model-signing.pub"

privdir=$(cd "$(dirname "$priv")" && pwd) || { echo "no such directory: $(dirname "$priv")" >&2; exit 1; }
case "$privdir/" in
    "$repo"/*) echo "refusing: keep the private key outside the repository" >&2; exit 1 ;;
esac
if [ -e "$priv" ]; then echo "refusing: $priv already exists" >&2; exit 1; fi
if [ -e "$pub" ]; then
    echo "refusing: $pub already exists (to rotate the key, see docs/RELEASING.md)" >&2
    exit 1
fi

pass=""
if [ -n "${MERLON_SIGNING_PASS_FILE:-}" ]; then pass="file:$MERLON_SIGNING_PASS_FILE"; fi

umask 077
openssl genpkey -algorithm ed25519 -aes-256-cbc ${pass:+-pass "$pass"} -out "$priv"
openssl pkey -in "$priv" ${pass:+-passin "$pass"} -pubout -out "$pub"
chmod 644 "$pub"

cat <<MSG
Private key: $priv (encrypted; keep it offline, never commit it)
Public key:  $pub

Next:
  1. Commit the public key: git add $pub
  2. Turn on signature checks in the pull Job (docs/RELEASING.md, "Model signing key").
MSG
