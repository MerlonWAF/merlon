#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Checks that every non-merge commit in BASE..HEAD is signed off under the DCO (ADR 0030):
# a "Signed-off-by:" trailer carrying the commit author's email.
# Usage: scripts/check-dco.sh BASE HEAD
set -eu

if [ $# -ne 2 ]; then
    echo "usage: $0 BASE HEAD" >&2
    exit 2
fi

bad=0
for c in $(git rev-list --no-merges "$1..$2"); do
    email=$(git log -1 --format=%ae "$c" | tr '[:upper:]' '[:lower:]')
    if git log -1 --format=%B "$c" | tr '[:upper:]' '[:lower:]' \
        | grep -F "signed-off-by:" | grep -qF "<$email>"; then
        continue
    fi
    echo "missing DCO sign-off for the author's email: $(git log -1 --format='%h %s' "$c")" >&2
    bad=1
done

if [ "$bad" -ne 0 ]; then
    echo "Sign off with 'git commit -s' (see CONTRIBUTING.md); fix existing commits with 'git rebase --signoff <base>'." >&2
    exit 1
fi
echo "DCO: all commits signed off"
