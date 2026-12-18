#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# Checks the licence headers of the Community source files (docs/design.md section 12):
#   - no tracked file carries a `SPDX-License-Identifier: LicenseRef-Proprietary` line
#     (proprietary code lives outside this repository);
#   - every tracked source file has `SPDX-License-Identifier: Apache-2.0`.
# Exempt: the export rules (export/, private; they name the proprietary marker they search for),
# vendored third-party files (they keep their own licence, e.g. vendor/pingora-proxy is
# Apache-2.0 with Cloudflare's headers) and generated lock files.

set -eu
cd "$(dirname "$0")/.."

EXEMPT='^python/merlon_review/static/htmx\.min\.js$|^vendor/pingora-proxy/|(^|/)(Cargo\.lock|uv\.lock)$|^scripts/check-licence-headers\.sh$|^export/'
fail=0

for f in $(git ls-files | grep -E -v "$EXEMPT"); do
    if grep -q 'SPDX-License-Identifier: LicenseRef-Proprietary' "$f" 2>/dev/null; then
        echo "proprietary header in Community tree: $f" >&2
        fail=1
    fi
done

# Source files only: code, configs, templates and build files.
for f in $(git ls-files | grep -E -v "$EXEMPT" | grep -E '\.(rs|py|sh|toml|ya?ml|html|css|js)$|(^|/)(Dockerfile|Makefile)$|\.Dockerfile$'); do
    if ! grep -q 'SPDX-License-Identifier: Apache-2.0' "$f"; then
        echo "missing Apache-2.0 SPDX header: $f" >&2
        fail=1
    fi
done

if [ "$fail" -ne 0 ]; then
    echo "licence headers: FAILED" >&2
    exit 1
fi
echo "licence headers: ok"
