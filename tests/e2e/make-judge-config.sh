#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Regenerate deploy/e2e/merlon-judge.toml from config/merlon.toml (Tier 2 on, judge live).
set -eu
cd "$(dirname "$0")/../.."
{ echo "# SPDX-License-Identifier: Apache-2.0"
  echo "# Generated for the judge drill: config/merlon.toml with Tier 2 on, the remote judge live (not shadow)."
  echo "# Regenerate with: tests/e2e/make-judge-config.sh"
  sed -e '/^# SPDX/d' -e '/^\[judge\]/,/^\[judge\.remote\]/{s/^enabled = false/enabled = true/;s/^shadow = true/shadow = false/}' config/merlon.toml
} > deploy/e2e/merlon-judge.toml
