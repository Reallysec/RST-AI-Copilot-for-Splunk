#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd.
# Vendor the splunklib.ai agentic stack into the app's bin/lib using the target
# Splunk's own Python 3.13 (so wheels match the runtime exactly). Run ON the
# Splunk host. Without this, the app falls back to the requests LLM client.
#
#   SPLUNK_HOME=/opt/splunk APP=/opt/splunk/etc/apps/rst_splunk_ai_copilot \
#       bash scripts/vendor_agentic.sh
#
# Splunk's bundled Python needs LD_LIBRARY_PATH=$SPLUNK_HOME/lib for ssl during
# pip; that is set automatically below.
set -euo pipefail

SPLUNK_HOME="${SPLUNK_HOME:-/opt/splunk}"
APP="${APP:-$SPLUNK_HOME/etc/apps/rst_splunk_ai_copilot}"
PY="$SPLUNK_HOME/bin/python3.13"
LIB="$APP/bin/lib"
export LD_LIBRARY_PATH="$SPLUNK_HOME/lib:${LD_LIBRARY_PATH:-}"

mkdir -p "$LIB"

# Hash-locked agentic stack incl. splunk-sdk 3.x (splunklib.ai is on PyPI).
# The lock lives next to this script (repo checkout), not in the installed app.
LOCK="$(cd "$(dirname "$0")" && pwd)/requirements-agentic-lock.txt"
echo "=== installing $LOCK ==="
"$PY" -m pip install --target "$LIB" --require-hashes --no-deps -r "$LOCK"
[ -d "$LIB/splunklib/ai" ] || { echo "ERROR: splunklib.ai not installed" >&2; exit 1; }

# Marker for parity with vendor_agentic.ps1 — lets the build / Settings page
# trace what was vendored and when.
{
    echo "vendored_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "host=$(uname -sm)"
    echo "python=$("$PY" -c 'import sys;print("%d.%d.%d"%sys.version_info[:3])')"
    echo "mode=host-side (vendor_agentic.sh)"
} > "$LIB/AGENTIC_VENDOR.txt"

echo "Vendored agentic stack into $LIB"
"$PY" -c "import sys; sys.path.insert(0,'$LIB'); import splunklib.ai; print('splunklib.ai import OK')"
