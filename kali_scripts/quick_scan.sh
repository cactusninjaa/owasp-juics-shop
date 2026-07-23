#!/usr/bin/env bash
# Thin wrapper around the PentAF CLI for a headless full scan from the terminal.
# Usage: kali_scripts/quick_scan.sh <target-name-or-in-scope-url>
set -euo pipefail

TARGET="${1:?usage: quick_scan.sh <target>}"

if command -v pentaf >/dev/null 2>&1; then
  exec pentaf scan "$TARGET"
else
  # not pip-installed: run from source tree
  ROOT="$(cd "$(dirname "$0")/.." && pwd)"
  exec env PYTHONPATH="$ROOT/src" python3 -m pentaf.cli scan "$TARGET"
fi
