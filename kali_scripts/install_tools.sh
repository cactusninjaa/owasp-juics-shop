#!/usr/bin/env bash
# Install the PentAF toolchain on a bare Kali box (outside Docker).
# Idempotent: apt skips already-installed packages.
set -euo pipefail

TOOLS=(nmap nikto whatweb ffuf nuclei sqlmap wordlists dirb zaproxy)

echo "[*] Installing PentAF toolchain: ${TOOLS[*]}"
sudo apt-get update
sudo apt-get install -y --no-install-recommends "${TOOLS[@]}"

echo "[*] Updating nuclei templates"
nuclei -update-templates -silent || true

echo "[*] Done. Verify with: kali_scripts/quick_scan.sh <in-scope-url>"
