#!/usr/bin/env bash
# Standalone recon pass — the same first stage PentAF automates, runnable by hand
# so a reviewer can compare raw tool output against the framework's normalized view.
#
# Usage: kali_scripts/recon.sh <host> [base_url]
set -euo pipefail

HOST="${1:?usage: recon.sh <host> [base_url]}"
URL="${2:-http://$HOST}"
OUT="recon-$(echo "$HOST" | tr -c 'a-zA-Z0-9' '_')"
mkdir -p "$OUT"

echo "[*] nmap service scan -> $OUT/nmap.txt"
nmap -Pn -sV -T4 "$HOST" | tee "$OUT/nmap.txt"

echo "[*] whatweb fingerprint -> $OUT/whatweb.txt"
whatweb -a 3 --no-errors "$URL" | tee "$OUT/whatweb.txt"

echo "[*] ffuf content discovery -> $OUT/ffuf.json"
ffuf -u "$URL/FUZZ" -w /usr/share/wordlists/dirb/common.txt \
     -mc 200,204,301,302,307,401,403 -of json -o "$OUT/ffuf.json" -s || true

echo "[*] Recon artifacts written to $OUT/"
