#!/usr/bin/env bash
# Packs the project folder into one archive (everything except .transfer/).
# Usage: bash tools/pack.sh <output.tgz>
# The 1.12.0 zips stay on the Mac and never travel: they hold names removed in 1.12.1.
# Use a NEW file name every time (e.g. with the date and time): the Mac's shared folder can serve an older copy of a file that was just replaced.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:?usage: bash tools/pack.sh <output.tgz>}"
mkdir -p "$(dirname "$OUT")"
# Guard: refuse to pack when docs, tests or notes contain anything that looks like real customer data
if command -v node >/dev/null 2>&1; then
  node "$ROOT/tools/check-no-real-data.js" || { echo "REFUSED: real-looking data found (lines above). Replace it with placeholders, then pack again."; exit 4; }
else
  echo "WARNING: node not found, the real-data guard did not run"
fi
tar czf "$OUT" --exclude='./.transfer' --exclude='./node_modules' --exclude='./tests/output' --exclude='./releases/1.12.0/*.zip' --exclude='./releases/extension-1.12.0/*.zip' -C "$ROOT" .
echo "packed $(tar tzf "$OUT" | grep -vc '/$') files into $OUT ($(du -h "$OUT" | cut -f1))"
echo "sha256 $(sha256sum "$OUT" | cut -d' ' -f1)"
