#!/usr/bin/env bash
# Unpacks an archive made by pack.sh over the project folder. Overwrites files in place, never deletes anything.
# Usage: bash tools/unpack.sh <archive.tgz> [expected sha256]   (pass the sha256 pack.sh printed: a stale copy is refused)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IN="${1:?usage: bash tools/unpack.sh <archive.tgz> [sha256]}"
if [ -n "${2:-}" ]; then GOT="$(sha256sum "$IN" | cut -d' ' -f1)"; [ "$GOT" = "$2" ] || { echo "REFUSED: $IN has sha256 $GOT, expected $2 (stale copy?)"; exit 3; }; fi
# Set modes explicitly: on the Mac's shared folder a relative chmod (u+w) can be a no-op while the file stays read-only
find "$ROOT" -type d -not -path '*/.transfer*' -exec chmod 755 {} + 2>/dev/null || true
find "$ROOT" -type f -not -path '*/.transfer/*' -exec chmod 644 {} + 2>/dev/null || true
tar xzf "$IN" --overwrite --no-same-owner --no-same-permissions -C "$ROOT"
echo "unpacked $(tar tzf "$IN" | grep -vc '/$') files into $ROOT"
chmod 755 "$ROOT"/tools/*.sh 2>/dev/null || true
grep -m1 "const APP_VERSION" "$ROOT/src/pwa/app/index.html" || true
