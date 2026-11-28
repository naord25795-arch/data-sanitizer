#!/usr/bin/env bash
# Builds releases/<version>/ from src/pwa, the site. The version is APP_VERSION in src/pwa/app/index.html.
# Writes src/pwa/app/version.json ({"version":"<APP_VERSION>"}) first, so the archive carries it: the page
# reads it to tell an open tab that a newer version is deployed (docs/UI_AND_STORAGE.md, "Update notice").
# Refuses when a name from tools/denylist.sha256 is in the source or in the built archive.
# Usage: bash tools/release.sh
# The Chrome extension is retired (src/extension/FROZEN.md) and is not built. --pwa is still accepted, and changes nothing.
# Internal documents in src/pwa never go into the site archive.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
VER="$(sed -n "s/^const APP_VERSION = '\([^']*\)';.*/\1/p" src/pwa/app/index.html | head -1)"
[ -n "$VER" ] || { echo "REFUSED: no APP_VERSION in src/pwa/app/index.html"; exit 2; }
[[ "$VER" =~ ^[0-9]+(\.[0-9]+){1,3}$ ]] || { echo "REFUSED: APP_VERSION '$VER' is not a dotted number"; exit 2; }
node tools/check-no-real-data.js || { echo "REFUSED: real-looking data found. No release built."; exit 4; }
# The engine carries the page's version (R10b, 1.14.8): written from APP_VERSION, never bumped by hand. The page refuses an
# engine of another version, so a build where they still differ is refused.
node tools/stamp-engine-version.js || { echo "REFUSED: could not write ENGINE_VERSION in src/pwa/app/engine.js. No release built."; exit 6; }
node tools/stamp-engine-version.js --check >/dev/null || { echo "REFUSED: ENGINE_VERSION in src/pwa/app/engine.js is not $VER. No release built."; exit 6; }
printf '{"version":"%s"}\n' "$VER" > src/pwa/app/version.json
PWA_DIR="releases/$VER"
mkdir -p "$PWA_DIR"
PWA_ZIP="$ROOT/$PWA_DIR/datasanitizer-site-$VER.zip"
rm -f "$PWA_ZIP"
(cd src/pwa && zip -qrX "$PWA_ZIP" . -x '*.DS_Store' 'ANALYTICS.md' 'GO-LIVE.md' 'LAUNCH-KIT.md' 'README.md')
# Check what was actually built, not only the source it came from.
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
mkdir "$TMP/pwa"
unzip -q "$PWA_ZIP" -d "$TMP/pwa"
if ! node tools/check-no-real-data.js --names-only "$TMP"; then
  rm -f "$PWA_ZIP"
  echo "REFUSED: a denylisted name is in the built release. Archive removed."; exit 4
fi
[ "$(cat "$TMP/pwa/app/version.json")" = "{\"version\":\"$VER\"}" ] || { rm -f "$PWA_ZIP"; echo "REFUSED: app/version.json in the archive does not say $VER. Archive removed."; exit 5; }
[ "$(grep -c "^const ENGINE_VERSION = '$VER';" "$TMP/pwa/app/engine.js")" = "1" ] || { rm -f "$PWA_ZIP"; echo "REFUSED: app/engine.js in the archive is not version $VER. Archive removed."; exit 6; }
echo "released site $VER"
sha256sum "$PWA_ZIP" 2>/dev/null || shasum -a 256 "$PWA_ZIP"
