#!/usr/bin/env bash
# Builds installable packages into this folder:
#   ranger-<version>.crx   Chrome (signed with a private key kept OUTSIDE the repo)
#   ranger-<version>-chrome-webstore.zip   Chrome Web Store upload (the store signs it)
#   ranger-<version>.xpi   Firefox (unsigned; upload to addons.mozilla.org to get it signed)
# Usage: ./build.sh            (key defaults to ../ranger-key.pem, created on first run)
#        RANGER_KEY=/path/key.pem ./build.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
KEY="${RANGER_KEY:-$(dirname "$ROOT")/ranger-key.pem}"
CHROME="${CHROME:-$(command -v google-chrome || command -v google-chrome-stable || command -v chromium || command -v chromium-browser || true)}"
VERSION="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["version"])' "$ROOT/manifest.json")"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Only files the extension needs.
stage() {
  mkdir -p "$1"
  cp -r "$ROOT/manifest.json" "$ROOT/index.html" "$ROOT/data.html" "$ROOT/tools.html" \
        "$ROOT/css" "$ROOT/img" "$ROOT/js" "$ROOT/LICENSE" "$1/"
}

# ---------- Chrome: drop the Firefox-only manifest keys ----------
stage "$WORK/chrome"
python3 - "$WORK/chrome/manifest.json" <<'EOF'
import json, sys
p = sys.argv[1]; m = json.load(open(p))
m["background"].pop("scripts", None)
m.pop("browser_specific_settings", None)
json.dump(m, open(p, "w"), indent=2)
EOF

# Chrome Web Store: a plain zip with manifest.json at its root.
rm -f "$ROOT/ranger-$VERSION-chrome-webstore.zip"
(cd "$WORK/chrome" && zip -qr -X "$ROOT/ranger-$VERSION-chrome-webstore.zip" .)

if [ -z "$CHROME" ]; then echo "Chrome/Chromium not found (set CHROME=/path/to/chrome)"; exit 1; fi
if [ ! -f "$KEY" ]; then
  echo "No key at $KEY: Chrome will create one (keep it safe, never commit it)."
  "$CHROME" --headless=new --no-first-run --user-data-dir="$WORK/profile" --pack-extension="$WORK/chrome" >/dev/null 2>&1 || true
  mv "$WORK/chrome.pem" "$KEY"
  chmod 600 "$KEY"
else
  "$CHROME" --headless=new --no-first-run --user-data-dir="$WORK/profile" --pack-extension="$WORK/chrome" --pack-extension-key="$KEY" >/dev/null 2>&1 || true
fi
[ -f "$WORK/chrome.crx" ] || { echo "Chrome packing failed"; exit 1; }
mv "$WORK/chrome.crx" "$ROOT/ranger-$VERSION.crx"
chmod 644 "$ROOT/ranger-$VERSION.crx"

# ---------- Firefox: drop the Chrome-only service_worker key ----------
stage "$WORK/firefox"
python3 - "$WORK/firefox/manifest.json" <<'EOF'
import json, sys
p = sys.argv[1]; m = json.load(open(p))
m["background"].pop("service_worker", None)
json.dump(m, open(p, "w"), indent=2)
EOF
rm -f "$ROOT/ranger-$VERSION.xpi"
(cd "$WORK/firefox" && zip -qr -X "$ROOT/ranger-$VERSION.xpi" .)

echo "Built:"
ls -l "$ROOT/ranger-$VERSION-chrome-webstore.zip" "$ROOT/ranger-$VERSION.crx" "$ROOT/ranger-$VERSION.xpi"
