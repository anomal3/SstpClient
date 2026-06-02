#!/usr/bin/env bash
# Package dist/SstpClient.app into a signed DMG with an /Applications shortcut.
set -euo pipefail
cd "$(dirname "$0")/.."

DIST_DIR="dist"
APP="$DIST_DIR/SstpClient.app"
VOLNAME="SSTP VPN"
DMG="$DIST_DIR/SstpClient.dmg"
SIGN_IDENTITY="${SIGN_IDENTITY:-Developer ID Application}"

[ -d "$APP" ] || { echo "✗ $APP not found — run scripts/build.sh first." >&2; exit 1; }

echo "▶ Staging DMG contents…"
STAGE="$(mktemp -d)"
cp -R "$APP" "$STAGE/"
ln -s /Applications "$STAGE/Applications"

echo "▶ Creating DMG…"
rm -f "$DMG"
hdiutil create \
  -volname "$VOLNAME" \
  -srcfolder "$STAGE" \
  -fs HFS+ \
  -format UDZO \
  -ov \
  "$DMG" >/dev/null
rm -rf "$STAGE"

echo "▶ Signing DMG…"
codesign --force --timestamp --sign "$SIGN_IDENTITY" "$DMG"

echo "✅ Created: $DMG"
