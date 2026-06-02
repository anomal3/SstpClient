#!/usr/bin/env bash
# Build a Developer ID-signed Release .app into dist/.
#
# NOTE on system extensions: the packet tunnel provider ships as a *system
# extension* (required for Developer ID / DMG distribution). Apple's command-line
# signing cannot auto-create a Developer ID provisioning profile that carries the
# `packet-tunnel-provider-systemextension` entitlement. You must create that
# profile ONCE via Xcode's GUI:
#
#   make open
#   → select the "SstpClient" scheme → Product ▸ Archive
#   → Organizer ▸ Distribute App ▸ Direct Distribution (Developer ID)
#     (this creates the Developer ID profiles, signs, and notarizes)
#   → Export the .app
#
# After that one-time bootstrap the profiles are cached and this script works.
set -euo pipefail
cd "$(dirname "$0")/.."

SCHEME="SstpClient"
CONFIG="Release"
TEAM_ID="${DEVELOPMENT_TEAM:-W9Z673792L}"
BUILD_DIR="build"
DIST_DIR="dist"
ARCHIVE="$BUILD_DIR/SstpClient.xcarchive"

gui_hint() {
  cat >&2 <<'HINT'

──────────────────────────────────────────────────────────────────────────────
✗ Developer ID signing of the system extension failed from the command line.
  This is an Apple tooling limitation — the required provisioning profile
  (…networkextension = packet-tunnel-provider-systemextension) must be created
  once through Xcode's GUI:

    make open
    → scheme "SstpClient" → Product ▸ Archive
    → Organizer ▸ Distribute App ▸ Direct Distribution (Developer ID)
    → Export the .app into ./dist/SstpClient.app

  Then package it:   ./scripts/make-dmg.sh
                     ./scripts/notarize.sh dist/SstpClient.dmg
──────────────────────────────────────────────────────────────────────────────
HINT
  exit 1
}

echo "▶ Generating Xcode project (team $TEAM_ID)…"
DEVELOPMENT_TEAM="$TEAM_ID" xcodegen generate

echo "▶ Archiving ($CONFIG)…"
xcodebuild -project SstpClient.xcodeproj \
  -scheme "$SCHEME" \
  -configuration "$CONFIG" \
  -destination 'generic/platform=macOS' \
  -archivePath "$ARCHIVE" \
  -allowProvisioningUpdates \
  DEVELOPMENT_TEAM="$TEAM_ID" \
  archive || gui_hint

echo "▶ Writing ExportOptions.plist…"
mkdir -p "$BUILD_DIR"
cat > "$BUILD_DIR/ExportOptions.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>method</key>            <string>developer-id</string>
    <key>teamID</key>            <string>$TEAM_ID</string>
    <key>signingStyle</key>      <string>automatic</string>
</dict>
</plist>
PLIST

echo "▶ Exporting Developer ID app…"
rm -rf "$DIST_DIR"
xcodebuild -exportArchive \
  -archivePath "$ARCHIVE" \
  -exportOptionsPlist "$BUILD_DIR/ExportOptions.plist" \
  -exportPath "$DIST_DIR" \
  -allowProvisioningUpdates || gui_hint

echo "✅ Built: $DIST_DIR/SstpClient.app"
codesign -dv "$DIST_DIR/SstpClient.app" 2>&1 | grep -E "Identifier=|TeamIdentifier=" || true
