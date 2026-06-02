#!/usr/bin/env bash
# Build a Developer ID-signed Release .app into dist/.
# Requires: xcodegen, Xcode, a paid Apple Developer team with the
# Network Extensions capability enabled on the App ID.
set -euo pipefail
cd "$(dirname "$0")/.."

SCHEME="SstpClient"
CONFIG="Release"
TEAM_ID="${DEVELOPMENT_TEAM:-W9Z673792L}"
BUILD_DIR="build"
DIST_DIR="dist"
ARCHIVE="$BUILD_DIR/SstpClient.xcarchive"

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
  archive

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
    <key>destination</key>       <string>export</string>
</dict>
</plist>
PLIST

echo "▶ Exporting Developer ID app…"
rm -rf "$DIST_DIR"
xcodebuild -exportArchive \
  -archivePath "$ARCHIVE" \
  -exportOptionsPlist "$BUILD_DIR/ExportOptions.plist" \
  -exportPath "$DIST_DIR" \
  -allowProvisioningUpdates

echo "✅ Built: $DIST_DIR/SstpClient.app"
codesign -dv "$DIST_DIR/SstpClient.app" 2>&1 | grep -E "Identifier=|TeamIdentifier=" || true
