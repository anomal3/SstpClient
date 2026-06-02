#!/usr/bin/env bash
# Build a Developer ID-signed Release .app into dist/.
#
# The packet tunnel provider ships as a *system extension* (required for
# Developer ID / DMG distribution). Apple's CLI export doesn't bridge the
# `-systemextension` entitlement edge case, so we:
#   1. archive with the plain `packet-tunnel-provider` entitlement (matches the
#      development profile, so the archive succeeds);
#   2. let an export pass create the Developer ID provisioning profiles;
#   3. re-sign the app + system extension by hand with Developer ID, the
#      `packet-tunnel-provider-systemextension` entitlement and the embedded
#      Developer ID profiles (the approach from Apple TN3134).
set -euo pipefail
cd "$(dirname "$0")/.."

TEAM_ID="${DEVELOPMENT_TEAM:-W9Z673792L}"
SIGN_IDENTITY="${SIGN_IDENTITY:-Developer ID Application}"
APP_ID="com.sstpclient.app"
TUN_ID="com.sstpclient.app.tunnel"
KEYCHAIN_GROUP="${TEAM_ID}.com.sstpclient.shared"

BUILD_DIR="build"
DIST_DIR="dist"
ARCHIVE="$BUILD_DIR/SstpClient.xcarchive"

echo "▶ Generating project + archiving…"
DEVELOPMENT_TEAM="$TEAM_ID" xcodegen generate
rm -rf "$ARCHIVE"
xcodebuild -project SstpClient.xcodeproj -scheme SstpClient -configuration Release \
  -destination 'generic/platform=macOS' -archivePath "$ARCHIVE" \
  -allowProvisioningUpdates DEVELOPMENT_TEAM="$TEAM_ID" archive >/dev/null
echo "  archive ok"

echo "▶ Ensuring Developer ID provisioning profiles exist…"
cat > "$BUILD_DIR/ExportOptions.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>method</key><string>developer-id</string>
  <key>teamID</key><string>$TEAM_ID</string>
  <key>signingStyle</key><string>automatic</string>
</dict></plist>
PLIST
# This export is expected to fail on the -systemextension mismatch, but
# -allowProvisioningUpdates creates the Developer ID profiles as a side effect.
xcodebuild -exportArchive -archivePath "$ARCHIVE" \
  -exportOptionsPlist "$BUILD_DIR/ExportOptions.plist" -exportPath "$BUILD_DIR/_export" \
  -allowProvisioningUpdates >/dev/null 2>&1 || true

# Find a Developer ID ("Direct") profile for an app-identifier that grants the
# packet-tunnel-provider-systemextension entitlement.
find_profile() {
  local appid="${TEAM_ID}.$1"
  local d
  for d in "$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles" \
           "$HOME/Library/MobileDevice/Provisioning Profiles"; do
    [ -d "$d" ] || continue
    local p
    while IFS= read -r p; do
      local dec; dec=$(security cms -D -i "$p" 2>/dev/null) || continue
      echo "$dec" | grep -q "<string>$appid</string>" || continue
      echo "$dec" | grep -q "packet-tunnel-provider-systemextension" || continue
      echo "$dec" | grep -q "Direct" || continue
      echo "$p"; return 0
    done < <(find "$d" -type f -name '*.provisionprofile' 2>/dev/null)
  done
  return 1
}

APPPROF="$(find_profile "$APP_ID")" || { echo "✗ Developer ID profile for $APP_ID not found." >&2; exit 1; }
TUNPROF="$(find_profile "$TUN_ID")" || { echo "✗ Developer ID profile for $TUN_ID not found." >&2; exit 1; }
echo "  app profile: $(basename "$APPPROF")"
echo "  tun profile: $(basename "$TUNPROF")"

echo "▶ Re-signing with Developer ID (system extension)…"
rm -rf "$DIST_DIR"; mkdir -p "$DIST_DIR"
cp -R "$ARCHIVE/Products/Applications/SstpClient.app" "$DIST_DIR/"
APP="$DIST_DIR/SstpClient.app"
SYS="$APP/Contents/Library/SystemExtensions/SstpTunnel.systemextension"

entitlements() { # $1 = app-identifier, $2 = "install" to add system-extension.install (host app)
  local install=""
  [ "${2:-}" = "install" ] && install='<key>com.apple.developer.system-extension.install</key><true/>'
  cat <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>com.apple.application-identifier</key><string>${TEAM_ID}.$1</string>
  <key>com.apple.developer.team-identifier</key><string>${TEAM_ID}</string>
  <key>com.apple.developer.networking.networkextension</key>
  <array><string>packet-tunnel-provider-systemextension</string></array>
  ${install}
  <key>keychain-access-groups</key><array><string>${KEYCHAIN_GROUP}</string></array>
</dict></plist>
P
}
entitlements "$TUN_ID" > "$BUILD_DIR/tun.entitlements"
entitlements "$APP_ID" install > "$BUILD_DIR/app.entitlements"

cp "$TUNPROF" "$SYS/Contents/embedded.provisionprofile"
cp "$APPPROF" "$APP/Contents/embedded.provisionprofile"

# Inner (system extension) first, then the app — without --deep so the app's
# signature seals the already-signed extension.
codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" \
  --entitlements "$BUILD_DIR/tun.entitlements" "$SYS"
codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" \
  --entitlements "$BUILD_DIR/app.entitlements" "$APP"

echo "▶ Verifying…"
codesign --verify --deep --strict --verbose=1 "$APP"
echo "✅ Built: $APP"
codesign -dvvv "$APP" 2>&1 | grep -E "Authority=Developer ID Application|TeamIdentifier="
