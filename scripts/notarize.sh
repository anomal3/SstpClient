#!/usr/bin/env bash
# Notarize and staple an artifact (.app or .dmg).
# Usage: scripts/notarize.sh dist/SstpClient.dmg
# Requires a stored notary profile (one-time setup):
#   xcrun notarytool store-credentials "SSTP_NOTARY" \
#     --apple-id you@example.com --team-id W9Z673792L --password <app-specific-password>
set -euo pipefail
cd "$(dirname "$0")/.."

TARGET="${1:?usage: notarize.sh <path-to-.app-or-.dmg>}"
NOTARY_PROFILE="${NOTARY_PROFILE:-SSTP_NOTARY}"

submit() {
  echo "▶ Submitting $1 to notary service…"
  xcrun notarytool submit "$1" --keychain-profile "$NOTARY_PROFILE" --wait
}

case "$TARGET" in
  *.app)
    ZIP="${TARGET%.app}.zip"
    /usr/bin/ditto -c -k --keepParent "$TARGET" "$ZIP"
    submit "$ZIP"
    rm -f "$ZIP"
    xcrun stapler staple "$TARGET"
    ;;
  *.dmg)
    submit "$TARGET"
    xcrun stapler staple "$TARGET"
    ;;
  *)
    echo "✗ Unsupported artifact: $TARGET" >&2; exit 1 ;;
esac

echo "✅ Notarized & stapled: $TARGET"
xcrun stapler validate "$TARGET" || true
