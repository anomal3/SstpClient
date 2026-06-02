#!/usr/bin/env bash
# Full release pipeline: build → notarize app → DMG → notarize DMG.
# The notarized, stapled dist/SstpClient.dmg is ready to attach to a GitHub release.
set -euo pipefail
cd "$(dirname "$0")/.."

./scripts/build.sh
./scripts/notarize.sh dist/SstpClient.app   # staple the app before packaging
./scripts/make-dmg.sh
./scripts/notarize.sh dist/SstpClient.dmg

echo
echo "🎉 Release artifact ready: dist/SstpClient.dmg"
