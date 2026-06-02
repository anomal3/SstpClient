#!/usr/bin/env bash
# Render the app icon and build App/Assets.xcassets/AppIcon.appiconset.
set -euo pipefail
cd "$(dirname "$0")/.."

TMP="build/icon"
CAT="App/Assets.xcassets"
SET="$CAT/AppIcon.appiconset"
mkdir -p "$TMP" "$SET"

echo "▶ Rendering master icon…"
swift scripts/make-icon.swift "$TMP/icon_1024.png" >/dev/null

echo "▶ Resizing…"
for s in 16 32 64 128 256 512 1024; do
  sips -z "$s" "$s" "$TMP/icon_1024.png" --out "$SET/icon_${s}.png" >/dev/null
done

cat > "$CAT/Contents.json" <<'JSON'
{ "info" : { "author" : "xcode", "version" : 1 } }
JSON

cat > "$SET/Contents.json" <<'JSON'
{
  "images" : [
    { "idiom":"mac", "size":"16x16",   "scale":"1x", "filename":"icon_16.png"  },
    { "idiom":"mac", "size":"16x16",   "scale":"2x", "filename":"icon_32.png"  },
    { "idiom":"mac", "size":"32x32",   "scale":"1x", "filename":"icon_32.png"  },
    { "idiom":"mac", "size":"32x32",   "scale":"2x", "filename":"icon_64.png"  },
    { "idiom":"mac", "size":"128x128", "scale":"1x", "filename":"icon_128.png" },
    { "idiom":"mac", "size":"128x128", "scale":"2x", "filename":"icon_256.png" },
    { "idiom":"mac", "size":"256x256", "scale":"1x", "filename":"icon_256.png" },
    { "idiom":"mac", "size":"256x256", "scale":"2x", "filename":"icon_512.png" },
    { "idiom":"mac", "size":"512x512", "scale":"1x", "filename":"icon_512.png" },
    { "idiom":"mac", "size":"512x512", "scale":"2x", "filename":"icon_1024.png"}
  ],
  "info" : { "author" : "xcode", "version" : 1 }
}
JSON

echo "✅ Wrote $SET"
