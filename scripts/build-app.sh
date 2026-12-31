#!/bin/sh
# Builds the desktop app into bin/localdns.app. Needs macOS 13 and Apple's
# command line tools, which Homebrew also needs.
set -eu
cd "$(dirname "$0")/.."
VERSION="$(sed -n 's/^var Version = "\(.*\)"/\1/p' internal/app/server.go)"
APP=bin/localdns.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
PARTS="$(mktemp -d)"
for arch in ${ARCHS:-$(uname -m)}; do
  swiftc -O -parse-as-library -swift-version 5 -target "$arch-apple-macos13.0" \
    -o "$PARTS/$arch" desktop/localdns.swift
done
lipo -create "$PARTS"/* -output "$APP/Contents/MacOS/localdns-app"
if [ -n "${EXTRA:-}" ]; then cp "$EXTRA"/* "$APP/Contents/Resources/"; fi

ICONS="$(mktemp -d)/icon.iconset"
mkdir "$ICONS"
if "$APP/Contents/MacOS/localdns-app" --icon "$ICONS/full.png"; then
  for size in 16 32 128 256 512; do
    sips -z $size $size "$ICONS/full.png" --out "$ICONS/icon_${size}x${size}.png" >/dev/null
    sips -z $((size * 2)) $((size * 2)) "$ICONS/full.png" --out "$ICONS/icon_${size}x${size}@2x.png" >/dev/null
  done
  rm "$ICONS/full.png"
  iconutil -c icns -o "$APP/Contents/Resources/icon.icns" "$ICONS"
fi

cat > "$APP/Contents/Info.plist" <<END
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>io.github.bithubakkount.localdns.app</string>
  <key>CFBundleName</key><string>localdns</string>
  <key>CFBundleExecutable</key><string>localdns-app</string>
  <key>CFBundleIconFile</key><string>icon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
END
# A local signature, so that macOS treats rebuilt copies as the same kind of app.
codesign --force --sign - "$APP"
echo "Built $APP"
