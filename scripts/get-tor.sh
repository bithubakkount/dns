#!/bin/sh
# Puts the Tor network program for Apple and Intel Macs, and its licenses, into a
# folder. Usage: sh scripts/get-tor.sh <folder>
set -eu
cd "$(dirname "$0")/.."
. desktop/package/tor.version
OUT="$1"
WORK="$(mktemp -d)"
mkdir -p "$OUT"
get() { # architecture, checksum
  file="tor-expert-bundle-macos-$1-$TOR_BUNDLE.tar.gz"
  # Older versions move to the archive.
  curl -fsSL --retry 3 -o "$WORK/$file" "https://dist.torproject.org/torbrowser/$TOR_BUNDLE/$file" ||
    curl -fsSL --retry 3 -o "$WORK/$file" "https://archive.torproject.org/tor-package-archive/torbrowser/$TOR_BUNDLE/$file"
  echo "$2  $WORK/$file" | shasum -a 256 -c -
  mkdir "$WORK/$1"
  tar -xzf "$WORK/$file" -C "$WORK/$1"
}
get aarch64 "$TOR_ARM64"
get x86_64 "$TOR_X86_64"
for file in "$WORK"/aarch64/tor/tor "$WORK"/aarch64/tor/*.dylib; do
  name="$(basename "$file")"
  lipo -create "$file" "$WORK/x86_64/tor/$name" -output "$OUT/$name"
  codesign --force --sign - "$OUT/$name"
  chmod 755 "$OUT/$name"
done
for name in tor libevent openssl; do install -m 644 "$WORK/aarch64/docs/$name.txt" "$OUT/license-$name.txt"; done
curl -fsSL --retry 3 -o "$OUT/license-gpl-3.0.txt" https://www.gnu.org/licenses/gpl-3.0.txt
echo "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986  $OUT/license-gpl-3.0.txt" | shasum -a 256 -c -
chmod 644 "$OUT/license-gpl-3.0.txt"
# Without this, Tor would also read settings from wherever it was built.
echo "# The settings are in io.github.bithubakkount.localdns.tor.plist" > "$OUT/torrc"
chmod 644 "$OUT/torrc"
cat > "$OUT/README.txt" <<END
This is Tor's network program from the Tor Expert Bundle $TOR_BUNDLE, https://www.torproject.org
It is not Tor Browser. It is unmodified, except that the versions for Apple and
Intel Macs are joined into one file.

$("$OUT/tor" --version)

Its source code is in tor-source.tar, next to localdns.pkg, at
https://github.com/bithubakkount/dns/releases

localdns is not endorsed or sponsored by, or affiliated with, the Tor Project.
Tor is a trademark of The Tor Project; all rights reserved.
END
