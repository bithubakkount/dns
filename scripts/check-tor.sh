#!/bin/sh
# Says whether the Tor Project has published a newer Tor than the installer
# includes. Exits with 1 if so, and prints the new desktop/package/tor.version.
# It checks that the Tor Browser developers signed the checksums. Needs gpg.
set -eu
cd "$(dirname "$0")/.."
. desktop/package/tor.version
KEY=EF6E286DDA85EA2A4BA7DE684E2C6E8793298290 # https://support.torproject.org, "verify signature"
WORK="$(mktemp -d /tmp/tor.XXXXXX)" # short, because gpg puts a socket there
latest="$(curl -fsSL --retry 3 https://aus1.torproject.org/torbrowser/update_3/release/download-macos.json |
  sed -n 's/.*"version" *: *"\([0-9.]*\)".*/\1/p')"
[ -n "$latest" ] || { echo "Could not find out the latest version." >&2; exit 2; }
if [ "$latest" = "$TOR_BUNDLE" ]; then
  echo "The included Tor is the latest: $TOR_BUNDLE"
  exit 0
fi
from="https://dist.torproject.org/torbrowser/$latest"
curl -fsSL --retry 3 -o "$WORK/sums" "$from/sha256sums-signed-build.txt"
curl -fsSL --retry 3 -o "$WORK/sums.asc" "$from/sha256sums-signed-build.txt.asc"
curl -fsSL --retry 3 -o "$WORK/key" "https://keys.openpgp.org/vks/v1/by-fingerprint/$KEY"
export GNUPGHOME="$WORK"
gpg --quiet --import "$WORK/key"
gpg --quiet --status-fd 1 --verify "$WORK/sums.asc" "$WORK/sums" 2>/dev/null > "$WORK/result" || true
grep -q "^.GNUPG:. VALIDSIG .* $KEY\$" "$WORK/result" || { echo "The signature of $latest is NOT valid. Do not use it." >&2; exit 2; }
sum() { awk -v f="tor-expert-bundle-macos-$1-$latest.tar.gz" '$2 == f {print $1}' "$WORK/sums"; }
echo "There is a newer Tor, with a valid signature. Put this into desktop/package/tor.version:"
echo "TOR_BUNDLE=$latest"
echo "TOR_ARM64=$(sum aarch64)"
echo "TOR_X86_64=$(sum x86_64)"
exit 1
