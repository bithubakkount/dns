#!/bin/sh
# Builds bin/tor-source.tar: the source code of the included Tor. Its license,
# the GPL, asks everyone who passes the program on to offer this too.
# Usage: sh scripts/get-tor-source.sh <folder made by get-tor.sh>
set -eu
cd "$(dirname "$0")/.."
. desktop/package/tor.version
WORK="$(mktemp -d)"
mkdir -p bin "$WORK/tor-source"
about="$("$1/tor" --version)"
version() { echo "$about" | sed -n "s/.*$1 \([0-9][0-9a-z.]*\(-[a-z]*\)\{0,1\}\).*/\1/p" | head -1; }
TOR="$(version 'Tor version')"
EVENT="$(version Libevent)"
SSL="$(version OpenSSL)"
cd "$WORK/tor-source"
get() { curl -fsSL --retry 3 -O "$1"; }
get "https://dist.torproject.org/tor-$TOR.tar.gz"
get "https://dist.torproject.org/tor-$TOR.tar.gz.sha256sum"
shasum -a 256 -c "tor-$TOR.tar.gz.sha256sum"
get "https://github.com/libevent/libevent/releases/download/release-$EVENT/libevent-$EVENT.tar.gz"
get "https://github.com/openssl/openssl/releases/download/openssl-$SSL/openssl-$SSL.tar.gz"
# How the Tor Project builds it.
tag="$(curl -fsSL "https://gitlab.torproject.org/api/v4/projects/tpo%2Fapplications%2Ftor-browser-build/repository/tags?search=^tbb-$TOR_BUNDLE-build" | sed -n 's/.*"name":"\(tbb-[^"]*\)".*/\1/p' | head -1)"
curl -fsSL --retry 3 -o tor-browser-build.tar.gz "https://gitlab.torproject.org/tpo/applications/tor-browser-build/-/archive/$tag/tor-browser-build-$tag.tar.gz"
for file in *.tar.gz; do tar -tzf "$file" >/dev/null; done
ls -l
cd "$OLDPWD"
tar -cf bin/tor-source.tar -C "$WORK" tor-source
