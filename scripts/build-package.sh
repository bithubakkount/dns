#!/bin/sh
# Builds bin/localdns.pkg, an installer for people who do not use Terminal. It
# works on Apple and Intel Macs. It is not signed, because that needs a paid
# Apple membership, so macOS asks people to confirm that they trust it.
set -eu
cd "$(dirname "$0")/.."
LABEL=io.github.bithubakkount.localdns
VERSION="$(sed -n 's/^var Version = "\(.*\)"/\1/p' internal/app/server.go)"
WORK="$(mktemp -d)"
ROOT="$WORK/root"
mkdir -p bin "$WORK/extra" "$ROOT/Applications" "$ROOT/Library/PrivilegedHelperTools" "$ROOT/Library/LaunchDaemons"

export CGO_ENABLED=0 GOOS=darwin
for arch in arm64 amd64; do
  GOARCH=$arch go build -trimpath -ldflags="-s -w -X github.com/bithubakkount/dns/internal/app.Version=$VERSION" \
    -o "$WORK/localdns-$arch" ./cmd/localdns
done
TOOL="$ROOT/Library/PrivilegedHelperTools/localdns"
lipo -create "$WORK/localdns-arm64" "$WORK/localdns-amd64" -output "$TOOL"
codesign --force --sign - "$TOOL"

# The authors of the libraries ask that their licenses come with the program.
cp configs/localdns.yaml LICENSE "$WORK/extra/"
{
  echo "Go, https://go.dev"
  cat "$(go env GOROOT)/LICENSE"
  go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/localdns | sort -u | sed '/^$/d' > "$WORK/modules"
  while read -r path version dir; do
    printf '\n\n==== %s %s ====\n' "$path" "$version"
    find "$dir" -maxdepth 1 \( -iname 'licen[sc]e*' -o -iname 'copying*' -o -iname 'notice*' \) > "$WORK/found"
    [ -s "$WORK/found" ] || { echo "$path has no license file" >&2; exit 1; }
    while read -r file; do cat "$file"; done < "$WORK/found"
  done < "$WORK/modules"
} > "$WORK/extra/licenses-of-others.txt"

sh scripts/get-tor.sh "$ROOT/Library/PrivilegedHelperTools/localdns-tor"
ARCHS="arm64 x86_64" EXTRA="$WORK/extra" sh scripts/build-app.sh
mv bin/localdns.app "$ROOT/Applications/"
install -m 644 "configs/$LABEL.plist" "$ROOT/Library/LaunchDaemons/"

# Otherwise macOS would update any other copy of the app that it knows, such as
# one in a project folder, instead of the one in Applications.
pkgbuild --analyze --root "$ROOT" "$WORK/parts.plist"
plutil -replace 0.BundleIsRelocatable -bool false "$WORK/parts.plist"
plutil -replace 0.BundleIsVersionChecked -bool false "$WORK/parts.plist"
pkgbuild --root "$ROOT" --component-plist "$WORK/parts.plist" --scripts desktop/package/scripts \
  --identifier "$LABEL.pkg" --version "$VERSION" --ownership recommended "$WORK/localdns-parts.pkg"
productbuild --distribution desktop/package/distribution.xml --resources desktop/package --package-path "$WORK" bin/localdns.pkg
rm -rf bin/tor
cp -R "$ROOT/Library/PrivilegedHelperTools/localdns-tor" bin/tor # for get-tor-source.sh
echo "Built bin/localdns.pkg, version $VERSION"
