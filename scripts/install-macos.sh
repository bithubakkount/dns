#!/bin/sh
# Installs or updates localdns on macOS, starts it now and at every boot, and
# points this Mac at it. Run it again after "git pull" to update.
# Usage: sh scripts/install-macos.sh [--tor | --no-tor]
set -eu
cd "$(dirname "$0")/.."
LABEL=io.github.bithubakkount.localdns
# Only root can write here. A daemon that starts as root must not be a file
# that other programs can replace, as they can in Homebrew's folders.
BIN=/Library/PrivilegedHelperTools/localdns
CONFIG=/etc/localdns/localdns.yaml
PLIST="/Library/LaunchDaemons/$LABEL.plist"
LOG=/var/log/localdns.log

TOR=ask
case "${1:-}" in
  --tor) TOR=on ;;
  --no-tor) TOR=off ;;
  "") ;;
  *) echo "usage: sh scripts/install-macos.sh [--tor | --no-tor]" >&2; exit 2 ;;
esac
[ "$(uname)" = Darwin ] || { echo "This installer is for macOS." >&2; exit 1; }
[ "$(id -u)" != 0 ] || { echo "Run this without sudo; it asks when it needs to." >&2; exit 1; }

# Build first: it may need the DNS that is running now.
if ! command -v go >/dev/null; then
  command -v brew >/dev/null || { echo "Install Go first: https://go.dev/dl/" >&2; exit 1; }
  brew install go
fi
make build
./bin/localdns --config configs/localdns.yaml --check-config

echo "Installing. macOS may ask for your password."
NEW_CONFIG=no
sudo mkdir -p /etc/localdns /Library/PrivilegedHelperTools /usr/local/bin
if [ ! -e "$CONFIG" ]; then
  NEW_CONFIG=yes
  sudo install -o root -g wheel -m 644 configs/localdns.yaml "$CONFIG"
  for old in /opt/homebrew/etc/localdns/localdns.yaml /usr/local/etc/localdns/localdns.yaml; do
    if [ -e "$old" ]; then echo "Note: settings in $old are not carried over. The new file is $CONFIG"; fi
  done
fi
./bin/localdns --config "$CONFIG" --check-config
case "$TOR" in
  on|off) sudo ./bin/localdns tor "$TOR" --config "$CONFIG" --from-installer ;;
  ask) if [ "$NEW_CONFIG" = yes ] && [ -t 0 ]; then sudo ./bin/localdns setup --config "$CONFIG" --from-installer; fi ;;
esac

USES_TOR=no
if grep -q '^tor: true' "$CONFIG"; then USES_TOR=yes; fi
if [ "$USES_TOR" = yes ] && grep -q socks5_proxy "$CONFIG"; then USES_TOR=own-proxy; fi
if [ "$USES_TOR" = yes ] && ! nc -z 127.0.0.1 9050 2>/dev/null; then
  command -v brew >/dev/null || { echo "Install and start Tor, then run this again." >&2; exit 1; }
  echo "Starting Tor"
  command -v tor >/dev/null || brew install tor
  brew services start tor
fi
echo "Installing localdns. Please wait until the test results appear."

# Stop every older copy, however it was started.
sudo launchctl bootout "system/$LABEL" 2>/dev/null || true
if command -v brew >/dev/null && brew list --formula localdns >/dev/null 2>&1; then
  sudo brew services stop localdns || true
fi
for pid in $(sudo lsof -nP -iUDP:53 2>/dev/null | awk '$1 ~ /^localdns/ {print $2}' | sort -u); do
  echo "Stopping an older localdns (process $pid)"
  sudo kill "$pid" || true
done

sudo install -o root -g wheel -m 755 bin/localdns "$BIN"
sudo ln -sf "$BIN" /usr/local/bin/localdns
# An older Homebrew copy comes first in PATH and would answer to "localdns".
if command -v brew >/dev/null && brew list --formula localdns >/dev/null 2>&1; then
  echo "Removing the older Homebrew copy (its settings file is kept)"
  brew uninstall --formula localdns || echo "Could not remove it. Do that by hand: brew uninstall localdns" >&2
fi
sudo tee "$PLIST" >/dev/null <<END
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array><string>$BIN</string><string>--config</string><string>$CONFIG</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$LOG</string>
  <key>StandardErrorPath</key><string>$LOG</string>
</dict>
</plist>
END
sudo chown root:wheel "$PLIST"
sudo chmod 644 "$PLIST"

# The old job may need a moment to go away before the new one can load.
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if sudo launchctl bootstrap system "$PLIST" 2>/dev/null; then break; fi
  sleep 1
done
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if [ "$(dig +short +time=1 +tries=1 @127.0.0.1 check.localdns.test A 2>/dev/null)" = 127.0.0.1 ]; then
    if [ "$USES_TOR" != no ]; then
      echo "Waiting for Tor to connect (up to a minute)"
      for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
        if dig +time=5 +tries=1 @127.0.0.1 example.com A 2>/dev/null | grep -q "status: NOERROR"; then break; fi
        sleep 1
      done
    fi
    sh scripts/setup-dns.sh
    echo
    exec "$BIN" doctor --config "$CONFIG"
  fi
  sleep 1
done
echo "localdns did not start. The end of $LOG:" >&2
sudo tail -n 5 "$LOG" >&2 || true
echo "To go back to your previous DNS: sh scripts/uninstall.sh" >&2
exit 1
