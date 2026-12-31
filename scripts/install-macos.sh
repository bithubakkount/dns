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

# Runs a command as root with only the system's own folders in PATH. Otherwise a
# program planted in, say, /opt/homebrew/bin could run as root.
root() { /usr/bin/sudo /usr/bin/env PATH=/usr/bin:/bin:/usr/sbin:/sbin "$@"; }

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
APP=no
if ! xcrun --find swiftc >/dev/null 2>&1; then
  echo "Note: no desktop app, because Apple's command line tools are missing (xcode-select --install)"
elif sh scripts/build-app.sh; then
  APP=yes
else
  echo "Note: the desktop app could not be built. The rest works without it." >&2
fi
./bin/localdns --config configs/localdns.yaml --check-config

echo "Installing. macOS may ask for your password."
NEW_CONFIG=no
root mkdir -p /etc/localdns /Library/PrivilegedHelperTools /usr/local/bin
root install -o root -g wheel -m 755 bin/localdns "$BIN.new"
if [ ! -e "$CONFIG" ]; then
  NEW_CONFIG=yes
  root install -o root -g wheel -m 644 configs/localdns.yaml "$CONFIG"
  for old in /opt/homebrew/etc/localdns/localdns.yaml /usr/local/etc/localdns/localdns.yaml; do
    if [ -e "$old" ]; then echo "Note: settings in $old are not carried over. The new file is $CONFIG"; fi
  done
fi
./bin/localdns --config "$CONFIG" --check-config
case "$TOR" in
  on|off) root "$BIN.new" tor "$TOR" --config "$CONFIG" --from-installer ;;
  ask) if [ "$NEW_CONFIG" = yes ] && [ -t 0 ]; then root "$BIN.new" setup --config "$CONFIG" --from-installer; fi ;;
esac

# Older settings files follow each site's own, often very short, time limit.
if ! grep -q '^remember:' "$CONFIG"; then
  root "$BIN.new" remember 1h --config "$CONFIG" --from-installer
fi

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
root launchctl bootout "system/$LABEL" 2>/dev/null || true
# macOS restarts a service that is merely killed, so remove the service itself.
for label in $(root launchctl list | awk '$3 ~ /localdns/ {print $3}'); do
  echo "Stopping the older service $label"
  root launchctl bootout "system/$label" || true
done
for label in $(launchctl list | awk '$3 ~ /localdns/ && $3 !~ /^application\./ {print $3}'); do
  echo "Stopping the older service $label"
  launchctl bootout "gui/$(id -u)/$label" || true
done
for old in /Library/LaunchDaemons/*localdns*.plist /Library/LaunchAgents/*localdns*.plist "$HOME"/Library/LaunchAgents/*localdns*.plist; do
  if [ -e "$old" ] && [ "$old" != "$PLIST" ]; then
    echo "Moving the older service file $old to /etc/localdns/replaced"
    root mkdir -p /etc/localdns/replaced
    root mv -f "$old" /etc/localdns/replaced/
  fi
done

# Prints "process-id name" for everything that listens on port 53 here.
port_users() {
  root lsof -nP -iUDP:53 -iTCP:53 2>/dev/null | awk '
    { name = $NF == "(LISTEN)" ? $(NF-1) : $NF }
    name ~ /^(\*|127\.0\.0\.1):53$/ { print $2, $1 }' | sort -u
}
for pid in $(port_users | awk '$2 ~ /^localdns/ {print $1}'); do
  echo "Stopping an older localdns (process $pid)"
  root kill "$pid" || true
done
for _ in 1 2 3 4 5; do
  if [ -z "$(port_users)" ]; then break; fi
  sleep 1
done
if [ -n "$(port_users)" ]; then
  echo "Another program already uses port 53, which localdns needs:" >&2
  port_users | while read -r pid name; do
    echo "  $name (process $pid): $(ps -o command= -p "$pid")" >&2
  done
  echo "Stop it, then run this again. Your DNS settings were not changed." >&2
  exit 1
fi

root mv -f "$BIN.new" "$BIN"
root ln -sf "$BIN" /usr/local/bin/localdns
# An older Homebrew copy comes first in PATH and would answer to "localdns".
if command -v brew >/dev/null && brew list --formula localdns >/dev/null 2>&1; then
  echo "Removing the older Homebrew copy (its settings file is kept)"
  brew uninstall --formula localdns || echo "Could not remove it. Do that by hand: brew uninstall localdns" >&2
fi
root tee "$PLIST" >/dev/null <<END
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array><string>$BIN</string><string>--config</string><string>$CONFIG</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>Umask</key><integer>63</integer>
  <key>StandardOutPath</key><string>$LOG</string>
  <key>StandardErrorPath</key><string>$LOG</string>
</dict>
</plist>
END
root chown root:wheel "$PLIST"
root chmod 644 "$PLIST"
# The log can contain names of sites, so other users of this Mac cannot read it.
root touch "$LOG"
root chown root:admin "$LOG"
root chmod 640 "$LOG"

# Remembered DNS servers used to live here.
OLD_RECORD="$HOME/.localdns-previous-dns"
if [ -s "$OLD_RECORD" ] && [ ! -e /etc/localdns/previous-dns ]; then
  root install -o root -g wheel -m 644 "$OLD_RECORD" /etc/localdns/previous-dns
fi
rm -f "$OLD_RECORD"

if [ "$APP" = yes ]; then
  # The app stays open in the menu bar, so an open one would remain the old one.
  REOPEN=no
  if pkill -x localdns-app; then REOPEN=yes; fi
  rm -rf /Applications/localdns.app
  mv bin/localdns.app /Applications/ # moved, or Spotlight would find two
  if [ "$REOPEN" = yes ]; then open /Applications/localdns.app || true; fi
  echo "The desktop app is in your Applications folder."
fi

if ! root "$BIN" start --config "$CONFIG"; then
  echo "The end of $LOG:" >&2
  root tail -n 5 "$LOG" >&2 || true
  echo "To go back to your previous DNS: sudo localdns stop" >&2
  exit 1
fi
echo
RESULT=0
"$BIN" doctor --config "$CONFIG" || RESULT=$?
cat <<'END'

localdns is a personal project. All rights reserved. If it is useful to you, please consider
donating Bitcoin: bc1qe4cqw40y9uyaa666kk2ntga4a4hj32628ttgj5
Use at your own risk.
END
exit "$RESULT"
