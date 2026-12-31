#!/bin/sh
# Puts the previous DNS servers back and removes localdns from this Mac.
set -eu
root() { /usr/bin/sudo /usr/bin/env PATH=/usr/bin:/bin:/usr/sbin:/sbin "$@"; }
LABEL=io.github.bithubakkount.localdns
BIN=/Library/PrivilegedHelperTools/localdns
if [ -x "$BIN" ]; then root "$BIN" stop; fi
root rm -f "/Library/LaunchDaemons/$LABEL.plist" "$BIN" /usr/local/bin/localdns
root rm -rf /var/db/localdns
pkill -x localdns-app || true
root rm -rf /Applications/localdns.app
echo "localdns is removed. Your settings are still in /etc/localdns."
