#!/bin/sh
# Puts the previous DNS servers back and removes localdns from this Mac.
set -eu
LABEL=io.github.bithubakkount.localdns
BIN=/Library/PrivilegedHelperTools/localdns
if [ -x "$BIN" ]; then sudo "$BIN" stop; fi
sudo rm -f "/Library/LaunchDaemons/$LABEL.plist" "$BIN" /usr/local/bin/localdns
sudo rm -rf /var/db/localdns
rm -rf /Applications/localdns.app
echo "localdns is removed. Your settings are still in /etc/localdns."
