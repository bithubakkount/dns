#!/bin/sh
# Restores the previous DNS servers, then removes localdns. In that order:
# stopping it first would leave this Mac without working DNS.
# Usage: sh scripts/uninstall.sh ["Wi-Fi"]
set -eu
. "$(dirname "$0")/network-service.sh"
BACKUP="$HOME/.localdns-previous-dns"
LABEL=io.github.bithubakkount.localdns

SERVICE="${1:-}"
SERVERS="Empty"
if [ -s "$BACKUP" ]; then
  SERVICE="${SERVICE:-$(sed -n 1p "$BACKUP")}"
  SERVERS="$(sed 1d "$BACKUP")"
fi
SERVICE="${SERVICE:-$(active_service)}"
SERVICE="${SERVICE:-Wi-Fi}"
# Unquoted on purpose: one argument per server.
# shellcheck disable=SC2086
sudo networksetup -setdnsservers "$SERVICE" $SERVERS
rm -f "$BACKUP"
sudo dscacheutil -flushcache || true
sudo killall -HUP mDNSResponder || true
echo "$SERVICE no longer uses localdns."

sudo launchctl bootout "system/$LABEL" 2>/dev/null || true
sudo rm -f "/Library/LaunchDaemons/$LABEL.plist" /Library/PrivilegedHelperTools/localdns /usr/local/bin/localdns
echo "localdns is removed. Your settings are still in /etc/localdns."
