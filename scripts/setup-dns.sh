#!/bin/sh
# Points this Mac at localdns, but only after checking that localdns works.
# Usage: sh scripts/setup-dns.sh ["Wi-Fi"]   (default: the connection in use)
set -eu
. "$(dirname "$0")/network-service.sh"
SERVICE="${1:-$(active_service)}"
SERVICE="${SERVICE:-Wi-Fi}"
BACKUP="$HOME/.localdns-previous-dns"

if [ "$(dig +short +time=2 +tries=1 @127.0.0.1 check.localdns.test A 2>/dev/null)" != "127.0.0.1" ]; then
  echo "localdns is not answering on 127.0.0.1:53, so nothing was changed." >&2
  echo "Start it first, then run: localdns doctor" >&2
  exit 1
fi
if ! dig +time=5 +tries=2 @127.0.0.1 example.com A 2>/dev/null | grep -q "status: NOERROR"; then
  echo "localdns is running but cannot resolve example.com, so nothing was changed." >&2
  echo "Run: localdns doctor" >&2
  exit 1
fi

# Remember what was there. "There aren't any DNS Servers..." means automatic.
PREVIOUS="$(networksetup -getdnsservers "$SERVICE")"
case "$PREVIOUS" in
  127.0.0.1) echo "$SERVICE already uses localdns."; exit 0 ;;
  *[!0-9a-fA-F:.\ ]*[!0-9a-fA-F:.\ ]*) PREVIOUS="Empty" ;;
esac
printf '%s\n%s\n' "$SERVICE" "$PREVIOUS" > "$BACKUP"

sudo networksetup -setdnsservers "$SERVICE" 127.0.0.1
sudo dscacheutil -flushcache || true
sudo killall -HUP mDNSResponder || true
echo "$SERVICE now uses localdns. Check with: localdns doctor"
echo "Undo with: sh scripts/uninstall.sh"
