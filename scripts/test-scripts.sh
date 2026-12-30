#!/bin/sh
# Tests setup-dns.sh and uninstall.sh against fake macOS commands.
set -eu
DIR="$(cd "$(dirname "$0")" && pwd)"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
mkdir "$T/bin" "$T/home"
export HOME="$T/home" LOG="$T/log" STATE="$T/state" MODE=ok
PATH="$T/bin:$PATH"

fake() { printf '#!/bin/sh\n%s\n' "$2" > "$T/bin/$1"; chmod +x "$T/bin/$1"; }
fake sudo 'exec "$@"'
fake launchctl 'echo "launchctl $*" >> "$LOG"'
fake rm 'for a; do case "$a" in /Library/*|/usr/*) echo "rm $a" >> "$LOG"; exit 0 ;; esac; done; exec /bin/rm "$@"'
fake route 'echo "  interface: en7"'
fake dscacheutil ':'
fake killall ':'
fake dig 'case "$MODE $*" in
  down*) exit 9 ;;
  *check.localdns.test*) echo 127.0.0.1 ;;
  broken*) echo "status: SERVFAIL" ;;
  *) echo "status: NOERROR" ;;
esac'
fake networksetup 'case "$1" in
  -listnetworkserviceorder)
    printf "%s\n" "An asterisk (*) denotes that a network service is disabled." \
      "(1) Wi-Fi" "(Hardware Port: Wi-Fi, Device: en0)" "" \
      "(2) USB 10/100 LAN" "(Hardware Port: USB, Device: en7)" ;;
  -getdnsservers) cat "$STATE" ;;
  -setdnsservers) shift; echo "set $*" >> "$LOG"; shift; printf "%s\n" "$@" > "$STATE" ;;
esac'

fail() { echo "FAIL: $1"; cat "$LOG"; exit 1; }

for MODE in down broken; do
  export MODE; : > "$LOG"; echo 9.9.9.9 > "$STATE"
  if sh "$DIR/setup-dns.sh" >/dev/null 2>&1; then fail "$MODE: setup succeeded"; fi
  if grep -q set "$LOG"; then fail "$MODE: settings were changed"; fi
done

MODE=ok; export MODE
check() { # previous servers, expected restore command
  : > "$LOG"; printf "$1\n" > "$STATE"
  sh "$DIR/setup-dns.sh" >/dev/null
  sh "$DIR/setup-dns.sh" >/dev/null # running it twice must not lose the backup
  sh "$DIR/uninstall.sh" >/dev/null
  printf 'set USB 10/100 LAN 127.0.0.1\nset USB 10/100 LAN %s\n' "$2" > "$T/want"
  head -n 2 "$LOG" | cmp -s "$T/want" - || fail "$1"
  sed -n 3p "$LOG" | grep -q "launchctl bootout" || fail "not stopped, or stopped too early"
}
check '9.9.9.9' '9.9.9.9'
check '9.9.9.9\n2620:fe::fe' '9.9.9.9 2620:fe::fe'
check "There aren't any DNS Servers set on Wi-Fi." 'Empty'
echo "scripts OK"
