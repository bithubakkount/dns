# Sourced by the other scripts. Prints the macOS network service in use, such
# as "Wi-Fi", or nothing if it cannot tell (for example behind a VPN).
active_service() {
  device="$(route -n get default 2>/dev/null | awk '/interface:/ {print $2}')"
  [ -n "$device" ] || return 0
  networksetup -listnetworkserviceorder | awk -v want="Device: $device)" '
    /^\([0-9*]+\) / { name = $0; sub(/^\([0-9*]+\) /, "", name) }
    index($0, want) { print name; exit }'
}
