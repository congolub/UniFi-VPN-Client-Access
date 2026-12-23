#!/bin/sh
# Read-only gateway smoke test. Pass a configured AWG slot (1-4).
set -eu
case "${1-}" in
    1|2|3|4) slot=$1 ;;
    *) echo "Usage: $0 SLOT (1-4)" >&2; exit 2 ;;
esac
dev=awgo$slot
table=$((2000 + slot))
ip -n awgm link show dev "$dev" >/dev/null
route=$(ip -n awgm -4 route show table "$table")
case "$route" in
    *'blackhole default'*)
        echo "FAIL: slot $slot currently blocks ingress traffic (table $table)" >&2
        blocked=1 ;;
    *) blocked=0 ;;
esac
for address in 1.1.1.1 1.0.0.1; do
    if ip netns exec awgm curl -4fsS --interface "$dev" --noproxy '*' \
        --connect-timeout 3 --max-time 5 --output /dev/null \
        "https://$address/cdn-cgi/trace"; then
        echo "HTTPS through $dev succeeded"
        exit "$blocked"
    fi
done
echo "FAIL: no HTTPS response through $dev" >&2
exit 1
