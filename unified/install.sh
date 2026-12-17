#!/bin/sh
set -eu
umask 077
if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != --check ]; }; then
    echo "Usage: sh install.sh [--check]" >&2
    exit 2
fi
[ "$(id -u)" -eq 0 ] || { echo "Run as root on the UniFi gateway." >&2; exit 1; }
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
WORK=$(mktemp -d)
trap 'rm -rf -- "$WORK"' EXIT
BASE=https://raw.githubusercontent.com/DjGreeZ/UniFi-AmneziaWG/v0.3.5
PACKAGE=AmneziaWG-UniFi-v0.3.5.run
cd "$WORK"
curl -fsSL --connect-timeout 15 --max-time 300 "$BASE/$PACKAGE" -o "$PACKAGE"
curl -fsSL --connect-timeout 15 --max-time 60 "$BASE/AmneziaWG-UniFi-v0.3.5.sha256" -o checksums
sha256sum -c checksums
sh "$PACKAGE" --extract payload
cd payload
cp -- "$HERE/network_compat.py" .
patch --batch --forward --fuzz=0 -p1 < "$HERE/integration.patch"
python3 network_compat.py .
cp -- "$HERE/vpn_access_pilot.py" "$HERE/site_magic_transit.py" .
python3 -m py_compile panel_service.py service.py ui_adapter.py vpn_access_pilot.py site_magic_transit.py network_compat.py
python3 prepare_install.py --check
[ "${1-}" != --check ] || exit 0
if [ -d /data/awg-native ]; then
    backup=$(mktemp -d /data/vpn-suite-preinstall.XXXXXX)
    (
        timer=awg-native-recover.timer
        if systemctl is-active --quiet "$timer"; then
            trap 'systemctl start "$timer" || exit 1' EXIT
            systemctl stop "$timer"
        fi
        # Let any recovery already triggered by the timer finish first.
        attempts=0
        while systemctl is-active --quiet awg-native-recover.service ||
              [ "$(systemctl show -p ActiveState --value awg-native-recover.service)" = activating ]; do
            attempts=$((attempts + 1))
            [ "$attempts" -lt 30 ] || { echo "Recovery is still running; backup aborted." >&2; exit 1; }
            sleep 1
        done
        tar -czf "$backup/awg-native.tar.gz" -C /data awg-native
    )
    gzip -t "$backup/awg-native.tar.gz"
    printf 'Pre-install backup: %s\n' "$backup/awg-native.tar.gz"
fi
sh install.sh

# The panel keeps Python modules imported in its process. Restart it after
# installing an updated vpn_access_pilot.py so the UI sees the new matcher.
if systemctl cat awg-native-panel.service >/dev/null 2>&1; then
    systemctl restart awg-native-panel.service
    systemctl is-active --quiet awg-native-panel.service
fi
