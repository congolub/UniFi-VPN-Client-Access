#!/bin/sh
set -eu
umask 077
SUITE_VERSION=0.5.1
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
patch --batch --forward --fuzz=0 -p1 < "$HERE/network-ui.patch"
patch --batch --forward --fuzz=0 -p1 < "$HERE/diagnostics.patch"
patch --batch --forward --fuzz=0 -p1 < "$HERE/health-check.patch"
patch --batch --forward --fuzz=0 -p1 < "$HERE/bulk-routes.patch"
patch --batch --forward --fuzz=0 -p1 < "$HERE/awg-server-trial.patch"
patch --batch --forward --fuzz=0 -p1 < "$HERE/awg-server-management.patch"
patch --batch --forward --fuzz=0 -p1 < "$HERE/awg-server-persistent.patch"
python3 - "$SUITE_VERSION" <<'PYTHON'
from pathlib import Path
import sys
panel = Path("panel-module.js")
source = panel.read_text()
label = "Тестовая версия 0.3.5 · IPv4"
if source.count(label) != 1:
    raise SystemExit("Unexpected AmneziaWG footer")
panel.write_text(source.replace(label, f"VPN Suite {sys.argv[1]} · AmneziaWG Client 0.3.5 · IPv4"))
installer = Path("install.sh")
source = installer.read_text()
marker = "bulk_routes.py awg_server_trial.py awg-server-qr.whl"
if source.count(marker) != 1:
    raise SystemExit("Unexpected inbound server install manifest")
installer.write_text(source.replace(
    marker, "bulk_routes.py awg_server_trial.py inbound_pbr_path.py awg-server-qr.whl"
))
PYTHON
python3 network_compat.py .
patch --batch --forward --fuzz=0 -p1 < "$HERE/poland-card.patch"
patch --batch --forward --fuzz=0 -p1 < "$HERE/awg-server-exit-picker.patch"
cp -- "$HERE/vpn_access_pilot.py" "$HERE/site_magic_transit.py" .
cp -- "$HERE/verify_upgrade.py" .
cp -- "$HERE/health_check.py" .
cp -- "$HERE/bulk_routes.py" .
cp -- "$HERE/awg_server_trial.py" "$HERE/inbound_pbr_path.py" .
curl -fsSL --connect-timeout 15 --max-time 60 \
    https://files.pythonhosted.org/packages/dd/b8/d2d6d731733f51684bbf76bf34dab3b70a9148e8f2cef2bb544fccec681a/qrcode-8.2-py3-none-any.whl \
    -o awg-server-qr.whl
printf '%s  %s\n' '16e64e0716c14960108e85d853062c9e8bba5ca8252c0b4d0231b9df4060ff4f' awg-server-qr.whl | sha256sum -c -
PYTHONPATH=./awg-server-qr.whl python3 -c 'from qrcode import QRCode'
python3 -m py_compile panel_service.py service.py ui_adapter.py vpn_access_pilot.py site_magic_transit.py network_compat.py
python3 -m py_compile awg_server_trial.py inbound_pbr_path.py
python3 prepare_install.py --check
python3 "$HERE/verify_profiles.py" > "$WORK/profiles-before.json"
python3 verify_upgrade.py > "$WORK/settings-before.json"
echo 'Existing VPN profile links verified.'

# Keep an existing Sidegate installation on its installed release.
sidegate_bundle=
if command -v sidegate >/dev/null 2>&1 && systemctl is-active --quiet sidegated.service; then
    sidegate check
    echo 'Existing Sidegate passed preflight and will be kept.'
elif [ -e /data/sidegate ] || systemctl cat sidegated.service >/dev/null 2>&1; then
    echo 'Existing Sidegate is inactive or incomplete. Recover it before installing VPN Suite.' >&2
    exit 1
else
    sidegate_bundle="$WORK/sidegate-v0.4.0-arm64.tar.gz"
    curl -fsSL --connect-timeout 15 --max-time 300 \
        https://github.com/MeafQ/sidegate/releases/download/v0.4.0/sidegate-v0.4.0-arm64.tar.gz \
        -o "$sidegate_bundle"
    printf '%s  %s\n' '4c1e36fd095fdd7a669e3ed5ae87568538ad2cf42e5e66882231b768122c0a5e' \
        "$sidegate_bundle" | sha256sum -c -
    tar -xzf "$sidegate_bundle" -C "$WORK" sidegated
    "$WORK/sidegated" check
fi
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
install -m 644 "$HERE/vpn-suite-awg-server.service" /etc/systemd/system/vpn-suite-awg-server.service
systemctl daemon-reload
python3 "$HERE/verify_profiles.py" > "$WORK/profiles-after.json"
if ! cmp -s "$WORK/profiles-before.json" "$WORK/profiles-after.json"; then
    echo 'VPN profile links changed during installation. Review the pre-install backup.' >&2
    exit 1
fi

# The panel keeps Python modules imported in its process. Restart it after
# installing an updated vpn_access_pilot.py so the UI sees the new matcher.
if systemctl cat awg-native-panel.service >/dev/null 2>&1; then
    systemctl restart awg-native-panel.service
    systemctl is-active --quiet awg-native-panel.service
fi
attempts=0
until python3 verify_upgrade.py > "$WORK/settings-after.json" 2>"$WORK/verify-upgrade.log"; do
    attempts=$((attempts + 1))
    if [ "$attempts" -ge 10 ]; then
        cat "$WORK/verify-upgrade.log" >&2
        echo 'Review the pre-install backup.' >&2
        exit 1
    fi
    sleep 2
done
if ! cmp -s "$WORK/settings-before.json" "$WORK/settings-after.json"; then
    echo 'Saved VPN settings changed during installation. Review the pre-install backup.' >&2
    exit 1
fi
if [ -n "$sidegate_bundle" ]; then
    if ! "$WORK/sidegated" install --bundle "$sidegate_bundle" --yes; then
        echo 'VPN Suite was installed. Sidegate installation failed. Check the reported error and rerun the installer.' >&2
        exit 1
    fi
fi
systemctl is-active --quiet sidegated.service
echo 'VPN Suite and Sidegate are ready. Configure Sidegate in Settings → VPN → VPN Suite.'
