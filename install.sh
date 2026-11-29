#!/bin/bash
set -euo pipefail
umask 077

root=/data/awg-native
source_dir=$(cd -- "$(dirname -- "$0")" && pwd)
files=(panel-module.js panel_service.py ui_adapter.py recovery.py)
if [[ $EUID != 0 || ! -d "$root" ]]; then
    echo "Run as root on a gateway with AmneziaWG Client 0.3.5 already installed." >&2
    exit 1
fi
exec 9>/run/awg-native-recovery.lock
flock 9
cd "$root"
patch --dry-run --batch --forward --fuzz=0 -p1 < "$source_dir/integration.patch"
backup=$(mktemp -d "$root/backup/pre-vpn-access.XXXXXX")
cp -p -- "${files[@]}" "$backup/"
echo "Installer backup: $backup"

rollback() {
    trap - ERR
    cp -p -- "$backup/"* "$root/"
    python3 prepare_install.py
    python3 maintain.py
    systemctl restart awg-native-panel
    python3 recovery.py --register
}
trap rollback ERR
patch --batch --forward --fuzz=0 -p1 < "$source_dir/integration.patch"
install -m 600 "$source_dir/vpn_access_pilot.py" .
python3 -m py_compile panel_service.py vpn_access_pilot.py ui_adapter.py recovery.py
python3 prepare_install.py --check
python3 prepare_install.py
python3 maintain.py
systemctl restart awg-native-panel
python3 recovery.py --register
systemctl is-active awg-native-panel
trap - ERR
