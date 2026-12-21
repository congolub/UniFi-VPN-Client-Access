"""Ensure the candidate agrees with live policies and fingerprint saved settings."""

import hashlib
import json
import subprocess
import sys

from panel_service import vpn_client_access_catalog
from site_magic_transit import CONFIG, aligned, compile_routes, settings
from vpn_access_pilot import BACKUP, PENDING, RULE_ORDER, SAVED, live_assignments, read_json


def fingerprint():
    if BACKUP.with_name('bulk-route-rollback.json').exists():
        raise ValueError('Завершите пакет редактирования правил перед обновлением.')
    if read_json(PENDING):
        raise ValueError('Завершите пробное применение правил перед обновлением.')
    saved, transit = read_json(SAVED), settings()
    if saved or transit:
        catalog = vpn_client_access_catalog()
        if saved and live_assignments(catalog) != saved:
            raise ValueError('Сохранённый PBR расходится с правилами, которые ожидает сборка.')
        if transit and not aligned(*compile_routes(catalog, transit)):
            raise ValueError('Сохранённый транзит расходится с действующими правилами.')
    paths = [SAVED, CONFIG, RULE_ORDER, BACKUP.with_name('health-check.json'),
             BACKUP.parent / 'inbound-server' / 'settings.json']
    paths.extend(BACKUP.parent.glob('connections/*/active.conf'))
    paths.extend(BACKUP.parent.glob('connections/*/meta.json'))
    result = {}
    for path in paths:
        if not path.is_file():
            continue
        data = path.read_bytes()
        if path.name == 'meta.json':
            meta = json.loads(data)
            data = json.dumps({key: meta.get(key) for key in
                               ('name', 'network_id', 'backup', 'auto_return', 'fingerprint')},
                              sort_keys=True).encode()
        result[str(path.relative_to(BACKUP.parent))] = hashlib.sha256(data).hexdigest()
    return result


if __name__ == '__main__':
    try:
        print(json.dumps(fingerprint(), sort_keys=True))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f'Не удалось подтвердить сохранность настроек VPN Suite: {error}', file=sys.stderr)
        sys.exit(1)
