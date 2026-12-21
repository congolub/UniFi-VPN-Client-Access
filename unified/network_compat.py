#!/usr/bin/env python3
"""Select the narrow compatibility adjustment for the active Network build."""
from pathlib import Path
import re
import sys


SUPPORTED = {'11.1.58', '11.1.61', '11.1.65', '11.2.51'}


def network_version() -> str:
    candidates = (
        Path('/usr/lib/unifi/data/db_migrator/version'),
        Path('/usr/lib/unifi/data/db_migrator/version.txt'),
    )
    for path in candidates:
        try:
            value = path.read_text().strip()
        except OSError:
            continue
        match = re.search(r'\d+\.\d+\.\d+', value)
        if match:
            return match.group(0)
    raise SystemExit('Не удалось определить версию UniFi Network.')


def patch_payload(payload: Path) -> str:
    version = network_version()
    if version not in SUPPORTED:
        raise SystemExit(f'Network {version} не входит в проверенную матрицу; установка остановлена.')
    if not (payload / 'ui_adapter.py').is_file():
        raise SystemExit('В пакете отсутствует адаптер интерфейса Network.')
    return version


if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit('Usage: network_compat.py PAYLOAD_DIR')
    print(f'Network {patch_payload(Path(sys.argv[1]))}: совместимость выбрана')
