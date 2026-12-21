"""Bulk edits of native UniFi traffic routes with a persistent rollback journal."""

import fcntl
import hashlib
import json
import re
from urllib.parse import quote

from vpn_access_pilot import BACKUP, PENDING, SAVED, assignments, read_json, write_json

JOURNAL = BACKUP.with_name('bulk-route-rollback.json')
PATH = '/v2/api/site/default/trafficroutes'
FIELDS = {'enabled', 'kill_switch_enabled', 'network_id'}
LIMIT = 16


def token(row):
    return hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()


def current(api):
    routes = {}
    duplicates = set()
    for row in api.policies():
        key = row.get('_id')
        if isinstance(key, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,128}', key):
            if key in routes:
                duplicates.add(key)
            routes[key] = row
    return {key: row for key, row in routes.items() if key not in duplicates}


def assigned():
    return {key for source in (SAVED, PENDING)
            for row in assignments(read_json(source)) for key in row['rules']}


def exits(api):
    return {row['_id']: row.get('name') or row['_id'] for row in api.networks()
            if row.get('_id') and row.get('enabled', True) and row.get('purpose') in ('wan', 'vpn-client')}


def status(api):
    protected = assigned()
    choices = exits(api)
    rows = current(api)
    journal = read_json(JOURNAL)
    return {
        'routes': [{'id': key, 'name': row.get('description') or key, 'version': token(row),
                    'kind': row.get('matching_target'), 'enabled': row.get('enabled'),
                    'kill_switch_enabled': row.get('kill_switch_enabled'),
                    'exit': choices.get(row.get('network_id'), '—'), 'locked': key in protected}
                   for key, row in rows.items()],
        'exits': choices, 'limit': LIMIT,
        'rollback': ({'count': len(journal['rows']), 'phase': journal['phase']} if journal else None),
    }


def update(api, row):
    api.request(PATH + '/' + quote(row['_id'], safe=''), 'PUT', row)


def restore(api, entries):
    protected = assigned()
    conflicts = 0
    for entry in reversed(entries):
        before, after = entry['before'], entry['after']
        key = before['_id']
        row = current(api).get(key)
        if row == before:
            continue
        if key in protected or row != after:
            conflicts += 1
            continue
        try:
            update(api, before)
            if current(api).get(key) != before:
                conflicts += 1
        except (OSError, ValueError):
            conflicts += 1
    return conflicts


def run(api, request):
    with open('/run/awg-vpn-access.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        journal = read_json(JOURNAL)
        action = request.get('action')
        if action == 'rollback':
            if not journal:
                raise ValueError('Нет пакета для отката.')
            if restore(api, journal['rows']):
                raise ValueError('Откат неполный. Изменённые извне правила сохранены, журнал оставлен.')
            JOURNAL.unlink()
            return status(api)
        if action == 'commit' and journal and journal['phase'] == 'applied':
            rules = current(api)
            if any(rules.get(entry['after']['_id']) != entry['after'] for entry in journal['rows']):
                raise ValueError('Правило изменилось после применения. Журнал отката оставлен.')
            JOURNAL.unlink()
            return status(api)
        if action != 'apply' or journal:
            raise ValueError('Завершите предыдущий пакет перед изменением правил.')
        changes, selection = request.get('changes'), request.get('selection')
        if not isinstance(changes, dict) or not changes or not changes.keys() <= FIELDS:
            raise ValueError('Нет допустимых изменений.')
        if any(type(changes[k]) is not bool for k in changes.keys() - {'network_id'}):
            raise ValueError('Неверное значение переключателя.')
        if 'network_id' in changes and (not isinstance(changes['network_id'], str)
                                        or changes['network_id'] not in exits(api)):
            raise ValueError('Выбранный выход недоступен.')
        if not isinstance(selection, dict) or not 1 <= len(selection) <= LIMIT:
            raise ValueError(f'Выберите от 1 до {LIMIT} правил.')
        rules, protected = current(api), assigned()
        entries = []
        for key, version in selection.items():
            row = rules.get(key)
            if not row or token(row) != version or key in protected:
                raise ValueError('Правило изменилось, занято назначением VPN Suite или недоступно.')
            after = {**row, **changes}
            if row != after:
                entries.append({'before': row, 'after': after})
        if not entries:
            return status(api)
        write_json(JOURNAL, {'phase': 'applying', 'rows': entries})
        try:
            for entry in entries:
                key = entry['before']['_id']
                if current(api).get(key) != entry['before']:
                    raise ValueError('Правило было изменено во время применения.')
                update(api, entry['after'])
                if current(api).get(key) != entry['after']:
                    raise ValueError('UniFi не подтвердил изменение правила.')
        except (OSError, ValueError) as error:
            if restore(api, entries):
                raise ValueError('Пакет применён частично. Проверьте изменения и журнал отката.') from error
            JOURNAL.unlink()
            raise ValueError('Пакет не применён. Исходные правила восстановлены.') from error
        write_json(JOURNAL, {'phase': 'applied', 'rows': entries})
        return status(api)
