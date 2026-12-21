"""Persist IPv4 Internet exits for traffic received from Site Magic peers."""
import argparse
import fcntl
import ipaddress
import json
import re
import subprocess
import sys

from vpn_access_pilot import (
    BACKUP, NATIVE_PREROUTING, command, normalize_rule, read_json, render,
    restore, rule_rows, write_json,
)

CONFIG = BACKUP.with_name('site-magic-transit.json')
CHAIN = 'AWG_SITE_MAGIC_TRANSIT'
NON_INTERNET = ('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
                '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16',
                '224.0.0.0/3')


def settings():
    return read_json(CONFIG) or []


def kernel_routes(*args):
    return json.loads(command('ip', '-j', '-4', *args))


def fill_awg_routing_tables(exits):
    """Resolve an AWG profile before UniFi records its table in the database."""
    rules = None
    for item in exits:
        marker = item.pop('awg_marker', '') or ''
        match = re.fullmatch(r'amneziawg-([1-4])\.conf', marker)
        if item.get('routing_table') or not match:
            continue
        slot = match.group(1)
        meta = read_json(BACKUP.parent / 'connections' / slot / 'meta.json') or {}
        if meta.get('network_id') != item['id']:
            continue
        try:
            peers = command('ip', 'netns', 'exec', 'awgm', 'wg', 'show',
                            'awgb' + slot, 'allowed-ips').split()
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        if len(peers) != 2 or not peers[1].endswith('/32'):
            continue
        if rules is None:
            rules = kernel_routes('rule', 'show')
        source = peers[1].split('/')[0]
        tables = {str(row.get('table', '')) for row in rules if row.get('src') == source}
        marked = {str(row.get('table', '')) for row in rules if 'fwmark' in row and 'fwmask' in row}
        matches = {table for table in tables & marked if re.fullmatch(r'\d+\.wgclt\d+', table)}
        if len(matches) == 1:
            item['routing_table'] = matches.pop().split('.')[0]


def exit_mark(catalog, exit_id, rules, *, require_default):
    kind, _, key = exit_id.partition(':')
    choices = {'wan': catalog['wans'], 'vpn': catalog['vpnExits']}
    item = next((row for row in choices.get(kind, []) if row['id'] == key), None)
    if not item or not str(item.get('routing_table')).isdecimal():
        raise ValueError('У выбранного выхода нет активной таблицы маршрутизации')
    table_number = str(item['routing_table'])
    targets = [row for row in rules if str(row.get('table', '')).split('.')[0] == table_number
               and 'fwmark' in row and 'fwmask' in row]
    if len(targets) != 1:
        raise ValueError('UniFi не определил метку выбранного выхода')
    target, = targets
    if require_default and not any(row.get('dst') == 'default' and row.get('dev')
                                   for row in kernel_routes('route', 'show', 'table', str(target['table']))):
        raise ValueError('У выбранного выхода сейчас нет маршрута в интернет')
    blocked = [row for row in rules if str(row.get('table','')).endswith('.blackhole')
               and 'fwmark' in row and 'fwmask' in row]
    if len(blocked) != 1:
        raise ValueError('UniFi не определил правило блокировки при недоступности выхода')
    mark, mask = int(target['fwmark'], 0), int(target['fwmask'], 0)
    deny_mark, deny_mask = int(blocked[0]['fwmark'],0), int(blocked[0]['fwmask'],0)
    if mask & deny_mask:
        raise ValueError('Метки выхода и блокировки пересекаются')
    return f'{mark | deny_mark:#x}/{mask | deny_mask:#x}'


def compile_routes(catalog, policies, *, require_default=False):
    if not policies:
        return [], []
    main = kernel_routes('route','show','table','main')
    rules = kernel_routes('rule','show')
    protected = set(NON_INTERNET)
    for category in ('homeNetworks','siteMagicNetworks','servers'):
        for row in catalog[category]:
            if row.get('subnet') and ':' not in row['subnet']:
                protected.add(str(ipaddress.IPv4Network(row['subnet'])))
    routes = [['-m','addrtype','--dst-type','LOCAL','-j','RETURN']]
    routes += [['-d',net,'-j','RETURN'] for net in sorted(protected)]
    hooks = []
    used = set()
    ordered = sorted(policies, key=lambda row: row['source'] == 'all-subnets')
    for row in ordered:
        sources = [net for net in catalog['siteMagicNetworks'] if net['site_id'] == row['site']
                   and (row['source'] == 'all-subnets' or net['id'] == row['source'])]
        if not sources:
            raise ValueError('Подсеть выбранного шлюза Site Magic больше не доступна')
        mark = exit_mark(catalog,row['exit'],rules,require_default=require_default)
        for source in sources:
            cidr = source['subnet']
            owners = {net['site_id'] for net in catalog['siteMagicNetworks'] if net['subnet'] == cidr}
            if len(owners) != 1:
                raise ValueError(f'Подсеть {cidr} объявлена несколькими шлюзами')
            interfaces = {item['dev'] for item in main if item.get('dst') == cidr
                          and item.get('protocol') == 'ospf'
                          and re.fullmatch(r'wgsts\d+', item.get('dev',''))}
            if len(interfaces) != 1:
                raise ValueError(f'Нет однозначного маршрута Site Magic для {cidr}')
            interface, = interfaces
            key = (interface,cidr)
            if key in used:
                continue
            used.add(key)
            scope = ['-i',interface,'-s',cidr]
            hooks.append(scope)
            routes.extend([scope + ['-j','MARK','--set-xmark',mark], scope + ['-j','RETURN']])
    return hooks,routes


def aligned(hooks, entries):
    active = rule_rows('mangle')
    current = [normalize_rule(row[2:-2]) for row in active
               if row[:2] == ['-A',NATIVE_PREROUTING] and row[-2:] == ['-j',CHAIN]]
    applied = [normalize_rule(row[2:]) for row in active if row[:2] == ['-A',CHAIN]]
    return current == [normalize_rule(row) for row in hooks] and applied == [normalize_rule(row) for row in entries]


def install(hooks, entries):
    data = render('mangle',NATIVE_PREROUTING,CHAIN,hooks,entries)
    restore(data,test=True)
    restore(data)


def run(action):
    from panel_service import vpn_client_access_catalog
    with open('/run/awg-vpn-access.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        previous = settings()
        if action == 'reconcile' and not previous:
            return
        catalog = vpn_client_access_catalog()
        if action == 'reconcile':
            hooks, entries = compile_routes(catalog,previous)
            if not aligned(hooks,entries):
                install(hooks,entries)
            return
        row = json.load(sys.stdin)
        if not isinstance(row,dict) or not all(isinstance(row.get(key),str) and row[key]
                                               for key in ('site','source')):
            raise ValueError('Выберите шлюз и подсеть')
        records = [item for item in previous if (item['site'],item['source']) != (row['site'],row['source'])]
        if action in ('save','check'):
            if not isinstance(row.get('exit'),str) or not row['exit']:
                raise ValueError('Выберите выход')
            records.append({key:row[key] for key in ('site','source','exit')})
        hooks, entries = compile_routes(catalog,records,require_default=action in ('save','check'))
        if action == 'check':
            restore(render('mangle',NATIVE_PREROUTING,CHAIN,hooks,entries),test=True)
            print(json.dumps({'scopes':len(hooks),'ok':True}))
            return
        old_hooks,old_entries = compile_routes(catalog,previous)
        install(hooks,entries)
        try:
            write_json(CONFIG,records)
        except OSError:
            install(old_hooks,old_entries)
            raise
        print(json.dumps({'rules':records}))


if __name__ == '__main__':
    import subprocess
    parser = argparse.ArgumentParser()
    parser.add_argument('action',choices=('check','save','remove','reconcile'))
    try:
        run(parser.parse_args().action)
    except (ValueError,OSError,subprocess.SubprocessError) as error:
        sys.exit(str(error))
