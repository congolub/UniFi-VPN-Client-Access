"""Compile and test one IPv4 WireGuard access policy against live UniFi state."""
import argparse
import fcntl
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

ROUTE_CHAIN = 'AWG_VPN_ACCESS_ROUTE'
FILTER_CHAIN = 'AWG_VPN_ACCESS_FILTER'
NATIVE_PBR = 'UBIOS_PREROUTING_PBR'
NATIVE_PREROUTING = 'UBIOS_PREROUTING_JUMP'
BACKUP = Path('/data/awg-native/vpn-access-backup.json')
RULE_ORDER = BACKUP.with_name('vpn-access-rule-order.json')


def command(*args, data=None):
    result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=10)
    if result.returncode:
        raise ValueError(result.stderr.strip() or f'{args[0]} failed')
    return result.stdout


def rule_rows(table, chain=None):
    args = ('iptables', '-w', '3', '-t', table, '-S')
    return [shlex.split(line) for line in command(*args, *((chain,) if chain else ())).splitlines()]


def selected(rows, ids):
    by_id = {row['id']: row for row in rows}
    if not set(ids) <= by_id.keys():
        raise ValueError('Выбранный объект больше недоступен в UniFi')
    return [by_id[key] for key in ids]


def wireguard_interface(subnet):
    network = ipaddress.IPv4Network(subnet)
    wg_interfaces = set(command('wg', 'show', 'interfaces').split())
    matches = [
        link['ifname'] for link in json.loads(command('ip', '-j', '-4', 'addr', 'show'))
        if link['ifname'] in wg_interfaces and any(
            ipaddress.IPv4Interface(f"{addr['local']}/{addr['prefixlen']}").network == network
            for addr in link['addr_info']
        )
    ]
    if len(matches) != 1:
        raise ValueError('Не удалось однозначно определить интерфейс сервера WireGuard')
    return matches[0]


def native_matches(rows, ids):
    compiled = []
    found = set()
    internet_sources = {}
    for index, row in enumerate(rows[:-2]):
        if '--nflog-prefix' not in row:
            continue
        policy, kind, *_ = row[row.index('--nflog-prefix') + 1].split(';')
        if kind != 'TRAFFIC_ROUTE' or policy not in ids:
            continue
        mark, stop = rows[index + 1:index + 3]
        if stop[-2:] != ['-j', 'RETURN'] or mark[-4:-2] != ['-j', 'MARK'] or mark[-2] != '--set-xmark':
            raise ValueError('UniFi изменил формат выбранного правила')
        # UniFi adds two LAN DNS companion rules to all-internet policies.
        # DNS to internal destinations retains its ordinary path for VPN clients.
        protocol = stop[3] if stop[2:3] == ['-p'] and len(stop) > 3 else ''
        if policy in internet_sources and protocol in ('tcp', 'udp'):
            dns = ['-p', protocol, *internet_sources[policy], '-m', 'set', '--match-set',
                   'UBIOS_local_network', 'dst', '-m', protocol, '--dport', '53']
            if stop[2:-2] == dns:
                continue
        source = stop[2:7]
        if (source[:2] != ['-m', 'set'] or source[2] != '--match-set' or source[4] != 'src'
                or stop[2:-2] != mark[2:-8] or mark[-8:-5] != ['-m', 'comment', '--comment']
                or row[2:len(stop)-2] != stop[2:-2]):
            raise ValueError('Не удалось безопасно отделить источник правила UniFi')
        match = stop[7:-2]
        internet = match == ['-m', 'set', '!', '--match-set', 'UBIOS_local_network', 'dst']
        destination_set = (len(match) == 5 and match[:3] == ['-m', 'set', '--match-set']
                           and match[4] == 'dst' and re.fullmatch(r'UBIOS_trafficroute_(ip|dn)_\d+', match[3]))
        geoip = (len(match) == 4 and match[:3] == ['-m', 'geoip', '--destination-country']
                 and re.fullmatch(r'[A-Z]{2}', match[3]) is not None)
        if not internet and not destination_set and not geoip:
            raise ValueError('У выбранного правила UniFi неподдерживаемый формат назначения')
        if internet:
            internet_sources[policy] = source
        compiled.append((match, mark[-1]))
        found.add(policy)
    if found != set(ids):
        raise ValueError('Часть выбранных правил отсутствует в таблице ядра')
    return compiled


def active_selections(catalog):
    """Read the installed VPN-client chains and resolve their entries to catalog IDs."""
    mangle = rule_rows('mangle')
    route_hooks = [row for row in mangle if row[:2] == ['-A', NATIVE_PREROUTING]
                   and row[-2:] == ['-j', ROUTE_CHAIN]]
    if not route_hooks:
        return {}
    filters = rule_rows('filter')
    filter_hooks = [row[2:-2] for row in filters if row[:2] == ['-A', 'FORWARD']
                    and row[-2:] == ['-j', FILTER_CHAIN]]
    if sorted(row[2:-2] for row in route_hooks) != sorted(filter_hooks):
        raise ValueError('Цепочки маршрутизации и доступа VPN-клиентов не совпадают')
    route_entries = [row[2:] for row in mangle if row[:2] == ['-A', ROUTE_CHAIN]]
    native_rows = [row for row in mangle if row[:2] == ['-A', NATIVE_PBR]]
    rules = []
    for rule in catalog['rules']:
        try:
            matches = native_matches(native_rows, {rule['id']})
        except ValueError:
            continue
        if matches and all(match + ['-j', 'MARK', '--set-xmark', mark] in route_entries
                           for match, mark in matches):
            rules.append(rule['id'])
    allowed = {row[3] for row in filters if row[:3] == ['-A', FILTER_CHAIN, '-d']
               and row[-2:] == ['-j', 'RETURN']}
    wan = ''
    if route_entries and route_entries[-1][:3] == ['-j', 'MARK', '--set-xmark']:
        exits = [row['id'] for row in catalog['wans']]
        exits.extend('vpn:' + row['id'] for row in catalog.get('vpnExits', []))
        for candidate in exits:
            try:
                if wan_mark(catalog, candidate) == route_entries[-1][-1]:
                    wan = candidate
                    break
            except ValueError:
                continue
    result = {}
    for server in catalog['servers']:
        if server['protocol'] != 'wireguard':
            continue
        try:
            interface = wireguard_interface(server['subnet'])
        except ValueError:
            continue
        sources = {row[row.index('-s') + 1] for row in route_hooks
                   if '-i' in row and row[row.index('-i') + 1] == interface and '-s' in row}
        if not sources:
            continue
        key = server['id']
        result[key] = {
            'all': server['subnet'] in sources,
            'clients': [peer['id'] for peer in catalog['clients'] if peer['server_id'] == key
                        and peer['address'] + '/32' in sources],
            'home': [row['id'] for row in catalog['homeNetworks'] if row['subnet'] in allowed],
            'magic': [row['id'] for row in catalog['siteMagicNetworks'] if row['subnet'] in allowed],
            'rules': rules,
            'wan': wan,
        }
    return result


def validate(request):
    if not isinstance(request, dict):
        raise ValueError('Неверный формат настроек доступа')
    keys = ('clients', 'home', 'magic', 'rules')
    if (type(request.get('all')) is not bool
            or not all(isinstance(request.get(key), str) for key in ('server', 'wan'))
            or not all(isinstance(request.get(key), list)
                       and all(isinstance(item, str) for item in request[key]) for key in keys)):
        raise ValueError('Неверный формат настроек доступа')


def wan_mark(catalog, wan):
    if not wan:
        return None
    if wan.startswith('vpn:'):
        from site_magic_transit import exit_mark, kernel_routes
        return exit_mark(catalog, wan, kernel_routes('rule', 'show'), require_default=False)
    row, = selected(catalog['wans'], [wan])
    table = str(row.get('routing_table'))
    if not table.isdecimal():
        raise ValueError('UniFi не указал таблицу выбранного WAN')
    rules = json.loads(command('ip', '-j', '-4', 'rule', 'show'))
    marks = {f"{rule['fwmark']}/{rule['fwmask']}" for rule in rules
             if str(rule.get('table', '')).split('.')[0] == table
             and 'fwmark' in rule and 'fwmask' in rule}
    if len(marks) != 1:
        raise ValueError('Не удалось однозначно определить метку выбранного WAN')
    return marks.pop()


def compile_policy(catalog, request):
    validate(request)
    server, = selected(catalog['servers'], [request['server']])
    if server['protocol'] != 'wireguard':
        raise ValueError('Пилот доступен для WireGuard')
    peers = selected([p for p in catalog['clients'] if p['server_id'] == server['id']], request['clients'])
    if not request['all'] and not peers:
        raise ValueError('Выберите клиентов WireGuard')
    fallback = wan_mark(catalog, request['wan'])
    sources = [server['subnet']] if request['all'] else [p['address'] + '/32' for p in peers]
    interface = wireguard_interface(server['subnet'])
    home, magic = catalog['homeNetworks'], catalog['siteMagicNetworks']
    allowed = {row['subnet'] for row in selected(home, request['home']) + selected(magic, request['magic'])}
    internal = {row['subnet'] for row in home + magic}
    native = rule_rows('mangle', NATIVE_PBR)
    ids = {r['id'] for r in selected(catalog['rules'], request['rules'])}
    matches = native_matches(native, ids)
    for earlier, later in read_json(RULE_ORDER) or []:
        if earlier == later or not {earlier, later} <= ids:
            continue
        first, = native_matches(native, {earlier})
        second, = native_matches(native, {later})
        if matches.index(first) > matches.index(second):
            matches.remove(first)
            matches.insert(matches.index(second), first)
    routes = [
        ['-m', 'addrtype', '--dst-type', 'LOCAL', '-j', 'RETURN'],
        *[['-d', cidr, '-j', 'RETURN'] for cidr in sorted(internal)],
    ]
    for match, mark in matches:
        routes.extend([match + ['-j', 'MARK', '--set-xmark', mark], match + ['-j', 'RETURN']])
    if fallback:
        routes.append(['-j', 'MARK', '--set-xmark', fallback])
    # Most specific subnet wins when two discovered destinations overlap.
    restrictions = [
        ['-d', str(network), '-j', 'RETURN' if str(network) in allowed else 'DROP']
        for network in sorted(map(ipaddress.IPv4Network, internal),
                              key=lambda n: (-n.prefixlen, n.network_address))
    ]
    hooks = [['-i', interface, '-s', str(ipaddress.IPv4Network(source))] for source in sorted(set(sources))]
    return hooks, routes, restrictions


def assignments(value):
    if not value:
        return []
    if isinstance(value, list):
        return value
    if value['all']:
        return [value]
    return [{**value, 'clients': [peer]} for peer in value['clients']]


def policy_key(row):
    return row['server'], '' if row['all'] else row['clients'][0]


def merge_policies(current, changes):
    by_key = {policy_key(row): row for row in assignments(current)}
    for row in changes:
        if row['all']:
            by_key = {key: value for key, value in by_key.items() if key[0] != row['server']}
        by_key[policy_key(row)] = row
    return list(by_key.values())


def compile_assignments(catalog, value):
    if not value:
        return None
    if isinstance(value, dict):
        return compile_policy(catalog, value)
    hooks, routes, restrictions = [], [], []
    # Individual assignments run before a server-wide default.
    for policy in sorted(value, key=lambda row: row['all']):
        sources, route_entries, filter_entries = compile_policy(catalog, policy)
        for scope in sources:
            hooks.append(scope)
            routes.extend(scope + entry for entry in [*route_entries, ['-j', 'RETURN']])
            restrictions.extend(scope + entry for entry in [*filter_entries, ['-j', 'RETURN']])
    return hooks, routes, restrictions


def live_assignments(catalog):
    value = read_json(PENDING) or read_json(SAVED)
    if isinstance(value, list):
        if not attached():
            return []
        hooks, routes, restrictions = compile_assignments(catalog, value)
        for table, chain, expected in [('mangle', ROUTE_CHAIN, routes), ('filter', FILTER_CHAIN, restrictions)]:
            rows = rule_rows(table)
            actual = [normalize_rule(row[2:]) for row in rows if row[:2] == ['-A', chain]]
            if actual != [normalize_rule(row) for row in expected]:
                return []
            parent = NATIVE_PREROUTING if table == 'mangle' else 'FORWARD'
            active_hooks = [normalize_rule(row[2:-2]) for row in rows
                            if row[:2] == ['-A', parent] and row[-2:] == ['-j', chain]]
            if sorted(active_hooks) != sorted(normalize_rule(scope) for scope in hooks):
                return []
        return value
    return [row for server, policy in active_selections(catalog).items()
            for row in assignments({**policy, 'server': server})]


def normalize_rule(row):
    # iptables lists source and destination selectors before the input interface.
    prefix = []
    row = list(row)
    for selector in ('-s', '-d', '-i'):
        if selector in row:
            index = row.index(selector)
            prefix.extend(row[index:index + 2])
            del row[index:index + 2]
    return prefix + row


def render(table, parent, chain, hooks=(), rules=()):
    existing = rule_rows(table)
    current = ['-N', chain] in existing
    definition = [f'*{table}']
    if current:
        definition.extend(shlex.join(['-D', *row[1:]]) for row in existing
                          if row[:2] == ['-A', parent] and row[-2:] == ['-j', chain])
        definition.append(f'-F {chain}')
    if hooks:
        if not current:
            definition.append(f'-N {chain}')
        definition.extend(' '.join(['-A', chain, *rule]) for rule in rules)
        operation = '-I' if table == 'filter' else '-A'
        definition.extend(shlex.join([operation, parent, *scope, '-j', chain]) for scope in hooks)
    elif current:
        definition.append(f'-X {chain}')
    return '\n'.join([*definition, 'COMMIT', ''])


def transactions(policy=None):
    hooks, routes, restrictions = policy or ((), (), ())
    return [
        render('filter', 'FORWARD', FILTER_CHAIN, hooks, restrictions),
        render('mangle', NATIVE_PREROUTING, ROUTE_CHAIN, hooks, routes),
    ]


def restore(data, *, test=False):
    command('iptables-restore', '-w', '3', '--noflush', *(['--test'] if test else []), data=data)


SAVED = BACKUP.with_name('vpn-access-policy.json')
PENDING = Path('/run/awg-vpn-access-pending.json')


def write_json(path, value):
    temporary = path.with_suffix('.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream)
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)


def read_json(path):
    return json.loads(path.read_text()) if path.exists() else None


def installed():
    return any(row == ['-N', ROUTE_CHAIN] for row in rule_rows('mangle'))


def attached():
    route = rule_rows('mangle')
    filters = rule_rows('filter')
    route_hooks = [row[2:-2] for row in route if row[:2] == ['-A', NATIVE_PREROUTING]
                   and row[-2:] == ['-j', ROUTE_CHAIN]]
    filter_hooks = [row[2:-2] for row in filters if row[:2] == ['-A', 'FORWARD']
                    and row[-2:] == ['-j', FILTER_CHAIN]]
    return bool(route_hooks and sorted(route_hooks) == sorted(filter_hooks))


def replace_policy(policy):
    changes = transactions(policy)
    for data in changes:
        restore(data, test=True)
    for data in changes:
        restore(data)


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument('action', choices=['check', 'trial', 'apply', 'rollback', 'rollback-after',
                                        'backup', 'restore', 'reconcile'])
    cli.add_argument('--panel-dir', default='/data/awg-native')
    cli.add_argument('--require-backup', action='store_true')
    cli.add_argument('--seconds', type=int, default=120)
    args = cli.parse_args()
    if args.action == 'rollback-after':
        time.sleep(args.seconds)
        args.action = 'rollback'
    with open('/run/awg-vpn-access.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        run(args)


def run(args):
    saved = read_json(SAVED)
    pending = read_json(PENDING)
    if args.action == 'backup':
        if pending or (installed() and not saved):
            raise ValueError('Завершите текущую проверку перед созданием копии')
        snapshot = {'created': int(time.time() * 1000), 'policy': saved,
                    'routes': command('ip', '-4', 'route', 'show', 'table', 'all'),
                    'rules': command('ip', '-4', 'rule', 'show'),
                    'firewall': command('iptables-save')}
        write_json(BACKUP, snapshot)
        print(json.dumps({'created': snapshot['created']}))
        return
    if args.action == 'rollback':
        replace_policy(None)
        PENDING.unlink(missing_ok=True)
        return
    if args.action == 'reconcile' and not (pending or saved):
        return
    sys.path.insert(0, args.panel_dir)
    from panel_service import vpn_client_access_catalog

    backup = read_json(BACKUP) if args.action in ('trial', 'apply', 'restore') else None
    if args.action in ('trial', 'apply', 'restore') and not backup:
        raise ValueError('Сначала сделайте бэкап маршрутов')
    if args.action == 'reconcile':
        current = pending or saved
        if not attached():
            replace_policy(compile_assignments(vpn_client_access_catalog(), current))
        return
    if args.action == 'restore':
        request = backup.get('policy')
    else:
        request = json.load(sys.stdin)
    if args.action == 'apply' and isinstance(request, dict) and 'policies' in request:
        request = request['policies']
    if args.action == 'apply' and (not pending or pending != request):
        raise ValueError('Сначала проверьте этот набор правил')
    if args.action == 'trial' and isinstance(request, dict) and 'changes' in request:
        changes = request['changes']
        if not isinstance(changes, list) or not changes:
            raise ValueError('Выберите клиентов WireGuard')
        for row in changes:
            validate(row)
            if len(row['clients']) != (0 if row['all'] else 1):
                raise ValueError('Неверный набор клиентов')
        request = merge_policies(pending or saved, changes)
    elif args.action in ('trial', 'check') and request is not None:
        validate(request)
        if args.action == 'trial':
            request = merge_policies(pending or saved, assignments(request))
    catalog = vpn_client_access_catalog()
    policy = compile_assignments(catalog, request)
    if args.action == 'check':
        for data in transactions(policy):
            restore(data, test=True)
        print(json.dumps({'kernel_check': 'ok'}))
        return
    previous = pending or saved
    previous_policy = compile_assignments(catalog, previous)
    try:
        replace_policy(policy)
        if args.action == 'trial':
            write_json(PENDING, request)
        else:
            if request is None:
                SAVED.unlink(missing_ok=True)
            else:
                write_json(SAVED, request)
            PENDING.unlink(missing_ok=True)
    except (ValueError, OSError, subprocess.SubprocessError):
        replace_policy(previous_policy)
        raise
    print(json.dumps({'ok': True, 'pending': request if args.action == 'trial' else None}))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
