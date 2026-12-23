"""Manage a persistent, isolated inbound AmneziaWG server."""
import base64
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
import time

from inbound_pbr_path import InboundPath, PathError, link_name

ROOT = Path(__file__).resolve().parent
RUN = Path('/run/vpn-suite-awg-server')
LOCK = RUN.with_suffix('.lock')
STATE = RUN / 'state.json'
SETTINGS = ROOT / 'inbound-server' / 'settings.json'
UNIT = 'vpn-suite-awg-server'
NS = 'awg-trial-panel'
IFACE = 'awgtpanel'
SERVER = ipaddress.ip_address('198.18.78.1')
NETWORK = ipaddress.ip_network('198.18.78.0/24')
HTTP_PORT = 18078
PBR_JOURNAL = RUN / 'pbr.json'
WHEEL = ROOT / 'awg-server-qr.whl'
if WHEEL.is_file():
    sys.path.append(str(WHEEL))


def cmd(*args, data=None, check=True):
    return subprocess.run(args, input=data, text=True, capture_output=True,
                          check=check, timeout=8).stdout.strip()


def awg(*args, data=None):
    return cmd('ip', 'netns', 'exec', NS, str(ROOT / 'bin/awg'), *args, data=data)


def firewall(config, operation, check=True):
    return cmd('iptables', '-w', '3', operation, 'INPUT', '-i', config['wan'],
               '-d', config['endpoint'] + '/32', '-p', 'udp', '--dport',
               str(config['port']), '-m', 'comment', '--comment', UNIT, '-j', 'ACCEPT',
               check=check)


def read(path):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return {}


def save(path, config):
    path.parent.mkdir(mode=0o700, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as temporary:
        try:
            json.dump(config, temporary)
            temporary.flush()
            os.fsync(temporary.fileno())
            Path(temporary.name).replace(path)
        finally:
            Path(temporary.name).unlink(missing_ok=True)


def pbr_path(policy, siblings=()):
    address = ipaddress.IPv4Address(policy['address'])
    legacy = 'slot' not in policy
    slot = int(address) - int(SERVER)
    if not legacy and (not 1 <= slot <= 16 or policy['slot'] != slot):
        raise PathError('Inbound PBR address is outside the client slots')
    token = 'awg' if legacy else f'p{slot}'
    return InboundPath(token=token, peer=str(address) + '/32',
                       root_addr=policy['root_addr'], ns_addr=policy['ns_addr'],
                       table=policy['table'], egress_dev=policy['egress_dev'],
                       netns=NS, journal_path=PBR_JOURNAL if legacy else RUN / f'pbr-{slot}.json',
                       namespace_table=None if legacy else 10000 + slot,
                       sibling_links=siblings)


def policies(value):
    if value is None:
        return []
    if isinstance(value, dict):
        return [value]
    if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
        raise PathError('Inbound PBR settings must contain policy objects')
    return value


def prepare_pbr(config):
    result = []
    clients, ranges = set(), []
    for policy in policies(config.get('pbr')):
        client_id = policy.get('client')
        peer = config['clients'].get(client_id)
        if peer is None or client_id in clients:
            raise PathError('Inbound PBR requires distinct existing clients')
        clients.add(client_id)
        slot = int(ipaddress.IPv4Address(peer['address'])) - int(SERVER)
        entry = {**policy, 'address': peer['address'], 'slot': slot}
        transit = ipaddress.IPv4Network(pbr_path(entry).transit)
        if transit.overlaps(NETWORK) or any(transit.overlaps(other) for other in ranges):
            raise PathError('Inbound PBR transit networks must be disjoint')
        ranges.append(transit)
        result.append(entry)
    return result


def remove_pbr(runtime, client_id=None):
    active = policies(runtime.get('pbr'))
    paths = [(policy, pbr_path(policy)) for policy in active]
    known = {path.journal_path for _, path in paths}
    journals = set(RUN.glob('pbr-*.json'))
    if PBR_JOURNAL.exists():
        journals.add(PBR_JOURNAL)
    if journals - known:
        raise PathError('Unrecognized inbound PBR journal; refusing cleanup')
    incomplete = False
    for policy, path in reversed(paths):
        if client_id is not None and policy['client'] != client_id:
            continue
        if path.journal_path.exists():
            incomplete |= not path.remove()['complete']
    if incomplete:
        raise PathError('Inbound PBR cleanup incomplete')


def exits():
    """Only offer marked UniFi VPN-client tables with an unambiguous default."""
    rules = json.loads(cmd('ip', '-j', '-4', 'rule', 'show'))
    tables = {}
    for rule in rules:
        name = str(rule.get('table', ''))
        match = re.fullmatch(r'([0-9]+)(?:\.wgclt[0-9]+)?', name)
        if rule.get('fwmark') is None or not match:
            continue
        number = int(match[1])
        if 1 <= number <= 250:
            tables.setdefault(number, set()).add(name)
    result = []
    for number, names in sorted(tables.items()):
        if len(names) != 1:
            continue
        name = next(iter(names))
        try:
            routes = json.loads(cmd('ip', '-j', '-4', 'route', 'show', 'table', name))
        except subprocess.CalledProcessError:
            continue  # A policy rule can outlive its inactive routing table.
        defaults = [row for row in routes if row.get('dst') == 'default']
        if len(defaults) != 1:
            continue
        device = defaults[0].get('dev', '')
        if re.fullmatch(r'wgclt[0-9]+', device) and 'linkdown' not in defaults[0].get('flags', []):
            result.append({'table': number, 'egress_dev': device,
                           'label': f'{device} · таблица {number}'})
    return result


def set_exit(peer_id, table):
    config = read(SETTINGS)
    peer = config.get('clients', {}).get(peer_id) if isinstance(peer_id, str) else None
    if peer is None:
        raise PathError('Клиент не найден')
    available = exits() if table is not None else []
    choice = next((item for item in available if type(table) is int and item['table'] == table), None)
    if table is not None and choice is None:
        raise PathError('Выбранный VPN-выход недоступен')
    previous = policies(config.get('pbr'))
    current = next((item for item in previous if item.get('client') == peer_id), None)
    if (current is None and choice is None) or (current and choice
            and current['table'] == table and current['egress_dev'] == choice['egress_dev']):
        return {'saved': True}
    updated = [item for item in previous if item.get('client') != peer_id]
    if choice:
        slot = int(ipaddress.IPv4Address(peer['address'])) - int(SERVER)
        base = ipaddress.IPv4Address('198.18.79.0') + 4 * (slot - 1)
        updated.append(dict(client=peer_id, table=table, egress_dev=choice['egress_dev'],
                            root_addr=f'{base + 1}/30', ns_addr=f'{base + 2}/30'))
    candidate = {**config, 'pbr': updated}
    prepare_pbr(candidate)
    if updated and cmd('sysctl', '-n', 'net.ipv4.ip_forward') != '1':
        raise PathError('Для VPN-выхода требуется IPv4 forwarding')
    running = bool(read(STATE).get('ready'))
    if STATE.exists() and not running:
        raise PathError('Дождитесь завершения запуска или остановки сервера')
    save(SETTINGS, candidate)
    if running:
        try:
            cmd('systemctl', 'restart', '--no-block', UNIT + '.service')
        except (OSError, subprocess.SubprocessError):
            save(SETTINGS, config)
            raise
    return {'saved': True, 'restarting': running}


def status():
    config = read(SETTINGS)
    runtime = read(STATE)
    running = bool(runtime.get('ready'))
    stamps, traffic = {}, {}
    if running:
        try:
            stamps = dict(line.split() for line in awg('show', IFACE, 'latest-handshakes').splitlines())
            traffic = {key: int(rx) for key, rx, _ in
                       (line.split() for line in awg('show', IFACE, 'transfer').splitlines())}
        except subprocess.CalledProcessError:
            running = False
    assigned = {item['client']: item['table'] for item in policies(config.get('pbr'))}
    return {'running': running, 'port': config.get('port'), 'exits': exits(),
            'clients': [{'id': key, 'name': peer['name'], 'address': peer['address'],
                         'exit_table': assigned.get(key),
                         'handshake': int(stamps.get(key, 0)), 'received': traffic.get(key, 0)}
                        for key, peer in config.get('clients', {}).items()]}


def bind_options(port):
    if type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError('Укажите UDP-порт от 1024 до 65535.')
    if NS in [line.split()[0] for line in cmd('ip', 'netns', 'list').splitlines()]:
        raise ValueError('Тестовое сетевое пространство уже занято.')
    if Path(f'/sys/class/net/{IFACE}').exists():
        raise ValueError('Тестовый интерфейс уже занят.')
    if cmd('ss', '-Hlun', f'sport = :{port}'):
        raise ValueError('UDP-порт уже занят.')
    route = json.loads(cmd('ip', '-j', '-4', 'route', 'get', '1.1.1.1'))[0]
    endpoint = ipaddress.IPv4Address(route['prefsrc'])
    if not endpoint.is_global:
        raise ValueError('На активном WAN нужен публичный IPv4.')
    routes = json.loads(cmd('ip', '-j', '-4', 'route', 'show', 'table', 'all'))
    if any(NETWORK.overlaps(ipaddress.ip_network(item['dst'], strict=False))
           for item in routes if item.get('dst') not in (None, 'default')):
        raise ValueError('Тестовая подсеть пересекается с существующим маршрутом.')
    return {'port': port, 'wan': route['dev'], 'endpoint': str(endpoint)}


def start(port):
    config = read(SETTINGS)
    if STATE.exists():
        raise ValueError('Сервер уже запущен или запускается.')
    if config and port != config['port']:
        raise ValueError('Используйте сохранённый UDP-порт для существующих профилей.')
    bind_options(port)
    if not config:
        private = cmd(str(ROOT / 'bin/awg'), 'genkey')
        headers = random.SystemRandom().sample(range(1000000000, 2000000000), 4)
        config = {'port': port, 'private': private, 'clients': {},
                  'public': cmd(str(ROOT / 'bin/awg'), 'pubkey', data=private + '\n'),
                  'parameters': dict(Jc=4, Jmin=40, Jmax=70, S1=31, S2=48,
                                     **{f'H{i}': value for i, value in enumerate(headers, 1)})}
        save(SETTINGS, config)
    cmd('systemctl', 'enable', '--now', '--no-block', UNIT + '.service')
    return {'starting': True}


def client(name):
    name = name.strip() if isinstance(name, str) else ''
    if not name or len(name) > 64 or not name.isprintable():
        raise ValueError('Укажите имя клиента длиной до 64 символов.')
    config = read(SETTINGS)
    runtime = read(STATE)
    if not runtime.get('ready'):
        raise ValueError('Сначала запустите сервер.')
    peers = config['clients']
    if len(peers) >= 16 or any(peer['name'] == name for peer in peers.values()):
        raise ValueError('Имя уже используется или достигнут предел в 16 клиентов.')
    from qrcode import QRCode
    private = cmd(str(ROOT / 'bin/awg'), 'genkey')
    public = cmd(str(ROOT / 'bin/awg'), 'pubkey', data=private + '\n')
    used = {peer['address'] for peer in peers.values()}
    address = next(str(SERVER + offset) for offset in range(1, 17) if str(SERVER + offset) not in used)
    parameters = '\n'.join(f'{key} = {value}' for key, value in config['parameters'].items())
    profile = (f'[Interface]\nPrivateKey = {private}\nAddress = {address}/32\n'
               f'{parameters}\n\n[Peer]\nPublicKey = {config["public"]}\n'
               f'AllowedIPs = {SERVER}/32\nEndpoint = {runtime["endpoint"]}:{config["port"]}\n'
               'PersistentKeepalive = 15\n')
    qr = QRCode(border=4)
    qr.add_data(profile)
    matrix = qr.get_matrix()
    size = len(matrix)
    path = ''.join(f'M{x} {y}h1v1h-1z' for y, row in enumerate(matrix)
                   for x, filled in enumerate(row) if filled)
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" '
           f'shape-rendering="crispEdges"><path fill="white" d="M0 0h{size}v{size}H0z"/>'
           f'<path d="{path}"/></svg>')
    awg('set', IFACE, 'peer', public, 'allowed-ips', address + '/32')
    peers[public] = {'name': name, 'address': address}
    try:
        save(SETTINGS, config)
    except OSError:
        awg('set', IFACE, 'peer', public, 'remove')
        raise
    return {'qr': 'data:image/svg+xml;base64,' + base64.b64encode(svg.encode()).decode()}


def revoke(peer_id):
    config = read(SETTINGS)
    peers = config.get('clients', {})
    if not isinstance(peer_id, str) or peer_id not in peers:
        raise ValueError('Клиент уже отозван или недоступен.')
    active = policies(config.get('pbr'))
    remaining = [policy for policy in active if policy.get('client') != peer_id]
    if len(remaining) != len(active):
        if remaining:
            config['pbr'] = remaining
        else:
            del config['pbr']
    del peers[peer_id]
    save(SETTINGS, config)
    if read(STATE).get('ready'):
        try:
            awg('set', IFACE, 'peer', peer_id, 'remove')
            remove_pbr(read(STATE), peer_id)
        except (OSError, subprocess.SubprocessError, PathError):
            cmd('systemctl', 'stop', '--no-block', UNIT + '.service')
            raise ValueError('Клиент удалён из настроек. Сервер остановлен, запустите его заново.')
    return {'revoked': True}


def action(data):
    if not isinstance(data, dict):
        raise ValueError('Неверный запрос.')
    with LOCK.open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        operation = data.get('action')
        if operation == 'start':
            return start(data.get('port'))
        if operation == 'stop':
            cmd('systemctl', 'disable', '--now', '--no-block', UNIT + '.service')
            return {'running': False}
        if operation == 'create':
            return client(data.get('name'))
        if operation == 'revoke':
            return revoke(data.get('id'))
        if operation == 'set-exit':
            if 'table' not in data:
                raise PathError('Выберите VPN-выход или отключите политику')
            return set_exit(data.get('id'), data['table'])
        raise ValueError('Неизвестное действие.')


def interfaces():
    config = read(SETTINGS)
    if PBR_JOURNAL.exists() or any(RUN.glob('pbr-*.json')):
        raise PathError('Previous inbound PBR cleanup is incomplete')
    runtime = bind_options(config['port'])
    active = prepare_pbr(config)
    if active:
        runtime['pbr'] = active
    save(STATE, runtime)
    cmd('ip', 'netns', 'add', NS)
    engine = subprocess.Popen([str(ROOT / 'bin/amneziawg-go'), '-f', IFACE],
                              stdin=subprocess.DEVNULL)
    for _ in range(40):
        if Path(f'/sys/class/net/{IFACE}').exists():
            break
        if engine.poll() is not None:
            raise RuntimeError('AmneziaWG engine exited')
        time.sleep(0.1)
    cmd('ip', 'link', 'set', IFACE, 'netns', NS)
    parameters = tuple(str(part).lower() for pair in config['parameters'].items() for part in pair)
    awg('set', IFACE, 'listen-port', str(config['port']), 'private-key', '/dev/stdin',
        *parameters, data=config['private'] + '\n')
    for key, peer in config['clients'].items():
        awg('set', IFACE, 'peer', key, 'allowed-ips', peer['address'] + '/32')
    cmd('ip', '-n', NS, 'addr', 'add', f'{SERVER}/{NETWORK.prefixlen}', 'dev', IFACE)
    cmd('ip', '-n', NS, 'link', 'set', 'lo', 'up')
    cmd('ip', '-n', NS, 'link', 'set', IFACE, 'up')
    if active:
        if cmd('sysctl', '-n', 'net.ipv4.ip_forward') != '1':
            raise PathError('Inbound PBR requires IPv4 forwarding on the gateway')
        installed = []
        for policy in active:
            path = pbr_path(policy, installed)
            path.install()
            installed.append(link_name(path.token))
        cmd('ip', 'netns', 'exec', NS, 'sysctl', '-w',
            f'net.ipv4.conf.{IFACE}.forwarding=1')
    web = RUN / 'www'
    web.mkdir(exist_ok=True)
    (web / 'index.html').write_text('AmneziaWG LTE OK\n')
    http = subprocess.Popen(['ip', 'netns', 'exec', NS, '/usr/bin/python3', '-m', 'http.server',
                             str(HTTP_PORT), '--bind', str(SERVER), '--directory', str(web)])
    firewall(runtime, '-I')
    runtime['ready'] = True
    save(STATE, runtime)
    return engine, http


def serve():
    with LOCK.open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        engine, http = interfaces()
    while engine.poll() is None and http.poll() is None:
        time.sleep(1)
    raise RuntimeError('Isolated server process exited')


def cleanup():
    config = read(STATE)
    if config:
        firewall(config, '-D', check=False)
        remove_pbr(config)
        cmd('ip', 'netns', 'del', NS, check=False)
        cmd('ip', 'link', 'del', IFACE, check=False)
        STATE.unlink(missing_ok=True)
        (RUN / 'www/index.html').unlink(missing_ok=True)
        (RUN / 'state.tmp').unlink(missing_ok=True)


if __name__ == '__main__':
    {'serve': serve, 'cleanup': cleanup}[sys.argv[1]]()
