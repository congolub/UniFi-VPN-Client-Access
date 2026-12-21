"""Optional HTTPS availability probe for outgoing AmneziaWG connections."""

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import socket
import subprocess
from urllib.parse import urlsplit

from vpn_access_pilot import BACKUP, read_json, write_json

CONFIG = BACKUP.with_name('health-check.json')


def url():
    return (read_json(CONFIG) or {}).get('url', '')


def target(value):
    if not isinstance(value, str) or len(value) > 512 or any(c.isspace() or ord(c) < 32 for c in value):
        raise ValueError('Некорректный адрес проверки HTTPS.')
    parsed = urlsplit(value)
    host = parsed.hostname
    if (parsed.scheme != 'https' or not host or parsed.port not in (None, 443)
            or parsed.username is not None or parsed.query or parsed.fragment
            or '\\' in value or not host.isascii()):
        raise ValueError('Укажите публичный HTTPS-адрес на порту 443 без учётных данных и параметров.')
    try:
        addresses = {ipaddress.IPv4Address(item[4][0]) for item in
                     socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)}
    except socket.gaierror as error:
        raise ValueError('Не удалось разрешить адрес проверки HTTPS.') from error
    if not addresses or any(not ip.is_global or ip.is_multicast for ip in addresses):
        raise ValueError('Адрес проверки HTTPS должен разрешаться только в публичные IPv4.')
    return host, str(min(addresses))


def configure(value, connections):
    if value != '':
        endpoint = target(value)
        slots = [row['id'] for row in connections if row.get('bound') and row.get('enabled')]
        if not slots or any(slot not in ('1', '2', '3', '4') for slot in slots):
            raise ValueError('Для проверки адреса включите хотя бы один туннель AmneziaWG.')

        def ns(*args, timeout):
            return subprocess.check_output(['ip', 'netns', 'exec', 'awgm', *args],
                                           text=True, stderr=subprocess.DEVNULL, timeout=timeout)

        with ThreadPoolExecutor(max_workers=len(slots)) as executor:
            checks = [executor.submit(probe_target, ns, 'awgo' + slot, value, endpoint)
                      for slot in slots]
            for slot, check in zip(slots, checks):
                try:
                    check.result()
                except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                    raise ValueError(f'HTTPS-проверка через туннель {slot} не прошла. '
                                     'Сохранённый адрес проверки остался прежним.') from error
    write_json(CONFIG, {'url': value})
    return value


def probe(ns, interface, value):
    return probe_target(ns, interface, value, target(value))


def probe_target(ns, interface, value, endpoint):
    host, address = endpoint
    # Pin the validated address and keep TLS hostname verification enabled.
    output = ns('curl', '-4', '--interface', interface, '--noproxy', '*', '--globoff',
                '--proto', '=https', '--resolve', f'{host}:443:{address}',
                '--connect-timeout', '4', '--max-time', '7', '--silent', '--output', '/dev/null',
                '--write-out', '%{http_code} %{time_starttransfer}', '--', value, timeout=9)
    status, seconds = output.split()
    if not 200 <= int(status) < 300:
        raise RuntimeError('HTTPS-проверка не получила успешный ответ.')
    return float(seconds)
