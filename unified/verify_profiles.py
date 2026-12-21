"""Verify the links between VPN Suite slots and native VPN profiles."""

import json
import subprocess
from pathlib import Path


def profile_links():
    slots = sorted(Path('/data/awg-native/connections').glob('*/meta.json'))
    if not slots:
        return {}
    result = subprocess.run(
        ['runuser', '-u', 'postgres', '--', 'psql', '-XAt', '-p', '5434',
         '-d', 'unifi-network', '-v', 'ON_ERROR_STOP=1', '-c', '''
            SELECT COALESCE(json_agg(json_build_array(id,
                dynamic_part->>'wireguard_client_configuration_filename')), '[]')
            FROM config.network_conf
            WHERE purpose = 'vpn-client' AND vpn_type = 'wireguard-client'
         '''],
        cwd='/', capture_output=True, text=True, check=True, timeout=15,
    )
    profiles = json.loads(result.stdout)
    links = {}
    for path in slots:
        slot = path.parent.name
        marker = f'amneziawg-{slot}.conf'
        matches = [profile for profile, filename in profiles if filename == marker]
        expected = json.loads(path.read_text()).get('network_id') or ''
        if matches != ([expected] if expected else []):
            raise ValueError(f'VPN slot {slot} has an inconsistent native profile link.')
        links[slot] = expected
    return links


if __name__ == '__main__':
    try:
        print(json.dumps(profile_links(), sort_keys=True))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(f'Unable to verify existing VPN profiles: {error}') from None
