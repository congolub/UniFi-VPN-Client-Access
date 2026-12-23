"""Mocked-OS tests for the Stage 1 inbound PBR path.

The fake OS models live state (rules, links, netns contents, routing tables and
iptables chains/hooks), applies the commands this module issues to that model,
records every argv, and can fail **exactly one** matching command. It also honours
the ownership journal this module writes, so each test gets its own throwaway
journal inside a temp directory — no test can poison another.

Run from the repository root:  python -B -m unittest discover -s tests -v
"""
import ipaddress
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'unified'))

import inbound_pbr_path as module  # noqa: E402


PEER = '100.64.0.9/32'
ROOT_ADDR = '10.249.0.1/30'
NS_ADDR = '10.249.0.2/30'
TRANSIT = '10.249.0.0/30'
NETNS = 'awgm'
AWG_IF = 'awgs1'
LINK = 'vpninb0-a1'
NS_LINK = 'vpninb0a1p'
TABLE = 180

FOREIGN_RULES = """5000: from 100.64.0.7 fwmark 0x64/0xffffffff table 200
5010: from all fwmark 0x1/0x64 lookup UBIOS_PREROUTING_PBR
"""

FOREIGN_LINKS = f"""1: lo: <LOOPBACK,UP> mtu 65536 state UNKNOWN
2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500 state UP
7: {AWG_IF}: <POINTOPOINT,NOARP,UP> mtu 1420 state UNKNOWN
9: vpninb0-otherp: <BROADCAST,MULTICAST> mtu 1500 state DOWN
"""

OWN_LINKS = """1: lo: <LOOPBACK,UP> mtu 65536 state UNKNOWN
2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500 state UP
"""

NETNS_LINKS = f"""1: lo: <LOOPBACK,UP> mtu 65536 state UNKNOWN
7: {AWG_IF}: <POINTOPOINT,NOARP,UP> mtu 1420 state UNKNOWN
"""

MAIN_ROUTES = 'default via 192.168.1.1 dev eth0 proto dhcp\n100.64.0.9 dev awgs1 scope link\n'
TABLE_EGRESS = [f'default via 192.168.1.1 dev eth0']


class FakeOS:
    """Stateful fake: serves foreign state, mutates only what commands create."""

    def __init__(self, *, fail_match=None, links=OWN_LINKS, ns_links=NETNS_LINKS,
                 rules=FOREIGN_RULES, chains=('UBIOS_PREROUTING_JUMP',), table_routes=(),
                 netns_list='awgm: (id 0)\n', main_routes=MAIN_ROUTES):
        self.calls: list[tuple[str, ...]] = []
        self.fail_match = fail_match
        self.failed = False
        self.links = module.parse_link_names(links)
        self.ns_links = module.parse_link_names(ns_links)
        self.rules = [row[:] for row in module.parse_ip_rules(rules)]
        self.chains = list(chains)
        self.hooks: list[list[str]] = []
        self.table_routes = {str(TABLE): [row.split() for row in table_routes]}
        self.netns_list = netns_list
        self.main_routes = main_routes

    # ---- fake command interpreter ----------------------------------------

    def __call__(self, *args: str) -> str:
        argv = tuple(str(part) for part in args)
        self.calls.append(argv)
        if (not self.failed) and self.fail_match and re.search(self.fail_match, ' '.join(argv)):
            self.failed = True
            raise module.PathError('injected failure: ' + ' '.join(argv))
        self._apply(argv)
        return self._read(argv)

    def _inside(self, argv):
        return argv[:4] == ('ip', 'netns', 'exec', NETNS)

    def _read(self, argv) -> str:
        if argv[:4] == ('ip', '-4', 'rule', 'list'):
            return '\n'.join(row[0] + ': ' + ' '.join(row[1:]) for row in self.rules
                             if row[0].isdigit()) + '\n'
        if argv[:4] == ('ip', '-o', 'link', 'list'):
            return '\n'.join(f'{i+1}: {n}: <UP>' for i, n in enumerate(self.links)) + '\n'
        if self._inside(argv) and argv[4:8] == ('ip', '-o', 'link', 'list'):
            return '\n'.join(f'{i+1}: {n}: <UP>' for i, n in enumerate(self.ns_links)) + '\n'
        if argv[:3] == ('ip', 'netns', 'list'):
            return self.netns_list
        if argv == ('iptables', '-w', '3', '-S'):
            return '\n'.join(f'-N {name}' for name in self.chains) + '\n'
        if argv[:2] == ('ip', '-4') and argv[2:4] == ('route', 'show'):
            if 'table' in argv:
                table = argv[argv.index('table') + 1]
                if table == 'main':
                    return self.main_routes
                return '\n'.join(' '.join(row) for row in
                                 self.table_routes.get(table, [])) + '\n'
            return self.main_routes
        if self._inside(argv) and argv[4:6] == ('ip', 'route') and 'show' in argv:
            return '\n'.join(' '.join(row) for row in self.table_routes.get('netns', [])) + '\n'
        return ''

    def _apply(self, argv) -> None:  # noqa: C901 - a small command interpreter
        inside = self._inside(argv)
        if argv[:3] == ('ip', 'rule', 'add'):
            self.rules.append(list(argv[3:]))
        elif argv[:3] == ('ip', 'rule', 'del'):
            self.rules = [row for row in self.rules if row != list(argv[3:])]
        elif argv[:3] == ('ip', 'link', 'add'):
            self.links.append(argv[3])
            if 'netns' in argv:
                self.ns_links.append(argv[argv.index('name') + 1])
        elif argv[:3] == ('ip', 'link', 'del') and not inside:
            name = argv[3]
            self.links = [item for item in self.links if item != name]
            if name == LINK:
                self.ns_links = [item for item in self.ns_links if item != NS_LINK]
        elif inside and argv[4:7] == ('ip', 'link', 'del'):
            self.ns_links = [item for item in self.ns_links if item != argv[7]]
        elif argv[:3] == ('ip', 'route', 'add') or (inside and argv[4:7] == ('ip', 'route', 'add')):
            row = list(argv[7:]) if inside else list(argv[3:])
            table = 'netns' if inside else (argv[argv.index('table') + 1] if 'table' in argv else 'main')
            self.table_routes.setdefault(table, []).append(row)
        elif argv[:3] == ('ip', 'route', 'del') or (inside and argv[4:7] == ('ip', 'route', 'del')):
            row = list(argv[7:]) if inside else list(argv[3:])
            table = 'netns' if inside else (argv[argv.index('table') + 1] if 'table' in argv else 'main')
            rows = self.table_routes.get(table, [])
            if row in rows:
                rows.remove(row)
        elif argv[:4] == ('iptables', '-w', '3', '-N'):
            self.chains.append(argv[4])
        elif argv[:4] == ('iptables', '-w', '3', '-X'):
            self.chains = [name for name in self.chains if name != argv[4]]
        elif argv[:4] == ('iptables', '-w', '3', '-D') and argv[4] in ('FORWARD', 'INPUT'):
            self.hooks.remove(list(argv[4:]))
        elif argv[:4] in (('iptables', '-w', '3', '-A'), ('iptables', '-w', '3', '-I')):
            chain, rest = argv[4], list(argv[5:])
            if chain in ('FORWARD', 'INPUT'):
                if rest and rest[0] == '1':
                    self.hooks.insert(0, [chain] + rest[1:])
                else:
                    self.hooks.append([chain] + rest)

    # ---- assertion helpers -----------------------------------------------

    def joined(self, start: int = 0) -> list[str]:
        return [' '.join(argv) for argv in self.calls[start:]]

    def text(self) -> str:
        return '\n'.join(self.joined())

    def index(self, pattern: str, start: int = 0) -> int:
        for position, line in enumerate(self.joined(start)):
            if re.search(pattern, line):
                return position
        raise AssertionError(f'no recorded command matches {pattern!r}')

    def matching(self, pattern: str) -> list[str]:
        return [line for line in self.joined() if re.search(pattern, line)]


class PathTestCase(unittest.TestCase):
    """Each test owns an isolated journal and fake OS."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='vpninb0-test-'))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def journal(self, name='journal.json') -> Path:
        return self.tmp / name

    def build(self, *, runner=None, journal=None, **overrides):
        kwargs = dict(token='a1', peer=PEER, root_addr=ROOT_ADDR, ns_addr=NS_ADDR,
                      table=TABLE, egress_dev='eth0', netns=NETNS,
                      journal_path=journal or self.journal())
        kwargs.update(overrides)
        if runner is None:
            runner = FakeOS(table_routes=TABLE_EGRESS)
        return module.InboundPath(runner=runner, **kwargs)


class TransitShape(PathTestCase):
    """IPv4 argv must be internally coherent: subnets, next hops, devices."""

    def setUp(self):
        super().setUp()
        self.os = FakeOS(table_routes=TABLE_EGRESS)
        self.path = self.build(runner=self.os)

    def test_veth_created_with_canonical_type_and_atomic_netns_enslavement(self):
        self.assertEqual(['ip', 'link', 'add', LINK, 'type', 'veth', 'peer', 'name',
                          NS_LINK, 'netns', NETNS], self.path.plan[0])

    def test_transit_subnet_is_consistent_and_shared_by_both_ends(self):
        root = ipaddress.IPv4Interface(self.path.root_addr)
        side = ipaddress.IPv4Interface(self.path.ns_addr)
        self.assertEqual(root.network, side.network)
        self.assertEqual(TRANSIT, str(root.network))
        adds = [step for step in self.path.plan if 'addr' in step and '-4' in step]
        self.assertEqual([['ip', '-4', 'addr', 'add', ROOT_ADDR, 'dev', LINK],
                          ['ip', 'netns', 'exec', NETNS, 'ip', '-4', 'addr', 'add',
                           NS_ADDR, 'dev', NS_LINK]], adds)

    def test_every_route_next_hop_is_ipv4_and_no_fe80_anywhere(self):
        steps = self.path.plan + self.path.hook_teardown() \
            + self.path._teardown_steps(self.path.plan)[0]
        for step in steps:
            self.assertNotIn('fe80::', step)
            if 'via' in step:
                ipaddress.IPv4Address(step[step.index('via') + 1])

    def test_netns_gets_only_default_via_root_transit_and_peer_route_survives(self):
        inside = [step for step in self.path.plan if step[:4] == ['ip', 'netns', 'exec', NETNS]]
        routes = [step[5:] for step in inside if step[4:7] == ['ip', 'route', 'add']]
        self.assertEqual([['route', 'add', 'default', 'via', '10.249.0.1', 'dev', NS_LINK]], routes)
        for step in self.path.plan + self.path._teardown_steps(self.path.plan)[0]:
            if 'addr' in step or 'route' in step:
                self.assertNotIn(AWG_IF, step)
                self.assertNotIn('100.64.0.9 dev', step)

    def test_root_return_route_uses_namespace_end(self):
        root_routes = [step for step in self.path.plan if step[:3] == ['ip', 'route', 'add']]
        self.assertIn(['ip', 'route', 'add', PEER, 'via', '10.249.0.2', 'dev', LINK], root_routes)

    def test_selected_table_holds_a_real_egress_path(self):
        table_route = next(step for step in self.path.plan
                           if step[:3] == ['ip', 'route', 'add'] and 'table' in step)
        self.assertEqual(['ip', 'route', 'add', PEER, 'via', '10.249.0.2', 'dev', LINK,
                          'table', str(TABLE)], table_route)
        result = self.path.install()
        self.assertEqual('192.168.1.1', result['egress_via'])
        self.assertNotIn('blackhole', self.os.text())
        for step in self.path.plan:
            if step[:2] != ['ip', 'netns']:
                self.assertNotIn('replace', step)

    def test_policy_rule_is_scoped_by_ingress_root_veth_and_source(self):
        self.assertEqual(['ip', 'rule', 'add', 'iif', LINK, 'from', '100.64.0.9',
                          'table', str(TABLE), 'priority', '10000'], self.path.plan[-1])

    def test_root_side_ingress_scope_never_names_an_interface_inside_the_netns(self):
        for step in self.path.plan:
            if step[:2] == ['ip', 'netns'] or step[:1] != ['iptables']:
                continue
            devices = [step[i + 1] for i, token in enumerate(step) if token in ('-i', 'iif')]
            if devices:
                self.assertEqual([LINK], devices, step)

    def test_narrow_ingress_and_reply_hooks_are_default_deny(self):
        gate = [step[3:] for step in self.path.plan if module.GATE_CHAIN in step]
        self.assertIn(['-N', module.GATE_CHAIN], gate)
        self.assertIn(['-I', module.GATE_CHAIN, '1', '-i', LINK, '-s', PEER, '-o', 'eth0',
                       '-j', 'ACCEPT'], gate)
        self.assertIn(['-A', module.GATE_CHAIN, '-j', 'DROP'], gate)
        reply = [step[3:] for step in self.path.plan if module.REPLY_CHAIN in step]
        self.assertIn(['-N', module.REPLY_CHAIN], reply)
        self.assertIn(['-I', module.REPLY_CHAIN, '1', '-o', LINK, '-d', PEER, '-m', 'conntrack',
                       '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'], reply)
        self.assertIn(['-A', module.REPLY_CHAIN, '-j', 'DROP'], reply)
        hooks = [step[3:] for step in self.path.plan if step[:5] == ['iptables', '-w', '3', '-I', 'FORWARD']]
        self.assertEqual([['-I', 'FORWARD', '1', '-i', LINK, '-j', module.GATE_CHAIN],
                          ['-I', 'FORWARD', '1', '-o', LINK, '-j', module.REPLY_CHAIN]], hooks)

    def test_hooks_are_inserted_before_preexisting_forward_accepts(self):
        os = FakeOS(table_routes=TABLE_EGRESS)
        os.hooks = [['FORWARD', '-s', '10.6.0.0/24', '-d', '100.64.0.0/16', '-j', 'ACCEPT']]
        path = self.build(runner=os)
        result = path.install()
        self.assertEqual(3, result['steps'] and len(os.hooks[:3]))
        self.assertTrue(all(hook[2] == LINK for hook in os.hooks[:3]), os.hooks)
        self.assertEqual(['FORWARD', '-s', '10.6.0.0/24', '-d', '100.64.0.0/16', '-j', 'ACCEPT'],
                         os.hooks[-1])

    def test_explicit_input_drop_protects_against_default_accept(self):
        self.assertIn(['iptables', '-w', '3', '-I', 'INPUT', '1', '-i', LINK, '-j', 'DROP'],
                      self.path.plan)
        for step in self.path.plan:
            if step[:5] == ['iptables', '-w', '3', '-A', 'INPUT'] or \
                    step[:5] == ['iptables', '-w', '3', '-I', 'INPUT', '1']:
                if step[-1] != 'DROP' or step[6] != LINK:
                    self.fail(f'only the narrow INPUT drop may touch INPUT: {step}')

    def test_ipv6_is_disabled_on_the_dedicated_link(self):
        sysctls = [step for step in self.path.plan if 'sysctl' in step]
        self.assertIn(['sysctl', '-w', f'net.ipv6.conf.{LINK}.disable_ipv6=1'], sysctls)
        self.assertIn(['ip', 'netns', 'exec', NETNS, 'sysctl', '-w',
                       f'net.ipv6.conf.{NS_LINK}.disable_ipv6=1'], sysctls)
        for step in self.path.plan:
            if 'addr' in step and '-6' in step:
                self.fail(f'no IPv6 address may be configured: {step}')

    def test_no_bare_ip_mangle_and_no_global_forwarding_write(self):
        steps = self.path.plan + self.path.hook_teardown() \
            + self.path._teardown_steps(self.path.plan)[0]
        for step in steps:
            self.assertNotEqual(step[:2], ['ip', 'mangle'])
            if step[:4] != ['ip', 'netns', 'exec', NETNS]:
                joined = ' '.join(step)
                self.assertNotIn('net.ipv4.ip_forward', joined)
                self.assertNotIn('conf.all.forwarding', joined)
        v4 = [step for step in self.path.plan if 'ipv4' in ' '.join(step)]
        self.assertEqual([['ip', 'netns', 'exec', NETNS, 'sysctl', '-w',
                           f'net.ipv4.conf.{NS_LINK}.forwarding=1']], v4)


class TableEgress(PathTestCase):
    """The selected table must already have a validated egress on the right device."""

    def test_missing_table_egress_blocks_install_without_mutating_state(self):
        os = FakeOS(table_routes=[])
        path = self.build(runner=os)
        with self.assertRaises(module.PathError) as caught:
            path.install()
        self.assertIn('no default route', str(caught.exception))
        self.assertEqual([], os.matching(r'^(ip link add|iptables -w 3 -N|ip rule add|ip route add)'))

    def test_egress_on_another_device_blocks_install(self):
        os = FakeOS(table_routes=['default via 10.9.0.1 dev br0'])
        path = self.build(runner=os)
        with self.assertRaises(module.PathError) as caught:
            path.install()
        self.assertIn('not the configured egress device eth0', str(caught.exception))
        self.assertEqual([], os.matching(r'^(ip link add|iptables -w 3 -N|ip rule add)'))

    def test_existing_table_egress_is_used_read_only(self):
        os = FakeOS(table_routes=TABLE_EGRESS)
        result = self.build(runner=os).install()
        self.assertEqual('192.168.1.1', result['egress_via'])
        self.assertEqual([], os.matching(r'^ip route add default'))

    def test_journal_is_never_written_before_egress_validation(self):
        os = FakeOS(table_routes=[])
        path = self.build(runner=os)
        with self.assertRaises(module.PathError):
            path.install()
        self.assertFalse(path.journal_path.exists())


class FailClosedOrdering(PathTestCase):
    """Narrow hooks precede link up and forwarding; teardown reverses that safely."""

    def setUp(self):
        super().setUp()
        self.os = FakeOS(table_routes=TABLE_EGRESS)
        self.path = self.build(runner=self.os)
        self.result = self.path.install()

    def test_install_reports_expected_shape(self):
        self.assertEqual({'link': LINK, 'ns_link': NS_LINK, 'netns': NETNS,
                          'table': str(TABLE), 'peer': PEER, 'transit': TRANSIT},
                         {key: self.result[key] for key in
                          ('link', 'ns_link', 'netns', 'table', 'peer', 'transit')})

    def test_hooks_installed_before_link_up_and_forwarding(self):
        ingress = self.os.index(f'-I FORWARD 1 -i {LINK}')
        reply = self.os.index(f'-I FORWARD 1 -o {LINK}')
        input_drop = self.os.index(rf'-I INPUT 1 -i {LINK} -j DROP')
        up_root = self.os.index(rf'^ip link set {re.escape(LINK)} up$')
        up_ns = self.os.index(rf'netns exec {NETNS} ip link set {re.escape(NS_LINK)} up$')
        forward_sysctl = self.os.index(rf'conf\.{re.escape(NS_LINK)}\.forwarding=1')
        rule = self.os.index(r'^ip rule add iif')
        self.assertLess(max(ingress, reply, input_drop),
                        min(up_root, up_ns, forward_sysctl, rule))

    def test_policy_rule_installed_last_after_return_route(self):
        return_route = self.os.index(
            rf'^ip route add {re.escape(PEER)} via 10\.249\.0\.2 dev {LINK}$')
        rule_position = self.os.index(r'^ip rule add iif')
        self.assertEqual(len(self.os.calls) - 1, rule_position)
        self.assertLess(return_route, rule_position)

    def test_journal_lists_exactly_the_created_steps(self):
        journal = self.path.read_journal()
        self.assertEqual(self.path.plan, [list(row) for row in journal['created']])

    def test_remove_deactivates_and_verifies_link_before_unchaining_hooks(self):
        start = len(self.os.calls)
        result = self.path.remove()
        issued = self.os.joined(start)
        rule_del = issued.index(f'ip rule del iif {LINK} from 100.64.0.9 table {TABLE} priority 10000')
        link_down = issued.index(f'ip link set {LINK} down')
        link_del = issued.index(f'ip link del {LINK}')
        verify = issued.index(f'ip netns exec {NETNS} ip -o link list', link_del + 1)
        hook_off = issued.index(f'iptables -w 3 -D FORWARD -i {LINK} -j {module.GATE_CHAIN}')
        chain_gone = issued.index(f'iptables -w 3 -X {module.GATE_CHAIN}')
        self.assertLess(rule_del, link_down)
        self.assertLess(link_down, link_del)
        self.assertLess(link_del, verify)
        self.assertLess(verify, hook_off)
        self.assertLess(hook_off, chain_gone)
        self.assertEqual({'removed': len(issued) - 2, 'failures': 0, 'complete': True}, result)

    def test_remove_resets_only_forwarding_this_run_created(self):
        start = len(self.os.calls)
        self.path.remove()
        v4 = [line for line in self.os.joined(start) if 'ipv4.conf' in line]
        self.assertEqual([f'ip netns exec {NETNS} sysctl -w net.ipv4.conf.{NS_LINK}.forwarding=0'], v4)

    def test_remove_leaves_foreign_chains_and_rules_alone(self):
        start = len(self.os.calls)
        self.path.remove()
        issued = '\n'.join(self.os.joined(start))
        for foreign in ('UBIOS', '100.64.0.7', 'vpninb0-otherp', AWG_IF, '-F FORWARD',
                        '-X FORWARD', '-D FORWARD -s'):
            self.assertNotIn(foreign, issued)
        self.assertIn('UBIOS_PREROUTING_JUMP', self.os.chains)
        self.assertEqual(2, len(self.os.rules))

    def test_remove_clears_journal_only_on_success(self):
        self.assertTrue(self.path.journal_path.exists())
        self.path.remove()
        self.assertFalse(self.path.journal_path.exists())

    def test_existing_same_name_chain_survives_a_failed_install(self):
        os = FakeOS(table_routes=TABLE_EGRESS,
                    chains=('UBIOS_PREROUTING_JUMP', module.GATE_CHAIN),
                    fail_match=r'-N VPNINB0_INBOUND_REPLY$')
        path = self.build(runner=os, journal=self.journal('collision.json'))
        with self.assertRaisesRegex(module.PathError, 'Foreign firewall chain'):
            path.install()
        issued = os.joined()
        self.assertEqual([], os.matching(r'^(ip link add|iptables -w 3 -[NDIXF])'))
        for line in issued:
            self.assertNotIn(f'-F {module.GATE_CHAIN}', line)
            self.assertNotIn(f'-X {module.GATE_CHAIN}', line)
        self.assertIn(module.GATE_CHAIN, os.chains)

    def test_remove_without_journal_fails_closed(self):
        path = self.build(runner=FakeOS(table_routes=TABLE_EGRESS),
                          journal=self.journal('missing.json'))
        with self.assertRaises(module.PathError) as caught:
            path.remove()
        self.assertIn('No ownership journal', str(caught.exception))


class ForeignStatePreserved(PathTestCase):
    """Only objects named by this namespace may be created or deleted."""

    def test_foreign_link_using_namespace_blocks_install(self):
        os = FakeOS(links=FOREIGN_LINKS, table_routes=TABLE_EGRESS)
        path = self.build(runner=os)
        with self.assertRaises(module.PathError) as caught:
            path.install()
        self.assertIn('vpninb0-otherp', str(caught.exception))
        self.assertEqual([], os.matching(r'^(ip link add|iptables -w 3 -N|ip rule add|ip route add)'))

    def test_foreign_rule_selecting_peer_blocks_install(self):
        os = FakeOS(rules='6000: from 100.64.0.9 table 300\n', table_routes=TABLE_EGRESS)
        path = self.build(runner=os)
        with self.assertRaises(module.PathError) as caught:
            path.install()
        self.assertIn('Foreign rule', str(caught.exception))
        self.assertEqual([], os.matching(r'^(ip link add|iptables -w 3 -N|ip rule add|ip route add)'))

    def test_missing_netns_blocks_install_without_creating_it(self):
        os = FakeOS(netns_list='', table_routes=TABLE_EGRESS)
        path = self.build(runner=os)
        with self.assertRaises(module.PathError) as caught:
            path.install()
        self.assertIn('not present', str(caught.exception))
        self.assertEqual([], os.matching(r'netns add'))

    def test_ownership_requires_ingress_source_and_table(self):
        path = self.build(runner=FakeOS(table_routes=TABLE_EGRESS))
        lookalikes = [
            '10000: from 100.64.0.9 table 180',                       # no ingress scope
            f'10000: iif {AWG_IF} from 100.64.0.9 table 180',         # foreign ingress
            f'10000: iif {LINK} from 100.64.0.9 table 300',           # foreign table
            f'10000: iif {LINK} from 100.64.0.8 table 180',           # foreign client
        ]
        for line in lookalikes:
            self.assertFalse(path.owns_rule(module.parse_ip_rules(line)[0]), line)
        owned = module.parse_ip_rules(f'10000: iif {LINK} from 100.64.0.9 table 180')[0]
        self.assertTrue(path.owns_rule(owned))


class InjectedFailure(PathTestCase):
    """Any single mid-plan failure rolls back only confirmed owned objects."""

    def rollback_for(self, fail_match, **fake_kwargs):
        os = FakeOS(table_routes=TABLE_EGRESS, fail_match=fail_match, **fake_kwargs)
        path = self.build(runner=os)
        with self.assertRaises(module.PathError) as caught:
            path.install()
        return os, str(caught.exception)

    def test_failure_at_link_creation_leaves_nothing_behind(self):
        os, message = self.rollback_for(r'^ip link add vpninb0-a1')
        joined = os.joined()
        self.assertIn('rolled back', message)
        self.assertEqual([], [line for line in joined
                              if line.startswith(('ip link del', 'iptables -w 3 -X'))])

    def test_failure_at_gate_creation_rolls_back_link_and_removes_only_made_chain(self):
        os, message = self.rollback_for(r'-N VPNINB0_INBOUND_REPLY$')
        joined = os.joined()
        self.assertIn('rolled back', message)
        self.assertIn(f'ip link del {LINK}', joined)
        self.assertIn(f'iptables -w 3 -X {module.GATE_CHAIN}', joined)
        for line in joined:
            self.assertNotIn(f'-X {module.REPLY_CHAIN}', line)
            self.assertNotIn(f'-F {module.REPLY_CHAIN}', line)
        self.assertNotIn('blackhole', os.text())

    def test_failure_at_policy_rule_rolls_back_path_before_gates(self):
        os, message = self.rollback_for(r'^ip rule add iif')
        joined = os.joined()
        link_del = joined.index(f'ip link del {LINK}')
        gate_off = joined.index(f'iptables -w 3 -D FORWARD -i {LINK} -j {module.GATE_CHAIN}')
        reply_off = joined.index(f'iptables -w 3 -D FORWARD -o {LINK} -j {module.REPLY_CHAIN}')
        chain_gone = joined.index(f'iptables -w 3 -X {module.GATE_CHAIN}')
        self.assertLess(link_del, min(gate_off, reply_off))
        self.assertLess(gate_off, chain_gone)
        self.assertIn('rolled back', message)

    def test_incomplete_rollback_keeps_gates_and_journal(self):
        os = FakeOS(table_routes=TABLE_EGRESS, fail_match=r'^ip link del')
        path = self.build(runner=os)
        path.install()
        self.assertFalse(path.remove()['complete'])
        issued = os.joined()
        for line in issued:
            if line.startswith('iptables -w 3 -D'):
                self.fail(f'hooks must stay while the link is still present: {line}')
        for line in issued:
            if line.startswith(('iptables -w 3 -F', 'iptables -w 3 -X')):
                self.fail(f'chains must stay while the link is still present: {line}')
        self.assertTrue(path.journal_path.exists())
        journal = json.loads(path.journal_path.read_text())
        self.assertEqual(['ip', 'link', 'add', LINK, 'type', 'veth'], journal['created'][0][:6])

    def test_journal_written_as_each_step_succeeds(self):
        os = FakeOS(table_routes=TABLE_EGRESS)
        def runner(*args):
            journal = path.read_journal()
            if list(args) in path.plan:
                preceding = path.plan[:path.plan.index(list(args))]
                self.assertEqual(preceding, journal['created'] if journal else [])
            return os(*args)

        path = self.build(runner=runner)
        path.install()
        journal = path.read_journal()
        self.assertTrue(journal)
        self.assertEqual(path.plan, journal['created'])


class ConfigurationGuard(PathTestCase):
    """Reject ambiguous or out-of-namespace configuration before touching state."""

    def test_rejects_non_host_peer(self):
        for peer in ('100.64.0.0/24', '100.64.0.9/31', 'fd00::9/128', 'not-an-ip'):
            with self.assertRaises(module.PathError, msg=peer):
                self.build(peer=peer)

    def test_rejects_incoherent_transit(self):
        for overrides in ({'ns_addr': '10.249.0.5/30'},      # different subnet
                          {'ns_addr': ROOT_ADDR},            # duplicate address
                          {'root_addr': '10.249.0.1/31'},    # no room for both ends
                          {'root_addr': 'fe80::1'},          # not IPv4
                          {'root_addr': '100.64.0.9/32'}):   # peer inside transit
            with self.assertRaises(module.PathError, msg=str(overrides)):
                self.build(**overrides)

    def test_rejects_bad_token_and_table(self):
        for overrides in ({'token': 'A1'}, {'token': 'toolongtoken'},
                          {'table': 0}, {'table': 1000}):
            with self.assertRaises(module.PathError, msg=str(overrides)):
                self.build(**overrides)

    def test_missing_configuration_keys_are_named(self):
        with self.assertRaises(module.PathError) as caught:
            module.path_from_config({'token': 'a1'})
        self.assertIn('peer', str(caught.exception))

    def test_runner_and_journal_are_bound_per_instance(self):
        first, second = FakeOS(table_routes=TABLE_EGRESS), FakeOS(table_routes=TABLE_EGRESS)
        self.build(runner=first, journal=self.journal('one.json')).install()
        self.build(runner=second, journal=self.journal('two.json')).install()
        self.assertTrue(first.calls)
        self.assertEqual(first.joined(), second.joined())

    def test_existing_journal_blocks_a_second_install(self):
        os = FakeOS(table_routes=TABLE_EGRESS)
        path = self.build(runner=os)
        path.install()
        with self.assertRaises(module.PathError) as caught:
            self.build(runner=os).install()
        self.assertIn('Ownership journal exists', str(caught.exception))


class Parsing(PathTestCase):
    """Helpers must round-trip real command output."""

    def test_priority_is_kept_and_del_argv_round_trips(self):
        rows = module.parse_ip_rules(FOREIGN_RULES)
        self.assertEqual(['5000', 'from', '100.64.0.7', 'fwmark', '0x64/0xffffffff',
                          'table', '200'], rows[0])
        self.assertEqual([5000, 5010], [module.priority_of(row) for row in rows])

    def test_selectors_ignore_priority_and_table(self):
        row = module.parse_ip_rules(f'10000: iif {LINK} from 100.64.0.9 table 180')[0]
        self.assertEqual({'iif': LINK, 'from': '100.64.0.9'}, module.selector_of(row))

    def test_created_chain_name_needs_five_tokens_at_index_four(self):
        self.assertEqual('VPNINB0_INBOUND_GATE', module.created_chain_name(
            ['iptables', '-w', '3', '-N', 'VPNINB0_INBOUND_GATE']))
        self.assertIsNone(module.created_chain_name(['iptables', '-N', 'SHORT']))
        self.assertIsNone(module.created_chain_name(
            ['iptables', '-w', '3', '-A', 'FORWARD', '-j', 'X']))

    def test_chain_names_come_from_minus_N_lines(self):
        self.assertEqual(['OTHER'], module.parse_chain_names('-N OTHER\n-A FORWARD -j OTHER\n'))

    def test_gateway_parser_reads_main_default(self):
        self.assertEqual('192.168.1.1', module.parse_gateway(MAIN_ROUTES))
        self.assertIsNone(module.parse_gateway('100.64.0.9 dev awgs1 scope link\n'))

    def test_link_and_netns_parsers_ignore_noise(self):
        self.assertIn(AWG_IF, module.parse_link_names(FOREIGN_LINKS))
        self.assertEqual(['awgm'], module.parse_netns_names('awgm: (id 0)\n\n'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
