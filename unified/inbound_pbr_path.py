"""Stage 1 prototype: one isolated inbound path for a single IPv4 peer.

Datapath (every name derives from one namespace token, so ownership is decidable
from the name alone):

* One dedicated veth pair created with the canonical ``ip link add ... type veth
  peer name ...`` form and enslaved to the existing AWG netns atomically.
* A **coherent IPv4 transit** on that veth: root end ``10.249.0.1/30``, namespace
  end ``10.249.0.2/30``. The root return route for the assigned client /32 goes
  **via the namespace end** on the root veth. Inside the netns only a default
  route via the root transit address is added; the existing AWG peer /32 route and
  address are probed and preserved, never re-added or deleted.
* Root ingress is the **root veth**, never an interface that only exists inside
  the AWG namespace. Two narrow FORWARD hooks — one for ingress on the root veth,
  one for replies leaving through it — are **inserted at position 1** so they
  precede any pre-existing UniFi ACCEPT rule in FORWARD. Both chains end in DROP
  (default deny). There is deliberately **no INPUT exception** for the transit
  address: the dedicated link carries no local service, IPv6 is disabled on it,
  and everything else falls through to the host's normal policy defaults.
* Policy is one ``ip rule`` scoped by *both* ingress and source, pointing at a
  configured table whose egress must **already exist** (discovered read-only with
  ``ip -4 route show table N``). This module never installs a default route into a
  table it does not own. A blackhole for the peer /32 is never installed.

Fail-closed ordering, encoded in ``_build_plan``:

1. collision checks (namespace prefix, foreign rules selecting the peer, netns
   presence) and read-only table-egress discovery
2. create + enslave the veth, address both ends, disable IPv6 on it, install the
   owned table route
3. narrow root ingress and reply hooks **before** link up and forwarding
4. bring links up, enable forwarding only per-interface inside the netns; global
   ``net.ipv4.ip_forward`` is never written and foreign per-interface values are
   never reset
5. exact return route, then the policy rule last

Ownership is recorded as a journal of the resources this run actually created
(JOURNAL, next to the config). Rollback replays that journal in reverse: rules and
owned routes first, the owned link confirmed down/deleted **before** its hooks are
unlinked, and only chains this run created are flushed and removed. If no journal
exists, teardown reports the path as unknown instead of guessing names from state —
so an unowned same-name chain or hook is never destroyed.

Out of scope for Stage 1: settings/UI, failover, persistence beyond this journal,
multi-client.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path


NAMESPACE = 'vpninb0'
RULE_PREFIX = 'vpn-in-'
GATE_CHAIN = NAMESPACE.upper() + '_INBOUND_GATE'
REPLY_CHAIN = NAMESPACE.upper() + '_INBOUND_REPLY'
CONFIG_PATH = Path('/data/awg-native/inbound-pbr-path.json')
# Default journal sits beside the config; it is always overridable so tests and
# staged harnesses never share one file.
JOURNAL_PATH = CONFIG_PATH.with_name('inbound-pbr-journal.json')
TOKEN_RE = re.compile(r'[a-z0-9]{1,8}\Z')
DEV_RE = re.compile(r'[A-Za-z0-9_.+-]{1,15}\Z')


class PathError(ValueError):
    """Raised for any rejected configuration, collision or command failure."""


def run(*args: str) -> str:
    """Default OS runner; tests inject a recording fake instead."""
    result = subprocess.run(args, text=True, capture_output=True, timeout=10)
    if result.returncode:
        raise PathError(result.stderr.strip() or f'{args[0]} failed')
    return result.stdout


def link_name(token: str) -> str:
    """Root side of the dedicated veth."""
    return f'{NAMESPACE}-{token}'


def ns_side_name(token: str) -> str:
    """Peer side of the dedicated veth, living inside the AWG netns."""
    return f'{NAMESPACE}{token}p'


def rule_name(token: str) -> str:
    return f'{RULE_PREFIX}{token}'


def table_name(token: str) -> str:
    return f'{NAMESPACE}{token}'


def peer_cidr(value: str) -> str:
    try:
        network = ipaddress.IPv4Network(str(value), strict=False)
    except ValueError as error:
        raise PathError(f'Assigned client address must be a single IPv4 /32 ({error})') from error
    if network.prefixlen != 32:
        raise PathError('Assigned client address must be a single IPv4 /32')
    return str(network)


def transit_pair(root_addr: str, ns_addr: str) -> tuple[str, str]:
    """Validate the dedicated veth's IPv4 transit subnet and return both ends."""
    try:
        root = ipaddress.IPv4Interface(root_addr)
        side = ipaddress.IPv4Interface(ns_addr)
    except ValueError as error:
        raise PathError(f'Transit addresses must be IPv4 ({error})') from error
    if root.network.prefixlen > 30:
        raise PathError('Transit subnet needs room for both veth ends')
    if root.network != side.network:
        raise PathError('Both veth ends must sit in the same transit subnet')
    if int(root.ip) == int(side.ip):
        raise PathError('Both veth ends need distinct transit addresses')
    return str(root), str(side)


def parse_ip_rules(text: str) -> list[list[str]]:
    """Parse ``ip -4 rule list`` into argv-shaped rows.

    Each line starts with its priority followed by a colon, so the priority is
    normalised into the row and ``ip rule del <row>`` round-trips.
    """
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if re.match(r'^\d+:', line):
            rows.append(line.replace(':', ' ', 1).split())
    return rows


def parse_link_names(text: str) -> list[str]:
    names = []
    for line in text.splitlines():
        match = re.match(r'^\d+:\s*([^:@\s]+)', line.strip())
        if match:
            names.append(match.group(1))
    return names


def parse_netns_names(text: str) -> list[str]:
    names = []
    for line in text.splitlines():
        match = re.match(r'^([^:\s]+)(?::)?(?:\s|$)', line.strip())
        if match:
            names.append(match.group(1))
    return names


def created_chain_name(argv) -> str | None:
    """Chain name from a ``iptables -w 3 -N <chain>`` argv (5 tokens, index 4)."""
    parts = list(argv)
    if len(parts) == 4 and parts[:3] == ['iptables', '-w', '3'] and parts[3] == '-N':
        return None
    if len(parts) == 5 and parts[:4] == ['iptables', '-w', '3', '-N']:
        return parts[4]
    return None


def parse_chain_names(text: str) -> list[str]:
    """Chains listed by ``iptables -S`` (``-N <name>`` lines only)."""
    names = []
    for line in text.splitlines():
        parts = line.split()
        if parts[:1] == ['-N'] and len(parts) == 2:
            names.append(parts[1])
    return names


def parse_gateway(text: str) -> str | None:
    """Next hop of the default route in ``ip -4 route show table main`` output."""
    for line in text.splitlines():
        parts = line.split()
        if parts[:1] == ['default'] and 'via' in parts:
            return parts[parts.index('via') + 1]
    return None


SELECTORS = ('from', 'to', 'fwmark', 'iif', 'oif')
SKIP_VALUE = ('table', 'priority', 'pref')


def selector_of(row) -> dict:
    """Split one rule row into selector values, ignoring priority and table."""
    selectors: dict[str, str] = {}
    skip = False
    for index, token in enumerate(row):
        if skip:
            skip = False
            continue
        if token in SELECTORS and index + 1 < len(row):
            selectors[token] = row[index + 1]
            skip = True
        elif token in SKIP_VALUE:
            skip = True
    return selectors


def priority_of(row):
    match = re.fullmatch(r'\d+', row[0]) if row else None
    return int(match.group(0)) if match else None


class InboundPath:
    """One isolated inbound path: dedicated veth into a netns plus one named rule."""

    def __init__(self, *, token: str, peer: str, root_addr: str, ns_addr: str,
                 table: int, egress_dev: str, netns: str = 'awgm',
                 journal_path: Path = JOURNAL_PATH, runner=run,
                 namespace_table: int | None = None, sibling_links=()) -> None:
        self._runner = runner
        if not TOKEN_RE.fullmatch(str(token)):
            raise PathError('Namespace token must be 1-8 lowercase letters or digits')
        self.token = token
        self.peer = peer_cidr(peer)
        self.root_addr, self.ns_addr = transit_pair(root_addr, ns_addr)
        self.transit = str(ipaddress.IPv4Interface(self.root_addr).network)
        self.table = int(table)
        if not 1 <= self.table <= 250:
            raise PathError('Routing table number must be between 1 and 250')
        for name in (egress_dev, netns):
            if not DEV_RE.fullmatch(str(name)):
                raise PathError(f'Invalid device or namespace name: {name}')
        self.egress_dev, self.netns = str(egress_dev), str(netns)
        self.journal_path = Path(journal_path)
        peer_ip = ipaddress.IPv4Address(self.peer.split('/')[0])
        if peer_ip in ipaddress.IPv4Interface(self.root_addr).network:
            raise PathError('Assigned client address must not sit inside the transit subnet')
        self.link = link_name(token)
        self.ns_link = ns_side_name(token)
        self.rule = rule_name(token)
        self.table_name = table_name(token)
        self.ns_ip = str(ipaddress.IPv4Interface(self.ns_addr).ip)
        self.root_ip = str(ipaddress.IPv4Interface(self.root_addr).ip)
        self.namespace_table = namespace_table
        self.sibling_links = set(sibling_links)
        self.gate_chain = GATE_CHAIN if namespace_table is None else f'VPNINB_{token}_IN'
        self.reply_chain = REPLY_CHAIN if namespace_table is None else f'VPNINB_{token}_OUT'
        self.plan = self._build_plan()

    # ---- command plans ----------------------------------------------------

    def _build_plan(self) -> list[list[str]]:
        """Ordered, fully owned argv. Narrow hooks precede link up and forwarding.

        Hooks are inserted at FORWARD position 1 because FORWARD is evaluated in
        order and an earlier pre-existing ACCEPT would otherwise bypass them. No
        fwmark rule is installed in Stage 1: a global mark selector without an
        owned, ingress-scoped mangle chain would let a foreign mark hijack this
        table. IPv6 is disabled on the dedicated link so it can never become a
        usable path or leak neighbour traffic.
        """
        netns = ('ip', 'netns', 'exec', self.netns)
        ns_default = [*netns, 'ip', 'route', 'add', 'default', 'via', self.root_ip,
                      'dev', self.ns_link]
        if self.namespace_table is None:
            ns_routes = [ns_default]
        else:
            table = str(self.namespace_table)
            ns_routes = [
                ns_default + ['onlink', 'table', table],
                [*netns, 'ip', 'rule', 'add', 'from', self.peer,
                 'table', table, 'priority', table],
            ]
        return [
            # 1. dedicated veth; peer end enslaved to the AWG netns atomically
            ['ip', 'link', 'add', self.link, 'type', 'veth', 'peer', 'name',
             self.ns_link, 'netns', self.netns],
            # 2. IPv4 transit addressing on both ends; no IPv6 path at all
            ['ip', '-4', 'addr', 'add', self.root_addr, 'dev', self.link],
            [*netns, 'ip', '-4', 'addr', 'add', self.ns_addr, 'dev', self.ns_link],
            ['sysctl', '-w', f'net.ipv6.conf.{self.link}.disable_ipv6=1'],
            [*netns, 'sysctl', '-w', f'net.ipv6.conf.{self.ns_link}.disable_ipv6=1'],
            # 4. narrow root ingress and reply hooks, inserted at position 1 so a
            #    pre-existing FORWARD ACCEPT cannot bypass them; both chains end
            #    in DROP. The INPUT drop is explicit: even on a host whose INPUT
            #    policy is ACCEPT, nothing may reach the transit address or the
            #    dedicated link from outside.
            ['iptables', '-w', '3', '-N', self.gate_chain],
            ['iptables', '-w', '3', '-I', self.gate_chain, '1', '-i', self.link, '-s', self.peer,
             '-o', self.egress_dev, '-j', 'ACCEPT'],
            ['iptables', '-w', '3', '-A', self.gate_chain, '-j', 'DROP'],
            ['iptables', '-w', '3', '-I', 'FORWARD', '1', '-i', self.link, '-j', self.gate_chain],
            ['iptables', '-w', '3', '-N', self.reply_chain],
            ['iptables', '-w', '3', '-I', self.reply_chain, '1', '-o', self.link, '-d', self.peer,
             '-m', 'conntrack', '--ctstate', 'ESTABLISHED,RELATED', '-j', 'ACCEPT'],
            ['iptables', '-w', '3', '-A', self.reply_chain, '-j', 'DROP'],
            ['iptables', '-w', '3', '-I', 'FORWARD', '1', '-o', self.link, '-j', self.reply_chain],
            ['iptables', '-w', '3', '-I', 'INPUT', '1', '-i', self.link, '-j', 'DROP'],
            # 5. links up, then forwarding only per-interface inside the netns
            ['ip', 'link', 'set', self.link, 'up'],
            [*netns, 'ip', 'link', 'set', self.ns_link, 'up'],
            [*netns, 'sysctl', '-w', f'net.ipv4.conf.{self.ns_link}.forwarding=1'],
            # 6. root return route for the assigned /32 through the namespace end
            ['ip', 'route', 'add', self.peer, 'via', self.ns_ip, 'dev', self.link,
             'table', str(self.table)],
            ['ip', 'route', 'add', self.peer, 'via', self.ns_ip, 'dev', self.link],
            # 7. netns transit default via the root end only. The existing AWG
            #    peer /32 route and address are preserved, never re-added.
            *ns_routes,
            # 8. policy last: scoped by ingress (root veth) AND source
            ['ip', 'rule', 'add', 'iif', self.link, 'from', self.peer.split('/')[0],
             'table', str(self.table), 'priority', '10000'],
        ]

    def hook_teardown(self) -> list[list[str]]:
        """Unlink the hooks this plan installs (deletion is positional, not by text)."""
        return [
            ['iptables', '-w', '3', '-D', 'FORWARD', '-i', self.link, '-j', self.gate_chain],
            ['iptables', '-w', '3', '-D', 'FORWARD', '-o', self.link, '-j', self.reply_chain],
            ['iptables', '-w', '3', '-D', 'INPUT', '-i', self.link, '-j', 'DROP'],
        ]

    def _inverse(self, step):
        """Exact inverse of one plan step; None when removal is ordered explicitly."""
        if step[:3] == ['ip', 'link', 'add']:
            return None  # link removal is ordered explicitly in remove()
        if step[:4] == ['ip', '-4', 'addr', 'add']:
            return ['ip', '-4', 'addr', 'del', step[4], 'dev', step[-1]]
        if step[0] == 'iptables':
            return None  # hooks and chains are ordered explicitly in remove()
        netns = ('ip', 'netns', 'exec', self.netns)
        if tuple(step[:4]) == netns:
            tail = step[4:]
            if tail[:4] == ['ip', '-4', 'addr', 'add']:
                return [*netns, 'ip', '-4', 'addr', 'del', tail[4], 'dev', tail[-1]]
            if tail[:3] == ['ip', 'route', 'add']:
                return [*netns, 'ip', 'route', 'del'] + tail[3:]
            if tail[:3] == ['ip', 'rule', 'add']:
                return [*netns, 'ip', 'rule', 'del'] + tail[3:]
            if tail[:2] == ['sysctl', '-w']:
                key = tail[2].split('=', 1)[0]
                return [*netns, 'sysctl', '-w', f'{key}=0']
            return None
        if step[:2] == ['sysctl'] and 'disable_ipv6=1' in ' '.join(step):
            return ['sysctl', '-w', f'net.ipv6.conf.{self.link}.disable_ipv6=0']
        if step[:3] == ['ip', 'route', 'add']:
            return ['ip', 'route', 'del'] + step[3:]
        if step[:3] == ['ip', 'rule', 'add']:
            return ['ip', 'rule', 'del'] + step[3:]
        return None

    # ---- collision checks and egress discovery ----------------------------

    def owns_rule(self, row) -> bool:
        """Ours only when ingress, source and table are all ours."""
        selectors = selector_of(row)
        return (selectors.get('iif') == self.link
                and selectors.get('from') == self.peer.split('/')[0]
                and str(self.table) in row)

    def foreign_rules_for_peer(self, rules) -> list[list[str]]:
        target = self.peer.split('/')[0]
        hits = []
        for row in rules:
            if self.owns_rule(row):
                continue
            selectors = selector_of(row)
            for value in (selectors.get('from'), selectors.get('to')):
                if not value or value == 'all':
                    continue
                try:
                    matches = ipaddress.IPv4Address(target) in ipaddress.IPv4Network(value, strict=False)
                except ValueError:
                    continue
                if matches:
                    hits.append(row)
                    break
        return hits

    def foreign_links(self, names) -> list[str]:
        """Links sharing our namespace prefix but not this exact token."""
        owned = {self.link, self.ns_link}
        return sorted(name for name in names
                      if name.startswith(NAMESPACE + '-') and name not in owned
                      and name not in self.sibling_links)

    def table_egress(self) -> tuple[str | None, str] | None:
        """Existing default route of the selected table as (gateway, device).

        Read-only discovery: this module never installs a default into a table it
        does not own, so the configured egress device must match what is there.
        """
        for line in self._runner('ip', '-4', 'route', 'show', 'table', str(self.table)).splitlines():
            parts = line.split()
            if parts[:1] == ['default'] and 'dev' in parts:
                gateway = parts[parts.index('via') + 1] if 'via' in parts else None
                return gateway, parts[parts.index('dev') + 1]
        return None

    def main_gateway(self) -> str:
        gateway = parse_gateway(self._runner('ip', '-4', 'route', 'show', 'table', 'main'))
        if not gateway:
            raise PathError('No default gateway in table main; refusing to invent an egress')
        return gateway

    def preflight(self) -> None:
        """Refuse to start when foreign state would be shadowed or destroyed."""
        rules = parse_ip_rules(self._runner('ip', '-4', 'rule', 'list'))
        conflicts = self.foreign_rules_for_peer(rules)
        if conflicts:
            raise PathError('Foreign rule already selects the assigned client: '
                            + ' '.join(conflicts[0]))
        links = parse_link_names(self._runner('ip', '-o', 'link', 'list'))
        foreign = self.foreign_links(links)
        if foreign:
            raise PathError(f'Foreign interface already uses the {NAMESPACE} namespace: '
                            + ', '.join(foreign))
        if self.link in links or self.ns_link in links:
            raise PathError('Owned link still present; run remove before install')
        namespaces = parse_netns_names(self._runner('ip', 'netns', 'list'))
        if self.netns not in namespaces:
            raise PathError(f'AWG netns {self.netns} is not present; refusing to create it')
        chains = parse_chain_names(self._runner('iptables', '-w', '3', '-S'))
        if {self.gate_chain, self.reply_chain}.intersection(chains):
            raise PathError('Foreign firewall chain already exists')

    # ---- ownership journal ------------------------------------------------

    def read_journal(self) -> dict | None:
        try:
            data = json.loads(self.journal_path.read_text())
        except (OSError, json.JSONDecodeError):
            return None
        return data if isinstance(data, dict) and isinstance(data.get('created'), list) else None

    def _write_journal(self, created) -> None:
        try:
            self.journal_path.parent.mkdir(parents=True, exist_ok=True)
            self.journal_path.write_text(json.dumps(
                {'token': self.token, 'link': self.link, 'created': created}))
        except OSError as error:
            raise PathError(f'Cannot record ownership journal: {error}') from error

    def _clear_journal(self) -> None:
        try:
            self.journal_path.unlink()
        except OSError:
            pass

    # ---- execution --------------------------------------------------------

    def _teardown_steps(self, created):
        """Reverse order for one owned set.

        Order is deliberate: policy and owned routes first so the datapath comes
        down, then the link is deactivated **and verified gone**, then — and only
        then — the hooks this run installed are unlinked, then the chains this run
        created are flushed and removed. Unlinking a hook while its interface still
        exists would leave a window where transit traffic hits the chain default.

        Returns (steps, chains, made_link, verified).
        """
        chains = [name for name in (created_chain_name(step) for step in created) if name]
        made_link = any(step[:3] == ['ip', 'link', 'add'] for step in created)
        steps: list[list[str]] = []
        for step in reversed(created):
            inverse = self._inverse(step)
            if inverse:
                steps.append(inverse)
        if made_link:
            # Deleting the root end of a veth pair removes both ends, so the peer
            # inside the netns is never deleted separately. The final listing is
            # what proves the owned link is gone before any firewall inverse runs.
            steps.extend([['ip', 'link', 'set', self.link, 'down'],
                          ['ip', 'link', 'del', self.link]])
        return steps, chains, made_link, not made_link

    def _teardown(self, created) -> tuple[int, int, bool]:
        """Run one teardown; returns (removed, failures, link_verified_gone)."""
        steps, chains, made_link, verified = self._teardown_steps(created)
        removed = failures = 0
        for step in steps:
            try:
                self._runner(*(str(part) for part in step))
                removed += 1
            except Exception:
                failures += 1
        if made_link:
            # Verification is independent of whether the delete commands claimed
            # success: unknown state must never lead to unhooking.
            try:
                names = parse_link_names(self._runner('ip', '-o', 'link', 'list'))
                inside = parse_link_names(self._runner(
                    'ip', 'netns', 'exec', self.netns, 'ip', '-o', 'link', 'list'))
                verified = self.link not in names and self.ns_link not in inside
            except Exception:
                failures += 1
        if verified:
            for step in reversed(created):
                if step[0] != 'iptables':
                    continue
                operation, chain = step[3:5]
                if operation == '-N':
                    inverse = step[:3] + ['-X', chain]
                else:
                    start = 6 if operation == '-I' else 5
                    inverse = step[:3] + ['-D', chain] + step[start:]
                try:
                    self._runner(*inverse)
                    removed += 1
                except Exception:
                    failures += 1
        return removed, failures, verified

    def install(self) -> dict:
        """Create the isolated path with narrow hooks before link up or forwarding."""
        if self.journal_path.exists():
            raise PathError('Ownership journal exists; run remove before installing again')
        self.preflight()
        egress = self.table_egress()
        if not egress:
            raise PathError(f'Table {self.table} has no default route via a device; refusing '
                            'to install a policy rule without a real egress this module owns')
        if egress[1] != self.egress_dev:
            raise PathError(f'Table {self.table} defaults via {egress[1]}, not the configured '
                            f'egress device {self.egress_dev}')
        created: list[list[str]] = []
        try:
            for step in self.plan:
                self._runner(*(str(part) for part in step))
                created.append(step)
                self._write_journal(created)  # ownership recorded as each step succeeds
        except Exception as error:  # fail closed, then surface the cause
            removed, failures, verified = self._teardown(created)
            if failures or not verified:
                # Gates and journal stay: the operator must be able to finish the job.
                raise PathError(f'Inbound path stopped ({error}); rollback incomplete '
                                f'({failures} failure(s)); gates and ownership journal kept') from error
            self._clear_journal()
            raise PathError(f'Inbound path stopped ({error}); owned state rolled back') from error
        return {'link': self.link, 'ns_link': self.ns_link, 'netns': self.netns,
                'rule': self.rule, 'table': str(self.table), 'peer': self.peer,
                'transit': self.transit, 'egress_via': egress[0], 'steps': len(created)}

    def remove(self) -> dict:
        """Remove exactly what the journal says this path created; else fail closed."""
        journal = self.read_journal()
        if not journal:
            raise PathError('No ownership journal for this token; refusing to guess which '
                            'objects are ours to delete')
        created = [list(row) for row in journal['created']]
        if (journal.get('token') != self.token or journal.get('link') != self.link
                or created != self.plan[:len(created)]):
            raise PathError('Ownership journal does not match this path configuration')
        removed, failures, verified = self._teardown(created)
        if failures or not verified:
            return {'removed': removed, 'failures': failures, 'complete': False,
                    'note': 'gates and ownership journal kept for a retry'}
        self._clear_journal()
        return {'removed': removed, 'failures': 0, 'complete': True}

    def status(self) -> dict:
        rules = parse_ip_rules(self._runner('ip', '-4', 'rule', 'list'))
        links = parse_link_names(self._runner('ip', '-o', 'link', 'list'))
        journal = self.read_journal()
        return {'link': self.link, 'ns_link': self.ns_link, 'netns': self.netns,
                'transit': self.transit, 'journal': bool(journal),
                'owned_links': [name for name in (self.link, self.ns_link) if name in links],
                'owned_rules': [' '.join(row) for row in rules if self.owns_rule(row)],
                'foreign_conflicts': [' '.join(row) for row in self.foreign_rules_for_peer(rules)]}


REQUIRED_KEYS = ('token', 'peer', 'root_addr', 'ns_addr', 'table', 'egress_dev')


def load_config(path: Path = CONFIG_PATH) -> dict:
    try:
        data = json.loads(path.read_text())
    except OSError as error:
        raise PathError(f'Cannot read {path}: {error}') from error
    except json.JSONDecodeError as error:
        raise PathError(f'{path} is not valid JSON') from error
    if not isinstance(data, dict):
        raise PathError(f'{path} must contain one object')
    return data


def path_from_config(data: dict) -> InboundPath:
    missing = [key for key in REQUIRED_KEYS if key not in data]
    if missing:
        raise PathError('Missing inbound path settings: ' + ', '.join(missing))
    kwargs = {key: data[key] for key in REQUIRED_KEYS}
    for optional in ('netns', 'journal_path'):
        if optional in data:
            kwargs[optional] = data[optional]
    return InboundPath(**kwargs)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('action', choices=('check', 'install', 'remove', 'status'))
    parser.add_argument('--config', type=Path, default=CONFIG_PATH)
    try:
        args = parser.parse_args(argv)
        path = path_from_config(load_config(args.config))
        if args.action == 'check':
            path.preflight()
            result = path.status() | {'ok': True, 'table_egress': path.table_egress()}
        elif args.action == 'install':
            result = path.install()
        elif args.action == 'remove':
            result = path.remove()
        else:
            result = path.status()
    except (PathError, OSError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 1 if result.get('complete') is False else 0


if __name__ == '__main__':
    raise SystemExit(main())
