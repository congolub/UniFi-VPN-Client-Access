# Sourced by linux_awg_lifecycle.sh inside its disposable namespaces.
ip netns add client2
ip netns add sink2
ip link add wan1 type veth peer name cl1 netns client2
ip addr add 11.23.46.1/24 dev wan1
ip link set wan1 up
ip -n client2 addr add 11.23.46.2/24 dev cl1
ip -n client2 link set cl1 up
ip -n client2 route add 11.23.45.1/32 via 11.23.46.1
ip link add wgclt2 type veth peer name sink1 netns sink2
ip addr add 192.0.2.5/30 dev wgclt2
ip link set wgclt2 up
ip -n sink2 addr add 192.0.2.6/30 dev sink1
ip -n sink2 link set sink1 up
ip -n sink2 addr add 203.0.113.10/32 dev lo
ip -n sink2 link set lo up
ip -n sink2 route add 198.18.78.3/32 via 192.0.2.5
ip route add default via 192.0.2.6 dev wgclt2 table 181
ip rule add fwmark 0xa1 table 181 priority 2601
awg genkey > /run/client2.key
awg pubkey < /run/client2.key > /run/client2.pub
python3 - <<'PY'
from pathlib import Path
import awg_server_trial as server
config = server.read(server.SETTINGS)
peer = Path("/run/client2.pub").read_text().strip()
config["clients"][peer] = dict(name="second", address="198.18.78.3")
server.save(server.SETTINGS, config)
assert {item["table"] for item in server.exits()} == {180, 181}
assert server.action(dict(action="set-exit", id=peer, table=181))["saved"]
assert {row["exit_table"] for row in server.status()["clients"]} == {180, 181}
PY
ip netns exec client2 amneziawg-go clawg2
ip netns exec client2 awg set clawg2 private-key /run/client2.key peer "$(cat /run/server.pub)" endpoint 11.23.45.1:51820 allowed-ips 203.0.113.10/32
ip -n client2 addr add 198.18.78.3/32 dev clawg2
ip -n client2 link set clawg2 up
ip -n client2 route add 203.0.113.10/32 dev clawg2
probe_second() { ip netns exec client2 ping -q -c 2 -W 2 203.0.113.10; }
