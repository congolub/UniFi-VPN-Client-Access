#!/bin/sh
set -eu
umask 077
cd "$1"
export AWG_SECOND="${2:-}"
export PATH="$PWD/bin:$PATH"
exec unshare --mount --net --propagation private sh -eu -c '
mount -t tmpfs tmpfs /run
mkdir -p /run/vpn-suite-awg-server
ip link set lo up
ip netns add client
ip netns add sink
ip link add wan0 type veth peer name cl0 netns client
ip addr add 11.23.45.1/24 dev wan0
ip link set wan0 up
ip -n client addr add 11.23.45.2/24 dev cl0
ip -n client link set cl0 up
ip route add default via 11.23.45.2 dev wan0
ip link add out0 type veth peer name sink0 netns sink
ip addr add 192.0.2.1/24 dev out0
ip link set out0 up
ip -n sink addr add 192.0.2.2/24 dev sink0
ip -n sink link set sink0 up
ip -n sink addr add 203.0.113.9/32 dev lo
ip -n sink link set lo up
ip -n sink route add 198.18.78.2/32 via 192.0.2.1
ip route add default via 192.0.2.2 dev out0 table 180
sysctl -qw net.ipv4.ip_forward=1
iptables -P FORWARD DROP
awg genkey > /run/server.key
awg genkey > /run/client.key
awg pubkey < /run/client.key > /run/client.pub
awg pubkey < /run/server.key > /run/server.pub
python3 -c "
from pathlib import Path
import awg_server_trial as server
server.save(server.SETTINGS, dict(port=51820, private=Path(\"/run/server.key\").read_text().strip(), parameters={}, clients={Path(\"/run/client.pub\").read_text().strip(): dict(name=\"test\", address=\"198.18.78.2\")}, pbr=dict(client=Path(\"/run/client.pub\").read_text().strip(), root_addr=\"10.249.0.1/30\", ns_addr=\"10.249.0.2/30\", table=180, egress_dev=\"out0\")))
"
ip netns exec client amneziawg-go clawg
ip netns exec client awg set clawg private-key /run/client.key peer "$(cat /run/server.pub)" endpoint 11.23.45.1:51820 allowed-ips 203.0.113.9/32
ip -n client addr add 198.18.78.2/32 dev clawg
ip -n client link set clawg up
ip -n client route add 203.0.113.9/32 dev clawg
if [ -n "$AWG_SECOND" ]; then . "$AWG_SECOND"; fi
probe() { ip netns exec client ping -q -c 2 -W 2 203.0.113.9; }
start() {
    setsid python3 -B awg_server_trial.py serve &
    server_pid=$!
    for n in 1 2 3 4 5 6 7 8 9 10; do
        if grep -q "\"ready\": true" /run/vpn-suite-awg-server/state.json 2>/dev/null; then return; fi
        kill -0 "$server_pid"
        sleep 1
    done
    return 1
}
stop() {
    /bin/kill -TERM -- "-$server_pid"
    wait "$server_pid" || :
    python3 -B awg_server_trial.py cleanup
}
start
probe
if [ -n "$AWG_SECOND" ]; then
    probe_second
    python3 -B -c "from pathlib import Path; import awg_server_trial as s; print(s.action(dict(action=\"revoke\",id=Path(\"/run/client.pub\").read_text().strip())))"
    if probe; then exit 1; fi
    probe_second
    test ! -e /run/vpn-suite-awg-server/pbr-1.json
    test -s /run/vpn-suite-awg-server/pbr-2.json
    stop
    exit 0
fi
stop
start
ip netns exec client ping -q -c 25 -W 1 203.0.113.9
python3 -B -c "from pathlib import Path; import awg_server_trial as s; print(s.action(dict(action=\"revoke\",id=Path(\"/run/client.pub\").read_text().strip())))"
if probe; then exit 1; fi
stop
start
if probe; then exit 1; fi
stop
'
