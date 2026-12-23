#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
exec unshare --mount --net --propagation private sh -eu -c '
mount -t tmpfs tmpfs /run
ip netns add awgm
ip netns add client
ip netns add sink
ip link add awg0 netns awgm type veth peer name cl0 netns client
ip -n awgm addr add 100.64.0.1/24 dev awg0
ip -n awgm link set awg0 up
ip -n client addr add 100.64.0.9/24 dev cl0
ip -n client link set cl0 up
ip -n client route add default via 100.64.0.1
ip link add out0 type veth peer name sink0 netns sink
ip addr add 192.0.2.1/24 dev out0
ip link set out0 up
ip -n sink addr add 192.0.2.2/24 dev sink0
ip -n sink link set sink0 up
ip -n sink addr add 203.0.113.9/32 dev lo
ip -n sink link set lo up
ip -n sink route add 100.64.0.9/32 via 192.0.2.1
ip route add default via 192.0.2.2 dev out0 table 180
sysctl -qw net.ipv4.ip_forward=1
ip netns exec awgm sysctl -qw net.ipv4.conf.awg0.forwarding=1
iptables -P FORWARD DROP
iptables -N FOREIGN_TEST
iptables -A FOREIGN_TEST -j RETURN
printf "%s\n" "{\"token\":\"test\",\"peer\":\"100.64.0.9/32\",\"root_addr\":\"10.249.0.1/30\",\"ns_addr\":\"10.249.0.2/30\",\"table\":180,\"egress_dev\":\"out0\",\"journal_path\":\"/run/path.json\"}" > /run/path-config.json
path() { python3 -B unified/inbound_pbr_path.py "$1" --config /run/path-config.json; }
probe() { ip netns exec client ping -q -c 1 -W 1 203.0.113.9; }
for cycle in 1 2; do
    path install
    probe
    path remove
    if probe; then
        echo "Traffic passed after teardown" >&2
        exit 1
    fi
    iptables -C FOREIGN_TEST -j RETURN
    test ! -e /run/path.json
done
'
