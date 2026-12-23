# Persistent inbound PBR (candidate)

In VPN Suite → AmneziaWG Server, select a VPN exit for an existing client
and save. Saving a changed assignment while the server is running restarts
the inbound server, briefly disconnecting all inbound clients. Only UniFi
VPN client interfaces with an active default route are offered. Select
“Без VPN-выхода” to remove an assignment.

The inbound service loads an optional `pbr` array from its existing
`inbound-server/settings.json`. A single object from an earlier installation
is still accepted. Each element has these fields:

- `client`: ID of an existing inbound AWG client.
- `root_addr`, `ns_addr`: separate addresses on an unused transit subnet.
  Transit subnets must be disjoint across clients and from the AWG subnet.
- `table`: number of an existing IPv4 routing table with a default route.
- `egress_dev`: interface used by that default route.

Edit the file directly only while the inbound service is stopped. Keep the original
settings file permissions. The gateway must already forward IPv4 and the
egress must already provide a working return path. The client profile needs
an AllowedIPs entry for each destination intended to use the tunnel. The
diagnostic QR profile continues to route only the server address.

The service applies policies before reporting readiness and removes them on
stop. Each client has its own namespace policy rule, firewall chains, link,
and ownership journal. Revocation deletes just that client's policy.
Existing settings with no policy preserve the isolated diagnostic service.

Linux packet test: `sudo sh tests/linux_inbound_pbr.sh` on a disposable Linux
VM. This checks the routed path with virtual Ethernet as the client transport.
It does not verify the AWG daemon, UniFi compatibility, or package upgrade.

For a live two-client test on a disposable Linux VM with the package binaries
in the staged service directory's `bin/`, run from the checkout:

```sh
sudo sh tests/linux_awg_lifecycle.sh /path/to/staged-service "$PWD/tests/linux_awg_second_peer.sh"
```

The staged directory is disposable. The test writes its own server settings
there, generates test keys inside a temporary mount, opens both exits and
checks that revoking the first client leaves the second client's path usable.
