# Persistent inbound PBR (candidate)

The inbound service can load one optional `pbr` object from its existing
`inbound-server/settings.json`. Its fields are:

- `client`: ID of an existing inbound AWG client.
- `root_addr`, `ns_addr`: separate addresses on an unused transit subnet.
- `table`: number of an existing IPv4 routing table with a default route.
- `egress_dev`: interface used by that default route.

Configure this only while the inbound service is stopped. Keep the original
settings file permissions. The gateway must already forward IPv4 and the
egress must already provide a working return path. The client profile needs
an AllowedIPs entry for each destination intended to use the tunnel. The
diagnostic QR profile continues to route only the server address.

The service applies this policy before reporting readiness, removes it on
stop, and clears it when the selected client is revoked. Existing settings
with no policy preserve the isolated diagnostic service.

Linux packet test: `sudo sh tests/linux_inbound_pbr.sh` on a disposable Linux
VM. This checks the routed path with virtual Ethernet as the client transport.
It does not verify the AWG daemon, UniFi compatibility, or package upgrade.
