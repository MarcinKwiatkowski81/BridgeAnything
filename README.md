# BridgeAnything

BridgeAnything is a Linux C++20 packet forwarder for QEMU TAP interfaces. It has
three modes:

* `wifi-l2`: MAC translation for an uplink in Wi-Fi station mode. Guests use the
  upstream LAN's DHCP server; the daemon learns IPv4/ARP mappings and rewrites
  the Ethernet source MAC to the Wi-Fi interface's MAC.
* `ethernet`: a small multi-port Ethernet switch between TAP interfaces and a
  wired uplink. It preserves Ethernet frames and enables promiscuous reception
  on the uplink.
* `nat`: an isolated configurable IPv4 subnet with a small DHCP server and
  kernel forwarding/masquerading through the selected uplink.

The implementation uses Linux `AF_PACKET`, TAP devices, `epoll`, rtnetlink, and
(for NAT) TUN and libnftables. Direct mode creates persistent TAPs for guest interfaces.
In GNS3 bridge mode, one daemon-owned TAP is attached to an existing Linux
bridge and frames are exchanged through its TAP file descriptor. It does not
configure NetworkManager or modify the uplink's addresses.

## Build

Requirements: Linux, CMake 3.20+, a C++20 compiler, pkg-config, and libnftables
development headers and library (e.g. `libnftables-dev` on Debian/Ubuntu).
The daemon does not require the `ip` or `nft` executables. The optional
namespace integration test uses both to set up and inspect its isolated network.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
sudo cmake --install build
```

## QEMU

Run the daemon before starting QEMU. Use one persistent TAP per guest NIC:

```sh
sudo bridgeanything --mode wifi-l2 --uplink wlp2s0 \
  --tap qtap0 --tap qtap1 --tap-owner 1000
```

Then connect QEMU to the interfaces (replace `1000` with the QEMU user's UID):

```sh
qemu-system-x86_64 ... \
  -netdev tap,id=net0,ifname=qtap0,script=no,downscript=no \
  -device virtio-net-pci,netdev=net0
```

Use the corresponding `qtap1` interface for another guest. The daemon must
remain running while the TAPs are in use. On shutdown it removes the persistent
TAP devices it created.

## GNS3 with an existing Linux bridge

Create and bring up a Linux bridge (for example `br0`) using the host/GNS3
configuration, and attach the GNS3-facing interfaces to it. Then start the
daemon with one dedicated bridge port:

```sh
sudo bridgeanything --mode wifi-l2 --uplink wlp2s0 --bridge br0 --tap ba0
```

`ba0` is created by the daemon, attached to `br0`, and removed when the daemon
stops. It is the daemon's private bridge-facing port; do **not** give `ba0` to
QEMU or attach it to `br0` a second time. QEMU/GNS3 guest interfaces should be
separate ports on `br0`. The daemon reads frames delivered to `ba0` by the
kernel bridge and writes return frames back through the same TAP descriptor, so
Linux bridge handles switching between GNS3 guests while BridgeAnything handles
the uplink. The bridge must already exist and be up.

The same topology can use `--mode nat` instead of `wifi-l2` to provide the
daemon's private IPv4 DHCP/NAT network to all devices on `br0`.

## Modes

### Wi-Fi station emulation

```sh
sudo bridgeanything --mode wifi-l2 --uplink wlp2s0 --tap qtap0 --tap-owner 1000
```

This is an L2 *emulation*, not a standards-compliant transparent Wi-Fi bridge.
The AP sees the host's Wi-Fi MAC. The daemon learns guest IPv4 addresses from
IPv4/ARP traffic and uses those mappings for return traffic. DHCP requests are
forwarded upstream with the broadcast flag set. Non-IP unicast traffic cannot
be reliably demultiplexed for multiple guests. IPv6 address learning is present,
but Neighbor Discovery link-layer options are not translated; IPv6 operation is
therefore best-effort and not a supported production path yet. VLAN-tagged Wi-Fi
traffic is not supported.

### Wired Ethernet

```sh
sudo bridgeanything --mode ethernet --uplink enp3s0 \
  --tap qtap0 --tap qtap1 --tap-owner 1000
```

The daemon switches frames between TAP ports and the uplink, including
broadcast/multicast and unknown unicast flooding. Do not simultaneously enslave
the uplink or direct-mode TAPs to another Linux bridge. Use the GNS3 bridge
integration above when the Linux kernel bridge is meant to switch GNS3 ports.
Host IP configuration on the uplink is left untouched.

### Routed IPv4 NAT

```sh
sudo bridgeanything --mode nat --uplink wlp2s0 --tap qtap0 --tap-owner 1000
```

NAT mode creates a private `10.77.0.0/24` network, offers leases from
`10.77.0.10` through `10.77.0.250`, advertises `10.77.0.1` as gateway, and uses
`1.1.1.1` for DNS by default. Override the network and DNS for direct TAP or
GNS3 bridge mode:

```sh
sudo bridgeanything --mode nat --uplink wlp2s0 --bridge br0 --tap ba0 \
  --nat-network 192.168.42.0/24 --nat-dns 9.9.9.9
```

`--nat-network` accepts an IPv4 network address and prefix from `/1` to `/30`;
host bits must be zero and the whole network must be unicast (not 0/8, loopback,
multicast or reserved). The first usable address is the gateway. The DHCP pool
starts at network + 10 and ends at the lower of network + 250 and the last usable
address. If the subnet is too small to contain network + 10, the pool starts at
network + 2. Thus `/30` provides one client address. `--nat-dns` supplies one
unicast IPv4 address advertised to clients; it must be reachable from them.
Both options are available only in NAT mode.

The daemon enables IPv4 forwarding for its lifetime,
creates per-process nftables forwarding/masquerade tables, then removes those
tables and restores the previous forwarding value on normal shutdown. Existing
firewall policies may still reject forwarding; review the host's nftables rules
before use. Ensure the selected subnet does not overlap another host or VPN network.
Avoid running multiple NAT instances concurrently because IPv4 forwarding is a
host-wide setting.

## Operational requirements and limitations

* Run with root privileges or the required `CAP_NET_ADMIN` and `CAP_NET_RAW`
  capabilities. `--tap-owner UID` assigns direct-mode TAPs to the QEMU user.
* Do not use a TAP interface that already exists; the daemon refuses to take
  ownership of one.
* Wi-Fi mode currently supports IPv4/ARP MAC translation and best-effort IPv6
  address demultiplexing. It does not provide DHCP itself.
* NAT mode currently supports IPv4 only. It depends on the kernel routing and
  conntrack/NAT implementation and does not implement a user-space NAPT engine.
* Link-health monitoring, automatic failover, configuration files, privilege
  separation, a systemd unit, and integration tests against real Wi-Fi/AP
  combinations are not included yet.
* Standard Wi-Fi station mode cannot provide arbitrary transparent Ethernet
  bridging. AP client isolation, DHCP policies, multicast filtering, and router
  behavior can further limit MAC-translation mode.

This is an initial implementation, not a production certification. Validate
firewall behavior, DHCP interoperability, shutdown/restart handling, and the
specific wireless adapter/AP combination before deploying it on a live network.
