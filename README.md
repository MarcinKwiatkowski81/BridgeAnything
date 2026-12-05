# BridgeAnything

BridgeAnything is a Linux C++20 packet forwarder for QEMU TAP interfaces. It has
four modes:

* `wifi-l2`: MAC translation for an uplink in Wi-Fi station mode. Guests use the
  upstream LAN's DHCP server; the daemon learns IPv4/ARP mappings and rewrites
  the Ethernet source MAC to the Wi-Fi interface's MAC.
* `ethernet`: a small multi-port Ethernet switch between TAP interfaces and a
  wired uplink. It preserves Ethernet frames and enables promiscuous reception
  on the uplink.
* `nat`: an isolated configurable IPv4 subnet with a small DHCP server and
  kernel forwarding/masquerading through the selected uplink.
* `routed`: an IPv4 subnet forwarded through the uplink without NAT, with
  optional DHCP and support for statically configured guests.

The implementation uses Linux `AF_PACKET`, TAP devices, `epoll`, rtnetlink, and
(for NAT and routed mode) TUN and libnftables. Direct mode creates persistent TAPs
for guest interfaces.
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

The installed manual is available as `man bridgeanything`.

The installed systemd unit is placed under
`<install-prefix>/<libdir>/systemd/system`. If using a custom install prefix,
ensure systemd searches that directory and its standard executable search path
contains the installed `bridgeanything` binary; otherwise adjust the unit.

The implementation is organized under `src/`: `options` handles configuration,
`linux_network` manages Linux network resources, `protocol` handles DHCP/ARP,
`bridge_daemon` forwards traffic for one connection, and `bridge_manager`
coordinates connections and L2 groups. Headers are in `include/`.

## Debian and Ubuntu package

Install the build dependencies and build a native Debian package:

```sh
sudo apt install build-essential cmake debhelper libnftables-dev pkgconf \
  python3 iproute2 nftables util-linux
dpkg-buildpackage -us -uc -b
sudo apt install ../bridgeanything_0.1.0_$(dpkg --print-architecture).deb
```

Build on the target Debian or Ubuntu release; binary dependencies reflect the
libraries available on the build system.

The package installs the binary and systemd template but does not enable or
start a service. An example configuration is provided at
`/usr/share/doc/bridgeanything/examples/lab.conf`; adapt and copy it to
`/etc/bridgeanything/lab.conf` before enabling `bridgeanything@lab.service`.
Stop running instances before upgrading or removing the package; the package
does not automatically stop or restart template instances.
Namespace integration tests require access to `/dev/net/tun` and working
unprivileged user/network namespaces; otherwise those tests are skipped.

## Author

Marcin Kwiatkowski <marcin@kwiatkowski.info.pl>

## License

BridgeAnything is licensed under GPL-2.0-only; see [LICENSE](LICENSE).

## Configuration and systemd service

The daemon can load an explicitly specified INI-style file:

```ini
[bridgeanything]
mode = nat
uplink = wlp2s0
bridge = br0
tap = ba0
nat-network = 192.168.42.0/24
nat-dns = 9.9.9.9
```

```sh
sudo bridgeanything --config /etc/bridgeanything/lab.conf
```

For a single connection, `[bridgeanything]` is optional. Use one `key = value`
per line; whitespace around keys and values is ignored. Blank
lines and lines starting with `#` or `;` are ignored. Values are literal: quotes
and inline comments are not interpreted. Supported keys match the long command
line options: `mode`, `uplink`, `bridge`, `tap`, `tap-owner`, `nat-network`,
`nat-dns`, `routed-network`, `routed-dns`, `routed-dhcp`, and
`host-connectivity`. Repeat `tap` for
multiple direct TAPs. Other duplicate keys, unknown keys, empty values, and
malformed lines are errors.

Command-line options override file values regardless of their position relative
to `--config`; any command-line `--tap` options replace the entire file TAP
list. Values not overridden remain in effect and the combined configuration
must satisfy the normal mode and bridge restrictions. There is no implicit
configuration file or automatic reload.

### Multiple Linux bridges

Use one `[bridge NAME]` section per Linux bridge. All sections run in one
process, with their own uplink, mode, bridge-facing TAP and, for NAT or routed
mode, subnet and DHCP settings:

```ini
[bridge gns3-a]
mode = wifi-l2
uplink = wlp2s0
bridge = br-gns3-a
tap = ba0
group = lab

[bridge gns3-b]
mode = ethernet
uplink = enp3s0
bridge = br-gns3-b
tap = ba1
group = lab

[bridge isolated]
mode = nat
uplink = wlp2s0
bridge = br-gns3-c
tap = ba2
nat-network = 192.168.42.0/24
nat-dns = 9.9.9.9
```

Each named section requires an existing, up Linux bridge and exactly one
daemon-owned TAP. Names must be unique, bridge/TAP interface names must not
overlap across sections or with any configured uplink, and there may be at most
99 sections. Section and group names are 1 to 15 ASCII letters, digits, `_`, `-`
or `.`. Named sections cannot be mixed with flat or `[bridgeanything]`
settings. NAT and routed subnets in the same process must not overlap.

Bridges sharing the same optional `group` form one L2 domain via additional
daemon-owned TAP ports; frames are flooded between member bridges. A bridge
without a group, or in a different group, is not connected through these group
ports. This does **not** prevent connections through uplinks or other external
paths. A group can contain any combination of modes, including NAT and routed.

**Important:** Grouping bridges with active uplinks can create network loops or
join otherwise separate LANs. Group forwarding does not provide spanning tree
or loop prevention. NAT/routed members and upstream networks can also introduce
multiple DHCP servers on the same L2 domain. The operator must arrange a
loop-free topology and coordinate DHCP, addressing and routing.

When a file contains multiple named sections, use `--section NAME` with any
CLI overrides, for example:

```sh
sudo bridgeanything --config /etc/bridgeanything/lab.conf \
  --section isolated --nat-dns 1.1.1.1
```

`--section` selects the section to override; it does **not** select which
sections run. With a single named section, overrides need no `--section`.

For supervision, the installed `bridgeanything@.service` runs an instance in
the foreground and sends its output to the journal. Place the configuration for
instance `lab` at `/etc/bridgeanything/lab.conf`, ensure the uplink and Linux
bridge exist, and run:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now bridgeanything@lab.service
sudo systemctl status bridgeanything@lab.service
journalctl -u bridgeanything@lab.service
sudo systemctl stop bridgeanything@lab.service
```

The service restarts on failure. `network-online.target` does not create a GNS3
bridge or guarantee that a particular Wi-Fi connection is ready; configure
those dependencies separately. The unit uses `Type=exec`, so systemd considers
the process started after `exec`, not after network initialization. The process
handles SIGTERM for normal cleanup. Use systemd for background operation rather
than running a double-fork daemon.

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

### Host access to Wi-Fi bridge guests

To enable IPv4 communication between the host and guests on the existing
bridge, opt in with `--host-connectivity on`, or add `host-connectivity = on`
to the relevant configuration section:

```sh
sudo bridgeanything --mode wifi-l2 --uplink wlp2s0 --bridge br0 --tap ba0 \
  --host-connectivity on
```

This is off by default and is available only for `wifi-l2` with `--bridge`.
Once a guest sends IPv4 or ARP traffic, the daemon learns its address, creates a
host `/32` route to the bridge, and filters the duplicate kernel-forwarded
`wlp2s0`-to-`br0` copy. Host-originated traffic and the daemon's normal Wi-Fi
forwarding are not matched by that filter. The daemon does not enable or
disable IPv4 forwarding for this feature.

Only IPv4 addresses on a subnet configured on the uplink are considered; local
host addresses, network/broadcast addresses, multicast, and gateways in the
main route table are excluded. The selected route must be an on-link route
through the uplink in the main table; destinations whose selected route is
outside that table are not managed. Existing guest-specific routes are not
replaced. In particular,
remove any manually added guest `/32` route before enabling this feature if
you want the daemon to manage it. Address discovery requires guest traffic and
is not an authentication mechanism: **only enable this on a trusted bridge**,
as a guest can spoof an address and influence host routing. DHCP changes are
learned from subsequent guest traffic. Idle entries are probed with ARP and
expire after ten minutes without a response or other observed guest traffic;
devices that do not answer ARP probes may need to transmit again before host
access works.
Existing host firewall rules and reverse-path filtering may still affect
connectivity.

On normal shutdown, the daemon removes its own routes and nftables table. A
forced termination or a failed cleanup can leave them behind. Inspect
`ip -4 route show table main proto 253` and `nft list tables`; remove only
verified stale routes and `ba_host_<pid>_<section-index>` tables belonging to
that stopped instance. Protocol 253 is not exclusive to BridgeAnything. If a
route is replaced with a different protocol or interface, the daemon leaves it
intact and retains its filter table for manual inspection. A replacement with
the same protocol, destination and interface cannot be distinguished reliably.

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
Multiple NAT or routed sections in one daemon share forwarding-state management.
Avoid running separate NAT or routed daemon processes concurrently because IPv4
forwarding is a network-namespace-wide setting.

### Routed IPv4 without NAT

`routed` uses a separate guest subnet and forwards packets without changing
their IP addresses or ports. For example, with an existing GNS3 bridge:

```sh
sudo bridgeanything --mode routed --uplink wlp2s0 --bridge br0 --tap ba0 \
  --routed-network 10.77.0.0/24 --routed-dns 9.9.9.9 --routed-dhcp on
```

The equivalent named section uses `mode = routed`, `routed-network`,
`routed-dns`, and `routed-dhcp = on` or `off`. DHCP defaults to `on`; set it to
`off` to configure guest addresses manually or use another DHCP server. The
network and DNS defaults and subnet restrictions are the same as in NAT mode.
The first usable address is the guest gateway; DHCP uses the pool described
above. When DHCP is enabled, assign static addresses **outside** its pool: the
daemon does not detect conflicts with statically assigned addresses. With DHCP
off, `routed-dns` is not advertised, so configure DNS on guests as needed.

Guests need an address and prefix in the routed subnet and a default gateway
of `10.77.0.1` in this example. The upstream router (or each upstream host)
must have a route to that subnet **via this host's uplink IPv4 address**. For
example, if the host's uplink address is `192.0.2.10`, on a Linux upstream
router configure:

```sh
ip route add 10.77.0.0/24 via 192.0.2.10
```

Use the real host address and network for your deployment. Without the return
route, upstream replies and inbound connections will not reach the guests.
Choose a guest subnet that does not overlap the host's uplink, VPN, or other
routes. Some Wi-Fi networks reject guest source IP addresses or do not permit
the required upstream route.

The daemon enables IPv4 forwarding and creates forwarding rules for the
selected uplink, but does not create an upstream route or change existing
firewall policies. Other host firewall chains can still block traffic; review
them before enabling inbound access. Routed mode accepts static guest addresses
within the configured subnet and is not an IP-spoofing or tenant-isolation
mechanism. The daemon discovers unknown static guests using ARP and buffers a
limited number of packets briefly while resolving them.

## Operational requirements and limitations

* Run with root privileges or the required `CAP_NET_ADMIN` and `CAP_NET_RAW`
  capabilities. `--tap-owner UID` assigns direct-mode TAPs to the QEMU user.
* Do not use a TAP interface that already exists; the daemon refuses to take
  ownership of one.
* Wi-Fi mode currently supports IPv4/ARP MAC translation and best-effort IPv6
  address demultiplexing. It does not provide DHCP itself.
* NAT and routed modes currently support IPv4 only. They depend on kernel
  routing; NAT also depends on conntrack and does not implement user-space NAPT.
* Link-health monitoring, automatic failover, privilege separation, and
  integration tests against real Wi-Fi/AP combinations are not included yet.
* Standard Wi-Fi station mode cannot provide arbitrary transparent Ethernet
  bridging. AP client isolation, DHCP policies, multicast filtering, and router
  behavior can further limit MAC-translation mode.

This is an initial implementation, not a production certification. Validate
firewall behavior, DHCP interoperability, shutdown/restart handling, and the
specific wireless adapter/AP combination before deploying it on a live network.
