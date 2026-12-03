import json
import fcntl
import os
import select
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
from multi_bridge import make_topology, raw_socket, start, stop
from nat_namespace import command, dhcp_request, receive_dhcp, receive_udp, udp_frame


def mac_of(interface):
    address = json.loads(command("ip", "-j", "link", "show", "dev", interface))[0]["address"]
    return bytes.fromhex(address.replace(":", ""))


def wait_for_arp(sock, target):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if not select.select([sock], [], [], max(0, deadline - time.monotonic()))[0]:
            break
        frame = sock.recv(65536)
        if (len(frame) >= 42 and frame[12:14] == b"\x08\x06" and
                frame[20:22] == b"\x00\x01" and
                socket.inet_ntoa(frame[38:42]) == target):
            return frame
    raise AssertionError("neighbor ARP request not received")


def assert_no_dhcp(sock):
    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline:
        if not select.select([sock], [], [], max(0, deadline - time.monotonic()))[0]:
            return
        frame = sock.recv(65536)
        if len(frame) >= 42 and frame[12:14] == b"\x08\x00" and frame[23] == 17:
            udp = 14 + (frame[14] & 15) * 4
            assert frame[udp:udp + 4] != struct.pack("!HH", 67, 68), "unexpected DHCP response"

def assert_no_udp(sock, source, destination, destination_port):
    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline:
        if not select.select([sock], [], [], max(0, deadline - time.monotonic()))[0]:
            return
        frame = sock.recv(65536)
        if len(frame) >= 42 and frame[12:14] == b"\x08\x00" and frame[23] == 17:
            udp = 14 + (frame[14] & 15) * 4
            assert not (socket.inet_ntoa(frame[26:30]) == source and
                        socket.inet_ntoa(frame[30:34]) == destination and
                        struct.unpack_from("!H", frame, udp + 2)[0] == destination_port)


def run_case(binary, path, env, dhcp):
    config = os.path.join(path, "routed.conf")
    with open(config, "w", encoding="utf-8") as file:
        file.write("[bridge node]\nmode=routed\nuplink=up0\nbridge=btest0\ntap=tap0\n"
                   f"routed-network=10.71.0.0/24\nrouted-dns=9.9.9.9\nrouted-dhcp={dhcp}\n")
    with open("/proc/sys/net/ipv4/ip_forward", encoding="ascii") as file:
        original_forwarding = file.read()
    process = start(binary, config, env)
    try:
        rules = command("nft", "list", "ruleset")
        assert f"ba_fwd_{process.pid}" in rules
        assert f"ba_nat_{process.pid}" not in rules
        assert "10.71.0.0/24" in rules
        client = bytes.fromhex("020000000122")
        gateway_mac = bytes.fromhex("024241000001")
        peer_mac, up_mac = mac_of("peer0"), mac_of("up0")
        with raw_socket("guest0") as guest, raw_socket("peer0") as peer:
            guest.send(dhcp_request(client, 1))
            if dhcp == "on":
                _, offer, options = receive_dhcp(guest, 2)
                assert socket.inet_ntoa(offer[16:20]) == "10.71.0.10"
                assert socket.inet_ntoa(options[6]) == "9.9.9.9"
                guest.send(dhcp_request(client, 3, "10.71.0.1", "10.71.0.10"))
                _, ack, _ = receive_dhcp(guest, 5)
                assert socket.inet_ntoa(ack[16:20]) == "10.71.0.10"
                guest.send(udp_frame(client, gateway_mac, "10.71.0.10", "198.18.0.2",
                                     11000, 11001))
                _, port = receive_udp(peer, "10.71.0.10", "198.18.0.2", 11001)
                assert port == 11000
                peer.send(udp_frame(peer_mac, up_mac, "198.18.0.2", "10.71.0.10",
                                    11001, 11000))
                received, _ = receive_udp(guest, "198.18.0.2", "10.71.0.10", 11000)
                assert received[:6] == client
            else:
                assert_no_dhcp(guest)

            static_mac = bytes.fromhex("020000000123")
            peer.send(udp_frame(peer_mac, up_mac, "198.18.0.2", "10.71.0.253", 8765, 9876))
            arp = wait_for_arp(guest, "10.71.0.253")
            assert arp[:6] == b"\xff" * 6 and arp[6:12] == gateway_mac
            if dhcp == "off":
                wait_for_arp(guest, "10.71.0.253")
            reply = (gateway_mac + static_mac + b"\x08\x06" +
                     struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) +
                     static_mac + socket.inet_aton("10.71.0.253") +
                     gateway_mac + socket.inet_aton("10.71.0.1"))
            guest.send(reply[:6] + client + reply[12:])
            assert_no_udp(guest, "198.18.0.2", "10.71.0.253", 9876)
            guest.send(reply)
            received, port = receive_udp(guest, "198.18.0.2", "10.71.0.253", 9876)
            assert received[:6] == static_mac and port == 8765
            guest.send(udp_frame(static_mac, gateway_mac, "10.71.0.253", "198.18.0.2",
                                 9876, 8765))
            returned, port = receive_udp(peer, "10.71.0.253", "198.18.0.2", 8765)
            assert port == 9876
            assert returned[26:30] == socket.inet_aton("10.71.0.253")
            guest.send(udp_frame(static_mac, gateway_mac, "10.72.0.20", "198.18.0.2",
                                 12345, 12346))
            assert_no_udp(peer, "10.72.0.20", "198.18.0.2", 12346)
            guest.send(udp_frame(static_mac, bytes.fromhex("020000000155"),
                                 "10.71.0.253", "198.18.0.2", 12345, 12347))
            assert_no_udp(peer, "10.71.0.253", "198.18.0.2", 12347)
    finally:
        stop(process, 1)
    with open("/proc/sys/net/ipv4/ip_forward", encoding="ascii") as file:
        assert file.read() == original_forwarding

def test_direct(binary, path, env):
    config = os.path.join(path, "direct.conf")
    with open(config, "w", encoding="utf-8") as file:
        file.write("mode=routed\nuplink=up0\ntap=tap0\n"
                   "routed-network=10.72.0.0/24\nrouted-dhcp=off\n")
    process = start(binary, config, env)
    guest_fd = None
    try:
        guest_fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
        fcntl.ioctl(guest_fd, 0x400454CA, struct.pack("16sH22x", b"tap0", 0x1002))
        client = bytes.fromhex("020000000124")
        gateway_mac = bytes.fromhex("024241000001")
        with raw_socket("peer0") as peer:
            os.write(guest_fd, udp_frame(client, gateway_mac, "10.72.0.20", "198.18.0.2",
                                         15000, 15001))
            _, port = receive_udp(peer, "10.72.0.20", "198.18.0.2", 15001)
            assert port == 15000
            peer.send(udp_frame(mac_of("peer0"), mac_of("up0"), "198.18.0.2",
                                "10.72.0.20", 15001, 15000))
            deadline = time.monotonic() + 5
            received = False
            while time.monotonic() < deadline:
                if not select.select([guest_fd], [], [], max(0, deadline - time.monotonic()))[0]:
                    break
                frame = os.read(guest_fd, 65536)
                if (len(frame) >= 42 and frame[12:14] == b"\x08\x00" and
                        socket.inet_ntoa(frame[30:34]) == "10.72.0.20"):
                    assert frame[:6] == client
                    received = True
                    break
            if not received:
                raise AssertionError("no packet delivered to direct TAP")
    finally:
        if guest_fd is not None:
            os.close(guest_fd)
        stop(process, 1)


def child(binary):
    make_topology(1)
    command("ip", "address", "add", "198.18.0.1/24", "dev", "up0")
    command("ip", "neigh", "add", "198.18.0.2", "lladdr", mac_of("peer0").hex(":"),
            "nud", "permanent", "dev", "up0")
    with tempfile.TemporaryDirectory() as path:
        env = dict(os.environ, PATH=path)
        run_case(binary, path, env, "on")
        run_case(binary, path, env, "off")
        test_direct(binary, path, env)


if __name__ == "__main__":
    if sys.argv[1] == "--child":
        child(sys.argv[2])
    else:
        unshare, binary = sys.argv[1:]
        if not all(shutil.which(name) for name in ("ip", "nft")) or not os.access(
                "/dev/net/tun", os.R_OK | os.W_OK):
            print("SKIP: ip, nft, and /dev/net/tun are required")
            sys.exit(77)
        if subprocess.run([unshare, "-Urn", "true"], capture_output=True).returncode:
            print("SKIP: unprivileged user/network namespaces are unavailable")
            sys.exit(77)
        sys.exit(subprocess.call([unshare, "-Urn", sys.executable, __file__,
                                  "--child", os.path.abspath(binary)]))
