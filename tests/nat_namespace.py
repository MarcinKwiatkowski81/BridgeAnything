import ipaddress
import json
import os
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import time


def command(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT)


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def dhcp_request(mac, message_type, gateway=None, offered=None):
    bootp = bytearray(240)
    struct.pack_into("!BBBBI", bootp, 0, 1, 1, 6, 0, 0x12345678)
    bootp[28:34] = mac
    bootp[236:240] = b"\x63\x82\x53\x63"
    options = b"\x35\x01" + bytes([message_type])
    if offered is not None:
        options += b"\x32\x04" + socket.inet_aton(offered)
        options += b"\x36\x04" + socket.inet_aton(gateway)
    payload = bootp + options + b"\xff"
    udp = struct.pack("!HHHH", 68, 67, 8 + len(payload), 0)
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp) + len(payload),
                               0, 0, 64, 17, 0, b"\0" * 4, b"\xff" * 4))
    struct.pack_into("!H", ip, 10, checksum(ip))
    return b"\xff" * 6 + mac + b"\x08\x00" + ip + udp + payload


def receive_dhcp(sock, expected_type):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if not select.select([sock], [], [], max(0, deadline - time.monotonic()))[0]:
            break
        frame = sock.recv(65536)
        if len(frame) < 14 + 20 + 8 + 240 or frame[12:14] != b"\x08\x00":
            continue
        ihl = (frame[14] & 15) * 4
        udp = 14 + ihl
        if frame[23] != 17 or frame[udp:udp + 4] != struct.pack("!HH", 67, 68):
            continue
        bootp = frame[udp + 8:]
        if bootp[0] != 2 or bootp[4:8] != struct.pack("!I", 0x12345678):
            continue
        options = {}
        cursor = 240
        while cursor < len(bootp):
            code = bootp[cursor]
            cursor += 1
            if code == 255:
                break
            if code == 0:
                continue
            size = bootp[cursor]
            cursor += 1
            options[code] = bootp[cursor:cursor + size]
            cursor += size
        if options.get(53) == bytes([expected_type]):
            return frame, bootp, options
    raise AssertionError(f"DHCP response {expected_type} not received")


def run_case(binary, network, dns, expected_first):
    net = ipaddress.IPv4Network(network)
    gateway = str(net.network_address + 1)
    args = [binary, "--mode", "nat", "--uplink", "up0", "--bridge", "br0",
            "--tap", "ba0"]
    if network != "10.77.0.0/24":
        args += ["--nat-network", network, "--nat-dns", dns]
    process = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                               text=True)
    try:
        deadline = time.monotonic() + 8
        startup = ""
        while time.monotonic() < deadline:
            if select.select([process.stderr], [], [], 0.1)[0]:
                startup += process.stderr.readline()
                if "bridgeanything running:" in startup:
                    break
            if process.poll() is not None:
                raise AssertionError("daemon failed: " + startup + process.stderr.read())
        else:
            raise AssertionError("NAT setup did not finish: " + startup)

        interface = f"ba{process.pid}"
        addresses = json.loads(command("ip", "-j", "address", "show", "dev", interface))
        assert any(item["local"] == gateway and item["prefixlen"] == net.prefixlen
                   for item in addresses[0]["addr_info"])
        rules = command("nft", "list", "ruleset")
        assert f"ip saddr != {network} drop" in rules, rules
        assert f"ip saddr {network} masquerade" in rules, rules

        mac = bytes.fromhex("020000000099")
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as sock:
            sock.bind(("guest0", 0))
            for kind in (1, 3):
                sock.send(dhcp_request(mac, kind, gateway, expected_first)
                          if kind == 3 else dhcp_request(mac, kind))
                frame, bootp, options = receive_dhcp(sock, 2 if kind == 1 else 5)
                assert socket.inet_ntoa(frame[26:30]) == gateway
                assert socket.inet_ntoa(bootp[16:20]) == expected_first
                assert socket.inet_ntoa(bootp[20:24]) == gateway
                assert socket.inet_ntoa(options[54]) == gateway
                assert socket.inet_ntoa(options[1]) == str(net.netmask)
                assert socket.inet_ntoa(options[3]) == gateway
                assert socket.inet_ntoa(options[6]) == dns
            arp = (b"\xff" * 6 + mac + b"\x08\x06" +
                   struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) +
                   mac + socket.inet_aton(expected_first) +
                   b"\0" * 6 + socket.inet_aton(gateway))
            sock.send(arp)
            deadline = time.monotonic() + 5
            received_arp = False
            while time.monotonic() < deadline:
                if not select.select([sock], [], [], max(0, deadline - time.monotonic()))[0]:
                    break
                frame = sock.recv(65536)
                if (len(frame) >= 42 and frame[12:14] == b"\x08\x06" and
                        frame[20:22] == b"\x00\x02" and frame[0:6] == mac):
                    assert socket.inet_ntoa(frame[28:32]) == gateway
                    assert socket.inet_ntoa(frame[38:42]) == expected_first
                    received_arp = True
                    break
            if not received_arp:
                raise AssertionError("ARP reply not received")
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
        try:
            _, stderr = process.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            _, stderr = process.communicate()
            raise AssertionError("daemon did not terminate: " + stderr)
        if process.returncode != 0:
            raise AssertionError(f"daemon exit {process.returncode}: {stderr}")
    assert not os.path.exists("/sys/class/net/ba0")
    assert f"ba_nat_{process.pid}" not in command("nft", "list", "tables")


def child(binary):
    command("ip", "link", "add", "up0", "type", "dummy")
    command("ip", "link", "set", "up0", "up")
    command("ip", "link", "add", "br0", "type", "bridge")
    command("ip", "link", "set", "br0", "up")
    command("ip", "link", "add", "guest0", "type", "veth", "peer", "name", "port0")
    command("ip", "link", "set", "port0", "master", "br0")
    command("ip", "link", "set", "port0", "up")
    command("ip", "link", "set", "guest0", "up")
    run_case(binary, "10.77.0.0/24", "1.1.1.1", "10.77.0.10")
    run_case(binary, "192.168.40.0/27", "9.9.9.9", "192.168.40.10")
    run_case(binary, "192.168.44.0/30", "8.8.4.4", "192.168.44.2")


if __name__ == "__main__":
    if sys.argv[1] == "--child":
        child(sys.argv[2])
    else:
        unshare, binary = sys.argv[1:]
        for arguments in (
            ["--mode", "nat", "--nat-network", "192.168.4.1/24"],
            ["--mode", "nat", "--nat-dns", "not-an-address"],
            ["--mode", "wifi-l2", "--nat-network", "192.168.4.0/24"],
        ):
            result = subprocess.run([binary, "--uplink", "up0", "--tap", "ba0", *arguments],
                                    text=True, capture_output=True)
            assert result.returncode == 1 and "bridgeanything:" in result.stderr, result
        if not all(shutil.which(name) for name in ("ip", "nft")) or not os.access(
                "/dev/net/tun", os.R_OK | os.W_OK):
            print("SKIP: ip, nft, and /dev/net/tun are required")
            sys.exit(77)
        probe = subprocess.run([unshare, "-Urn", "true"], capture_output=True)
        if probe.returncode:
            print("SKIP: unprivileged user/network namespaces are unavailable")
            sys.exit(77)
        sys.exit(subprocess.call([unshare, "-Urn", sys.executable, __file__,
                                  "--child", os.path.abspath(binary)]))
