import ipaddress
import fcntl
import json
import os
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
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


def udp_frame(src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port):
    payload = b"bridgeanything-nat-test"
    udp = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload
    ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp),
                               0, 0, 64, 17, 0, socket.inet_aton(src_ip),
                               socket.inet_aton(dst_ip)))
    struct.pack_into("!H", ip, 10, checksum(ip))
    return dst_mac + src_mac + b"\x08\x00" + ip + udp


def receive_udp(sock, source, destination, destination_port):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if not select.select([sock], [], [], max(0, deadline - time.monotonic()))[0]:
            break
        frame = sock.recv(65536)
        if len(frame) < 42 or frame[12:14] != b"\x08\x00" or frame[23] != 17:
            continue
        udp = 14 + (frame[14] & 15) * 4
        if (len(frame) >= udp + 8 and
                socket.inet_ntoa(frame[26:30]) == source and
                socket.inet_ntoa(frame[30:34]) == destination and
                struct.unpack_from("!H", frame, udp + 2)[0] == destination_port):
            return frame, struct.unpack_from("!H", frame, udp)[0]
    raise AssertionError(f"UDP packet {source} -> {destination}:{destination_port} not received")


def run_case(binary, network, dns, expected_first, env, config=None, override_nat=False,
             override_ports=True):
    net = ipaddress.IPv4Network(network)
    gateway = str(net.network_address + 1)
    if config:
        args = [binary, "--config", config]
        if override_ports:
            args += ["--uplink", "up0", "--tap", "ba0"]
    else:
        args = [binary, "--mode", "nat", "--uplink", "up0", "--bridge", "batestbr0",
                "--tap", "ba0"]
    if (config and override_nat) or (not config and network != "10.77.0.0/24"):
        args += ["--nat-network", network, "--nat-dns", dns]
    process = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                               text=True, env=env)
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
        bridge_tap = json.loads(command("ip", "-j", "link", "show", "dev", "ba0"))[0]
        assert bridge_tap["master"] == "batestbr0"
        assert "UP" in bridge_tap["flags"]
        addresses = json.loads(command("ip", "-j", "address", "show", "dev", interface))
        assert "UP" in addresses[0]["flags"]
        assert any(item["local"] == gateway and item["prefixlen"] == net.prefixlen
                   for item in addresses[0]["addr_info"])
        rules = command("nft", "list", "ruleset")
        assert f"ip saddr != {network} drop" in rules, rules
        assert f"ip saddr {network} masquerade" in rules, rules
        assert f'iifname "{interface}" oifname "up0" accept' in rules, rules
        assert (f'iifname "up0" oifname "{interface}" '
                "ct state established,related accept") in rules, rules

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
            gateway_mac = frame[22:28]
            with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as peer:
                peer.bind(("uppeer", 0))
                sock.send(udp_frame(mac, gateway_mac, expected_first, "198.18.0.2",
                                    12345, 9876))
                translated, port = receive_udp(peer, "198.18.0.1", "198.18.0.2", 9876)
                peer.send(udp_frame(translated[0:6], translated[6:12], "198.18.0.2",
                                    "198.18.0.1", 9876, port))
                returned, _ = receive_udp(sock, "198.18.0.2", expected_first, 12345)
                assert returned[0:6] == mac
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
    assert subprocess.run(["ip", "link", "show", "dev", "ba0"],
                          capture_output=True).returncode != 0
    assert f"ba_nat_{process.pid}" not in command("nft", "list", "tables")
    assert f"ba_fwd_{process.pid}" not in command("nft", "list", "tables")


def test_table_collision(binary, env):
    wrapper = ("import os,sys; sys.stdin.buffer.read(1); "
               "os.execv(sys.argv[1], sys.argv[1:])")
    process = subprocess.Popen(
        [sys.executable, "-c", wrapper, binary, "--mode", "nat", "--uplink", "up0",
         "--bridge", "batestbr0", "--tap", "ba0"],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        env=env)
    table = f"ba_nat_{process.pid}"
    try:
        command("nft", "add", "table", "ip", table)
        _, stderr = process.communicate(input=b"x", timeout=10)
        assert process.returncode == 1, stderr
        assert b"libnftables:" in stderr, stderr
        tables = command("nft", "list", "tables")
        assert f"table ip {table}" in tables, tables
        assert f"ba_fwd_{process.pid}" not in tables, tables
        for interface in ("ba0", f"ba{process.pid}"):
            assert subprocess.run(["ip", "link", "show", "dev", interface],
                                  capture_output=True).returncode != 0
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
        command("nft", "delete", "table", "ip", table)


def test_tun_collision(binary, env):
    wrapper = ("import os,sys; sys.stdin.buffer.read(1); "
               "os.execv(sys.argv[1], sys.argv[1:])")
    process = subprocess.Popen(
        [sys.executable, "-c", wrapper, binary, "--mode", "nat", "--uplink", "up0",
         "--bridge", "batestbr0", "--tap", "ba0"],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        env=env)
    interface = f"ba{process.pid}"
    try:
        command("ip", "link", "add", interface, "type", "dummy")
        _, stderr = process.communicate(input=b"x", timeout=10)
        assert process.returncode == 1, stderr
        assert b"NAT TUN interface already exists" in stderr, stderr
        assert subprocess.run(["ip", "link", "show", "dev", interface],
                              capture_output=True).returncode == 0
        assert subprocess.run(["ip", "link", "show", "dev", "ba0"],
                              capture_output=True).returncode != 0
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
        command("ip", "link", "delete", interface)


def test_direct_tap(binary, env):
    process = subprocess.Popen(
        [binary, "--mode", "wifi-l2", "--uplink", "up0", "--tap", "qtap0",
         "--tap-owner", str(os.getuid())],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, env=env)
    guest_fd = None
    try:
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if select.select([process.stderr], [], [], 0.1)[0]:
                line = process.stderr.readline()
                if "bridgeanything running:" in line:
                    break
            if process.poll() is not None:
                raise AssertionError("daemon failed: " + process.stderr.read())
        else:
            raise AssertionError("direct TAP setup did not finish")
        link = json.loads(command("ip", "-j", "link", "show", "dev", "qtap0"))[0]
        assert "UP" in link["flags"]
        guest_fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
        fcntl.ioctl(guest_fd, 0x400454CA, struct.pack("16sH22x", b"qtap0", 0x1002))
        mac = bytes.fromhex("020000000099")
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as peer:
            peer.bind(("uppeer", 0))
            peer_mac = bytes.fromhex(json.loads(
                command("ip", "-j", "link", "show", "dev", "uppeer"))[0]["address"]
                .replace(":", ""))
            os.write(guest_fd, udp_frame(mac, peer_mac, "10.1.1.2", "198.18.0.2",
                                         12345, 9876))
            outgoing, port = receive_udp(peer, "10.1.1.2", "198.18.0.2", 9876)
            assert outgoing[6:12] != mac
            peer.send(udp_frame(peer_mac, outgoing[6:12], "198.18.0.2", "10.1.1.2",
                                9876, port))
            deadline = time.monotonic() + 5
            received = False
            while time.monotonic() < deadline:
                if not select.select([guest_fd], [], [], max(0, deadline - time.monotonic()))[0]:
                    break
                reply = os.read(guest_fd, 65536)
                if (len(reply) >= 34 and reply[0:6] == mac and
                        reply[12:14] == b"\x08\x00" and
                        socket.inet_ntoa(reply[30:34]) == "10.1.1.2"):
                    received = True
                    break
            if not received:
                raise AssertionError("no packet delivered to TAP")
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
        try:
            _, stderr = process.communicate(timeout=5)
        finally:
            if guest_fd is not None:
                os.close(guest_fd)
        if process.returncode != 0:
            raise AssertionError(f"daemon exit {process.returncode}: {stderr}")
    assert subprocess.run(["ip", "link", "show", "dev", "qtap0"],
                          capture_output=True).returncode != 0


def test_invalid_bridge(binary, env):
    command("ip", "link", "add", "downbr", "type", "bridge")
    try:
        for bridge, expected in (("uppeer", "not a Linux bridge"),
                                 ("missingbr", "bridge interface not found"),
                                 ("downbr", "Linux bridge must be up")):
            result = subprocess.run(
                [binary, "--mode", "wifi-l2", "--uplink", "up0", "--bridge", bridge,
                 "--tap", "ba0"], capture_output=True, text=True, env=env)
            assert result.returncode == 1 and expected in result.stderr, result.stderr
            assert subprocess.run(["ip", "link", "show", "dev", "ba0"],
                                  capture_output=True).returncode != 0
    finally:
        command("ip", "link", "delete", "downbr")


def test_tap_collision(binary, env):
    command("ip", "link", "add", "qtap0", "type", "dummy")
    try:
        result = subprocess.run(
            [binary, "--mode", "wifi-l2", "--uplink", "up0", "--tap", "qtap0"],
            capture_output=True, text=True, env=env)
        assert result.returncode == 1 and "TAP interface already exists" in result.stderr
        assert subprocess.run(["ip", "link", "show", "dev", "qtap0"],
                              capture_output=True).returncode == 0
    finally:
        command("ip", "link", "delete", "qtap0")


def child(binary):
    command("ip", "link", "add", "up0", "type", "veth", "peer", "name", "uppeer")
    command("ip", "address", "add", "198.18.0.1/24", "dev", "up0")
    command("ip", "link", "set", "up0", "up")
    command("ip", "link", "set", "uppeer", "up")
    peer_mac = json.loads(command("ip", "-j", "link", "show", "dev", "uppeer"))[0]["address"]
    command("ip", "neigh", "add", "198.18.0.2", "lladdr", peer_mac,
            "nud", "permanent", "dev", "up0")
    command("ip", "link", "add", "batestbr0", "type", "bridge")
    command("ip", "link", "set", "batestbr0", "up")
    command("ip", "link", "add", "guest0", "type", "veth", "peer", "name", "port0")
    command("ip", "link", "set", "port0", "master", "batestbr0")
    command("ip", "link", "set", "port0", "up")
    command("ip", "link", "set", "guest0", "up")
    with tempfile.TemporaryDirectory() as path:
        env = dict(os.environ, PATH=path)
        run_case(binary, "10.77.0.0/24", "1.1.1.1", "10.77.0.10", env)
        config = os.path.join(path, "bridge.conf")
        with open(config, "w", encoding="utf-8") as file:
            file.write("[bridgeanything]\nmode=nat\nuplink=up0\nbridge=batestbr0\n"
                       "tap=ba0\nnat-network=192.168.40.0/27\nnat-dns=9.9.9.9\n")
        run_case(binary, "192.168.40.0/27", "9.9.9.9", "192.168.40.10",
                 env, config, override_ports=False)
        with open(config, "w", encoding="utf-8") as file:
            file.write("[bridgeanything]\nmode=nat\nuplink=bad0\nbridge=batestbr0\n"
                       "tap=old0\ntap=old1\nnat-network=192.168.40.0/27\n"
                       "nat-dns=9.9.9.9\n")
        run_case(binary, "192.168.40.0/27", "9.9.9.9", "192.168.40.10", env, config)
        run_case(binary, "192.168.44.0/30", "8.8.4.4", "192.168.44.2",
                 env, config, override_nat=True)
        test_table_collision(binary, env)
        test_tun_collision(binary, env)
        test_direct_tap(binary, env)
        test_invalid_bridge(binary, env)
        test_tap_collision(binary, env)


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
