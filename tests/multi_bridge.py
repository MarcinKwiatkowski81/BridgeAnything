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

sys.dont_write_bytecode = True
from nat_namespace import command, dhcp_request, receive_dhcp, receive_udp, udp_frame


def make_topology(count):
    for i in range(count):
        command("ip", "link", "add", f"btest{i}", "type", "bridge")
        command("ip", "link", "set", f"btest{i}", "up")
        command("ip", "link", "add", f"guest{i}", "type", "veth", "peer", "name", f"port{i}")
        command("ip", "link", "set", f"port{i}", "master", f"btest{i}")
        command("ip", "link", "set", f"port{i}", "up")
        command("ip", "link", "set", f"guest{i}", "up")
        command("ip", "link", "add", f"up{i}", "type", "veth", "peer", "name", f"peer{i}")
        command("ip", "link", "set", f"up{i}", "up")
        command("ip", "link", "set", f"peer{i}", "up")


def start(binary, config, env, *args):
    command_line = [binary] + (["--config", config] if config else []) + list(args)
    process = subprocess.Popen(command_line, env=env, text=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if select.select([process.stderr], [], [], 0.1)[0]:
            line = process.stderr.readline()
            if "bridgeanything running:" in line:
                return process
        if process.poll() is not None:
            raise AssertionError("daemon failed: " + process.stderr.read())
    process.kill()
    _, stderr = process.communicate()
    raise AssertionError("daemon startup timed out: " + stderr)


def stop(process, count):
    if process.poll() is None:
        process.send_signal(signal.SIGTERM)
    try:
        _, stderr = process.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        _, stderr = process.communicate()
        raise AssertionError("daemon did not stop: " + stderr)
    assert process.returncode == 0, stderr
    for i in range(count):
        for name in (f"tap{i}", f"bg{process.pid}x{i}"):
            assert subprocess.run(["ip", "link", "show", "dev", name],
                                  capture_output=True).returncode != 0, name
    tables = command("nft", "list", "tables")
    assert f"ba_nat_{process.pid}" not in tables, tables
    assert f"ba_fwd_{process.pid}" not in tables, tables
    return stderr


def raw_socket(name):
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sock.bind((name, 0))
    return sock


def receive_payload(sock, payload, timeout=3):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not select.select([sock], [], [], max(0, deadline - time.monotonic()))[0]:
            break
        frame = sock.recv(65536)
        if len(frame) >= 14 and frame[12:14] == b"\x88\xb5" and payload in frame[14:]:
            return frame
    return None


def test_l2_groups(binary, path, env):
    config = os.path.join(path, "groups.conf")
    with open(config, "w", encoding="utf-8") as file:
        for i in range(3):
            file.write(f"[bridge node{i}]\nmode={'wifi-l2' if i == 1 else 'ethernet'}\n"
                       f"uplink=up{i}\nbridge=btest{i}\ntap=tap{i}\n")
            if i < 2:
                file.write("group=shared\n")
    process = start(binary, config, env)
    try:
        with raw_socket("guest0") as first, raw_socket("guest1") as second, \
                raw_socket("guest2") as isolated, raw_socket("peer1") as peer:
            mac0 = bytes.fromhex("020000000101")
            mac1 = bytes.fromhex("020000000102")
            payload = b"shared-broadcast"
            first.send(b"\xff" * 6 + mac0 + b"\x88\xb5" + payload)
            assert receive_payload(second, payload) is not None
            assert receive_payload(isolated, payload, 0.3) is None

            payload = b"shared-unicast"
            second.send(mac0 + mac1 + b"\x88\xb5" + payload)
            reply = receive_payload(first, payload)
            assert reply is not None and reply[:12] == mac0 + mac1
            assert receive_payload(isolated, payload, 0.3) is None

            peer_mac = bytes.fromhex(json.loads(command(
                "ip", "-j", "link", "show", "dev", "peer1"))[0]["address"].replace(":", ""))
            first.send(udp_frame(mac0, peer_mac, "10.1.1.2", "198.18.1.2", 12345, 9876))
            outgoing, _ = receive_udp(peer, "10.1.1.2", "198.18.1.2", 9876)
            up_mac = bytes.fromhex(json.loads(command(
                "ip", "-j", "link", "show", "dev", "up1"))[0]["address"].replace(":", ""))
            assert outgoing[6:12] == up_mac
    finally:
        stop(process, 3)


def offers(sock, client_mac, gateways):
    found = {}
    deadline = time.monotonic() + 5
    while len(found) < len(gateways) and time.monotonic() < deadline:
        frame, bootp, options = receive_dhcp(sock, 2)
        if bootp[28:34] == client_mac:
            gateway = socket.inet_ntoa(options[54])
            if gateway in gateways:
                found[gateway] = (socket.inet_ntoa(bootp[16:20]), frame[6:12])
    assert set(found) == set(gateways), found
    return found


def test_multiple_nat(binary, path, env):
    for i in range(2):
        command("ip", "address", "add", f"198.18.{i}.1/24", "dev", f"up{i}")
        mac = json.loads(command("ip", "-j", "link", "show", "dev", f"peer{i}"))[0]["address"]
        command("ip", "neigh", "add", f"198.18.{i}.2", "lladdr", mac,
                "nud", "permanent", "dev", f"up{i}")
    config = os.path.join(path, "nat.conf")
    with open(config, "w", encoding="utf-8") as file:
        for i in range(2):
            file.write(f"[bridge nat{i}]\nmode=nat\nuplink=up{i}\nbridge=btest{i}\n"
                       f"tap=tap{i}\n")
            file.write(f"nat-network=10.70.{i}.0/24\ngroup=shared\n")
    with open("/proc/sys/net/ipv4/ip_forward", encoding="ascii") as file:
        original_forwarding = file.read()
    process = start(binary, config, env, "--section", "nat1", "--nat-dns", "9.9.9.9")
    try:
        rules = command("nft", "list", "ruleset")
        assert "10.70.0.0/24" in rules and "10.70.1.0/24" in rules, rules
        for i in range(2):
            name = f"ba{process.pid}" + (f"x{i}" if i else "")
            info = json.loads(command("ip", "-j", "address", "show", "dev", name))[0]
            assert any(item["local"] == f"10.70.{i}.1" for item in info["addr_info"])
        for i in range(2):
            client = bytes.fromhex(f"02000000011{i + 1}")
            with raw_socket(f"guest{i}") as guest, raw_socket(f"peer{i}") as peer:
                guest.send(dhcp_request(client, 1))
                found = offers(guest, client, {"10.70.0.1", "10.70.1.1"})
                assert found["10.70.0.1"][1] != found["10.70.1.1"][1]
                gateway = f"10.70.{i}.1"
                address, gateway_mac = found[gateway]
                assert address == f"10.70.{i}.{10 + i}"
                guest.send(dhcp_request(client, 3, gateway, address))
                _, ack, opts = receive_dhcp(guest, 5)
                assert socket.inet_ntoa(opts[54]) == gateway
                assert socket.inet_ntoa(opts[6]) == ("9.9.9.9" if i else "1.1.1.1")
                assert socket.inet_ntoa(ack[16:20]) == address
                guest.send(udp_frame(client, gateway_mac, address, f"198.18.{i}.2",
                                     12345, 9876))
                translated, port = receive_udp(peer, f"198.18.{i}.1", f"198.18.{i}.2", 9876)
                peer.send(udp_frame(translated[:6], translated[6:12], f"198.18.{i}.2",
                                    f"198.18.{i}.1", 9876, port))
                returned, _ = receive_udp(guest, f"198.18.{i}.2", address, 12345)
                assert returned[:6] == client
    finally:
        stop(process, 2)
    with open("/proc/sys/net/ipv4/ip_forward", encoding="ascii") as file:
        assert file.read() == original_forwarding


def test_partial_startup(binary, path, env):
    config = os.path.join(path, "failure.conf")
    with open(config, "w", encoding="utf-8") as file:
        file.write("[bridge first]\nmode=nat\nuplink=up0\nbridge=btest0\ntap=tap0\n"
                   "nat-network=10.80.0.0/24\n"
                   "[bridge second]\nmode=nat\nuplink=missing\nbridge=btest1\ntap=tap1\n"
                   "nat-network=10.81.0.0/24\n")
    with open("/proc/sys/net/ipv4/ip_forward", encoding="ascii") as file:
        original_forwarding = file.read()
    result = subprocess.run([binary, "--config", config], env=env, text=True,
                            capture_output=True, timeout=10)
    assert result.returncode == 1 and "bridge section second: uplink interface not found" in result.stderr, result.stderr
    assert subprocess.run(["ip", "link", "show", "dev", "tap0"],
                          capture_output=True).returncode != 0
    assert "10.80.0.0/24" not in command("nft", "list", "ruleset")
    with open("/proc/sys/net/ipv4/ip_forward", encoding="ascii") as file:
        assert file.read() == original_forwarding

    config = os.path.join(path, "groups.conf")
    wrapper = ("import os,sys; sys.stdin.buffer.read(1); "
               "os.execv(sys.argv[1], sys.argv[1:])")
    process = subprocess.Popen([sys.executable, "-c", wrapper, binary, "--config", config],
                               stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, env=env)
    collision = f"bg{process.pid}x1"
    try:
        command("ip", "link", "add", collision, "type", "dummy")
        _, stderr = process.communicate(input=b"x", timeout=10)
        assert process.returncode == 1 and b"already exists" in stderr, stderr
        for name in ("tap0", "tap1", "tap2", f"bg{process.pid}x0"):
            assert subprocess.run(["ip", "link", "show", "dev", name],
                                  capture_output=True).returncode != 0, name
        command("ip", "link", "show", "dev", collision)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
        command("ip", "link", "delete", collision)


def test_nat_and_routed_group(binary, path, env):
    config = os.path.join(path, "mixed.conf")
    with open(config, "w", encoding="utf-8") as file:
        file.write("[bridge nat]\nmode=nat\nuplink=up0\nbridge=btest0\ntap=tap0\n"
                   "nat-network=10.70.0.0/24\ngroup=shared\n"
                   "[bridge routed]\nmode=routed\nuplink=up1\nbridge=btest1\ntap=tap1\n"
                   "routed-network=10.70.1.0/24\nrouted-dhcp=off\ngroup=shared\n")
    process = start(binary, config, env)
    try:
        client = bytes.fromhex("020000000155")
        gateway_mac = bytes.fromhex("024241000002")
        with raw_socket("guest0") as guest, raw_socket("peer1") as peer:
            guest.send(udp_frame(client, gateway_mac, "10.70.1.253", "198.18.1.2",
                                 11000, 11001))
            transmitted, port = receive_udp(peer, "10.70.1.253", "198.18.1.2", 11001)
            assert port == 11000
            peer.send(udp_frame(transmitted[:6], transmitted[6:12], "198.18.1.2",
                                "10.70.1.253", 11001, 11000))
            returned, _ = receive_udp(guest, "198.18.1.2", "10.70.1.253", 11000)
            assert returned[:6] == client
    finally:
        stop(process, 2)


def test_host_connectivity(binary, path, env):
    config = os.path.join(path, "host.conf")
    with open(config, "w", encoding="utf-8") as file:
        file.write("mode=wifi-l2\nuplink=up0\nbridge=btest0\ntap=tap0\n"
                   "host-connectivity=on\n")
    command("ip", "route", "add", "198.18.0.43/32", "dev", "up0", "metric", "55")
    command("ip", "route", "add", "203.0.113.0/24", "via", "198.18.0.254", "dev", "up0")
    with open("/proc/sys/net/ipv4/ip_forward", "w", encoding="ascii") as file:
        file.write("1")
    process = start(binary, config, env)
    mac = bytes.fromhex("020000000199")
    peer_mac = bytes.fromhex(json.loads(command(
        "ip", "-j", "link", "show", "dev", "peer0"))[0]["address"].replace(":", ""))
    up_mac = bytes.fromhex(json.loads(command(
        "ip", "-j", "link", "show", "dev", "up0"))[0]["address"].replace(":", ""))
    bridge_mac = bytes.fromhex(json.loads(command(
        "ip", "-j", "link", "show", "dev", "btest0"))[0]["address"].replace(":", ""))
    try:
        with raw_socket("guest0") as guest, raw_socket("peer0") as peer:
            guest.send(udp_frame(mac, peer_mac, "198.18.0.42", "198.18.0.2", 12000, 12001))
            receive_udp(peer, "198.18.0.42", "198.18.0.2", 12001)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                route = command("ip", "-j", "route", "show", "198.18.0.42/32")
                if json.loads(route):
                    break
                time.sleep(0.05)
            assert json.loads(route)[0]["dev"] == "btest0", route
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as host:
                host.bind(("198.18.0.1", 12002))
                host.settimeout(3)
                host.sendto(b"host-to-guest", ("198.18.0.42", 12003))
                deadline = time.monotonic() + 3
                request = None
                while time.monotonic() < deadline:
                    if not select.select([guest], [], [], deadline - time.monotonic())[0]:
                        break
                    frame = guest.recv(65536)
                    if (len(frame) >= 42 and frame[12:14] == b"\x08\x06" and
                            frame[20:22] == b"\x00\x01" and
                            frame[38:42] == socket.inet_aton("198.18.0.42")):
                        request = frame
                        break
                assert request is not None, "host ARP request not received"
                reply = (request[6:12] + mac + b"\x08\x06" +
                         struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) +
                         mac + socket.inet_aton("198.18.0.42") +
                         request[22:28] + request[28:32])
                guest.send(reply)
                receive_udp(guest, "198.18.0.1", "198.18.0.42", 12003)
                guest.send(udp_frame(mac, bridge_mac, "198.18.0.42", "198.18.0.1",
                                     12003, 12002))
                data, _ = host.recvfrom(1024)
                assert data == b"bridgeanything-nat-test", data

            peer.send(udp_frame(peer_mac, up_mac, "198.18.0.2", "198.18.0.42",
                                12004, 12005))
            receive_udp(guest, "198.18.0.2", "198.18.0.42", 12005)
            deadline = time.monotonic() + 0.5
            while time.monotonic() < deadline and select.select(
                    [guest], [], [], deadline - time.monotonic())[0]:
                frame = guest.recv(65536)
                assert not (len(frame) >= 42 and frame[12:14] == b"\x08\x00" and
                            frame[26:30] == socket.inet_aton("198.18.0.2") and
                            frame[30:34] == socket.inet_aton("198.18.0.42") and
                            frame[36:38] == b"\x2e\xe5"), "duplicate UDP packet"
            rules = command("nft", "list", "chain", "inet",
                            f"ba_host_{process.pid}_0", "forward")
            assert "counter packets 1" in rules, rules

            for address in ("198.18.0.43", "198.18.0.1", "198.18.0.254", "203.0.113.1"):
                guest.send(udp_frame(mac, peer_mac, address, "198.18.0.2", 12000, 12001))
            time.sleep(0.5)
            assert json.loads(command("ip", "-j", "route", "show", "198.18.0.43/32"))[0]["dev"] == "up0"
            for address in ("198.18.0.1", "198.18.0.254", "203.0.113.1"):
                assert not json.loads(command("ip", "-j", "route", "show", address + "/32"))
    finally:
        stderr = stop(process, 1)
        assert "host connectivity for 198.18.0.43" in stderr, stderr
        command("ip", "route", "delete", "198.18.0.43/32", "dev", "up0", "metric", "55")
        command("ip", "route", "delete", "203.0.113.0/24")
    assert not json.loads(command("ip", "-j", "route", "show", "198.18.0.42/32"))
    assert f"ba_host_{process.pid}_0" not in command("nft", "list", "tables")


def test_host_route_replacement(binary, path, env):
    config = os.path.join(path, "host.conf")
    process = start(binary, config, env)
    mac = bytes.fromhex("020000000199")
    peer_mac = bytes.fromhex(json.loads(command(
        "ip", "-j", "link", "show", "dev", "peer0"))[0]["address"].replace(":", ""))
    replaced = False
    try:
        with raw_socket("guest0") as guest, raw_socket("peer0") as peer:
            guest.send(udp_frame(mac, peer_mac, "198.18.0.42", "198.18.0.2", 12000, 12001))
            receive_udp(peer, "198.18.0.42", "198.18.0.2", 12001)
            command("ip", "route", "replace", "198.18.0.42/32",
                    "dev", "btest0", "proto", "static")
            replaced = True
    finally:
        stderr = stop(process, 1)
        if replaced:
            assert "retaining nftables table" in stderr, stderr
            route = json.loads(command("ip", "-j", "route", "show", "198.18.0.42/32"))
            assert route and route[0]["protocol"] == "static", route
            command("ip", "route", "delete", "198.18.0.42/32", "dev", "btest0",
                    "proto", "static")
            command("nft", "delete", "table", "inet", f"ba_host_{process.pid}_0")


def test_host_expiry(binary, clock, path, env):
    config = os.path.join(path, "host.conf")
    fast_env = dict(env, LD_PRELOAD=clock)
    fast_env["ASAN_OPTIONS"] = ":".join(filter(
        None, (env.get("ASAN_OPTIONS"), "verify_asan_link_order=0")))
    process = start(binary, config, fast_env)
    mac = bytes.fromhex("020000000199")
    peer_mac = bytes.fromhex(json.loads(command(
        "ip", "-j", "link", "show", "dev", "peer0"))[0]["address"].replace(":", ""))
    trigger = peer_mac + mac + b"\x88\xb5" + b"tick"
    try:
        with raw_socket("guest0") as guest, raw_socket("peer0") as peer:
            guest.send(udp_frame(mac, peer_mac, "198.18.0.42", "198.18.0.2", 12000, 12001))
            receive_udp(peer, "198.18.0.42", "198.18.0.2", 12001)
            assert json.loads(command("ip", "-j", "route", "show", "198.18.0.42/32"))
            time.sleep(4.6)
            guest.send(trigger)
            deadline = time.monotonic() + 3
            probe = None
            while time.monotonic() < deadline:
                if not select.select([guest], [], [], deadline - time.monotonic())[0]:
                    break
                frame = guest.recv(65536)
                if (len(frame) >= 42 and frame[12:14] == b"\x08\x06" and
                        frame[20:22] == b"\x00\x01" and frame[28:32] == b"\0" * 4 and
                        frame[38:42] == socket.inet_aton("198.18.0.42")):
                    probe = frame
                    break
            assert probe is not None, "guest keepalive probe not received"
            reply = (probe[6:12] + mac + b"\x08\x06" +
                     struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) +
                     mac + socket.inet_aton("198.18.0.42") + probe[6:12] + b"\0" * 4)
            guest.send(reply)
            time.sleep(2.5)
            guest.send(trigger)
            time.sleep(0.05)
            assert json.loads(command("ip", "-j", "route", "show", "198.18.0.42/32")), \
                "responsive guest route expired"
            time.sleep(6.5)
            guest.send(trigger)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                if not json.loads(command("ip", "-j", "route", "show", "198.18.0.42/32")):
                    break
                time.sleep(0.05)
            else:
                raise AssertionError("unresponsive guest route did not expire")
            guest.send(udp_frame(mac, peer_mac, "198.18.0.42", "198.18.0.2", 12000, 12001))
            receive_udp(peer, "198.18.0.42", "198.18.0.2", 12001)
            assert json.loads(command("ip", "-j", "route", "show", "198.18.0.42/32")), \
                "returning guest route was not restored"
            bridge_mac = bytes.fromhex(json.loads(command(
                "ip", "-j", "link", "show", "dev", "btest0"))[0]["address"].replace(":", ""))
            time.sleep(3)
            guest.send(udp_frame(mac, bridge_mac, "198.18.0.42", "198.18.0.1", 12003, 12002))
            time.sleep(3.5)
            guest.send(trigger)
            time.sleep(0.1)
            assert json.loads(command("ip", "-j", "route", "show", "198.18.0.42/32")), \
                "host-only guest traffic did not refresh its route"
    finally:
        stop(process, 1)


def wait_until(predicate, message):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError(message)


def link_index(name):
    result = subprocess.run(["ip", "-j", "link", "show", "dev", name],
                            text=True, capture_output=True)
    return json.loads(result.stdout)[0]["ifindex"] if result.returncode == 0 else None


def process_exited(pid):
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii") as file:
            return file.read().split(") ", 1)[1][0] == "Z"
    except FileNotFoundError:
        return True


def test_restart(binary, path, env, background):
    config = os.path.join(path, "restart.conf")
    with open(config, "w", encoding="utf-8") as file:
        file.write("[bridge first]\nmode=nat\nuplink=up0\nbridge=btest0\ntap=tap0\n"
                   "nat-network=10.91.0.0/24\ngroup=shared\n"
                   "[bridge second]\nmode=nat\nuplink=up1\nbridge=btest1\ntap=tap1\n"
                   "nat-network=10.91.1.0/24\ngroup=shared\n")
    overrides = ("--section", "first", "--nat-dns", "9.9.9.9")
    process = None
    if background:
        read_fd, write_fd = os.pipe()
        try:
            result = subprocess.run([binary, "--daemon", "--config", "restart.conf",
                                     *overrides], cwd=path, env=env, text=True,
                                    capture_output=True, pass_fds=(write_fd,),
                                    preexec_fn=lambda: os.close(0), timeout=10)
        finally:
            os.close(write_fd)
        try:
            assert result.returncode == 0, result.stderr
            assert result.stdout.startswith("bridgeanything daemon started: pid="), result.stdout
            pid = int(result.stdout.strip().split("=")[1])
            assert select.select([read_fd], [], [], 1)[0], "inherited pipe not closed"
            assert os.read(read_fd, 1) == b""
        finally:
            os.close(read_fd)
    else:
        process = start(binary, config, env, *overrides)
        pid = process.pid
    try:
        if background:
            assert os.getsid(pid) != pid
            assert os.readlink(f"/proc/{pid}/cwd") == "/"
            for fd in range(3):
                assert os.readlink(f"/proc/{pid}/fd/{fd}") == "/dev/null"
        original_index = link_index("tap0")
        assert original_index is not None
        assert link_index(f"bg{pid}x0") is not None
        with open(config, "w", encoding="utf-8") as file:
            file.write("unknown=invalid\n")
        os.kill(pid, signal.SIGUSR1)
        time.sleep(0.3)
        assert not process_exited(pid), "invalid reload stopped the daemon"
        assert link_index("tap0") == original_index, "invalid reload recreated the bridge"
        with raw_socket("guest0") as guest:
            guest.send(dhcp_request(bytes.fromhex("020000000177"), 1))
            _, bootp, opts = receive_dhcp(guest, 2)
            assert socket.inet_ntoa(bootp[16:20]) == "10.91.0.10"
            assert socket.inet_ntoa(opts[6]) == "9.9.9.9"

        with open(config, "w", encoding="utf-8") as file:
            file.write("[bridge first]\nmode=nat\nuplink=up0\nbridge=btest0\ntap=tap0\n"
                       "nat-network=10.92.0.0/24\nnat-dns=1.1.1.1\n")
        os.kill(pid, signal.SIGUSR1)
        wait_until(lambda: link_index("tap0") not in (None, original_index),
                   "SIGUSR1 did not restart the bridge")
        wait_until(lambda: "10.92.0.0/24" in command("nft", "list", "ruleset"),
                   "new network was not configured")
        assert link_index("tap1") is None, "removed section's TAP survived"
        assert link_index(f"bg{pid}x0") is None, "removed group port survived"
        assert link_index(f"bg{pid}x1") is None, "removed group port survived"
        assert f"ba_nat_{pid}_1" not in command("nft", "list", "tables")
        with raw_socket("guest0") as guest:
            guest.send(dhcp_request(bytes.fromhex("020000000178"), 1))
            _, bootp, opts = receive_dhcp(guest, 2)
            assert socket.inet_ntoa(bootp[16:20]) == "10.92.0.10"
            assert socket.inet_ntoa(opts[6]) == "9.9.9.9", "CLI override was lost"

        previous_index = link_index("tap0")
        os.kill(pid, signal.SIGUSR1)
        wait_until(lambda: link_index("tap0") not in (None, previous_index),
                   "second SIGUSR1 did not restart the bridge")
        if not background:
            with open(config, "a", encoding="utf-8") as file:
                file.write("[bridge broken]\nmode=wifi-l2\nuplink=missing\n"
                           "bridge=btest1\ntap=tap1\n")
            os.kill(pid, signal.SIGUSR1)
            _, stderr = process.communicate(timeout=10)
            assert process.returncode == 1, stderr
            assert "configuration reload rejected" in stderr, stderr
            assert "bridge section broken: uplink interface not found" in stderr, stderr
    finally:
        if process is not None:
            if process.poll() is None:
                stop(process, 2)
        elif not process_exited(pid):
            os.kill(pid, signal.SIGTERM)
            try:
                wait_until(lambda: process_exited(pid), "background daemon did not stop")
            except AssertionError:
                os.kill(pid, signal.SIGKILL)
                raise
    assert link_index("tap0") is None
    assert link_index("tap1") is None
    tables = command("nft", "list", "tables")
    assert f"ba_nat_{pid}" not in tables and f"ba_fwd_{pid}" not in tables, tables


def test_cli_restart(binary, env):
    process = start(binary, None, env, "--mode", "wifi-l2", "--uplink", "up0",
                    "--tap", "directtap")
    try:
        original_index = link_index("directtap")
        process.send_signal(signal.SIGUSR1)
        wait_until(lambda: link_index("directtap") not in (None, original_index),
                   "CLI-only restart did not recreate the TAP")
    finally:
        stop(process, 0)
    assert link_index("directtap") is None


def child(binary, clock):
    make_topology(3)
    with tempfile.TemporaryDirectory() as path:
        env = dict(os.environ, PATH=path)
        test_l2_groups(binary, path, env)
        test_multiple_nat(binary, path, env)
        test_nat_and_routed_group(binary, path, env)
        test_partial_startup(binary, path, env)
        test_host_connectivity(binary, path, env)
        test_host_route_replacement(binary, path, env)
        test_host_expiry(binary, clock, path, env)
        test_restart(binary, path, env, False)
        test_restart(binary, path, env, True)
        test_cli_restart(binary, env)


if __name__ == "__main__":
    if sys.argv[1] == "--child":
        child(sys.argv[2], sys.argv[3])
    else:
        unshare, binary, clock = sys.argv[1:]
        if not all(shutil.which(name) for name in ("ip", "nft")) or not os.access(
                "/dev/net/tun", os.R_OK | os.W_OK):
            print("SKIP: ip, nft, and /dev/net/tun are required")
            sys.exit(77)
        if subprocess.run([unshare, "-Urn", "true"], capture_output=True).returncode:
            print("SKIP: unprivileged user/network namespaces are unavailable")
            sys.exit(77)
        sys.exit(subprocess.call([unshare, "-Urn", sys.executable, __file__,
                                  "--child", os.path.abspath(binary), os.path.abspath(clock)]))
