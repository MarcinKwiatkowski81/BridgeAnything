import http.client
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
from nat_namespace import command, receive_udp, udp_frame
from multi_bridge import raw_socket, receive_payload


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=5)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def api(path, method="GET", endpoint="/v1/state", body=None, revision=None):
    connection = UnixConnection(path)
    headers = {"Content-Type": "application/json"}
    if revision is not None:
        headers["If-Match"] = f'"{revision}"'
    try:
        connection.request(method, endpoint, None if body is None else json.dumps(body), headers)
        response = connection.getresponse()
        return response.status, json.loads(response.read()), response.getheader("ETag")
    finally:
        connection.close()


def raw_api(path, headers, body=b""):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect(path)
        sock.sendall(headers + b"\r\n\r\n" + body)
        response = http.client.HTTPResponse(sock)
        response.begin()
        response.read()
        return response.status


def wait_until(predicate):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.03)
    raise AssertionError("condition timed out")


def link(name):
    return json.loads(command("ip", "-j", "-d", "link", "show", "dev", name))[0]


def mac(name):
    return bytes.fromhex(link(name)["address"].replace(":", ""))


def start(binary, config, path):
    process = subprocess.Popen([binary, "--managed-config", config, "--api-socket", path],
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        def ready():
            if process.poll() is not None:
                raise AssertionError(process.stderr.read())
            if not os.path.exists(path):
                return False
            try:
                return api(path)[0] == 200
            except (OSError, http.client.HTTPException):
                return False
        wait_until(ready)
        return process
    except BaseException:
        if process.poll() is None:
            process.kill()
        process.communicate()
        raise


def stop(process, path):
    process.terminate()
    try:
        _, stderr = process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate()
        raise
    assert process.returncode == 0, stderr
    assert "cleanup failed" not in stderr, stderr
    assert not os.path.exists(path)
    assert "ba_switch_" not in command("nft", "list", "tables")


def mutate(path, method, collection, body):
    status, state, _ = api(path)
    assert status == 200
    result, state, etag = api(path, method, "/v1/" + collection, body, state["revision"])
    assert result == 200, (result, state)
    assert etag == f'"{state["revision"]}"'
    return state


def expect_no_udp(sock, source, destination):
    deadline = time.monotonic() + 0.25
    while time.monotonic() < deadline:
        if not select.select([sock], [], [], max(0, deadline - time.monotonic()))[0]:
            return
        frame = sock.recv(65536)
        if (len(frame) >= 42 and frame[12:14] == b"\x08\x00" and frame[23] == 17 and
                socket.inet_ntoa(frame[26:30]) == source and
                socket.inet_ntoa(frame[30:34]) == destination):
            raise AssertionError("unexpected routed UDP packet")


def receive_tagged(sock, payload):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if not select.select([sock], [], [], max(0, deadline - time.monotonic()))[0]:
            break
        frame, ancillary, _, _ = sock.recvmsg(65536, 128)
        if payload not in frame:
            continue
        for level, kind, data in ancillary:
            if level == 263 and kind == 8:
                status, _, _, _, _, tci, tpid = struct.unpack("=IIIHHHH", data[:20])
                if status & (1 << 4):
                    frame = frame[:12] + struct.pack("!HH", tpid if status & (1 << 6) else 0x8100,
                                                    tci) + frame[12:]
        return frame
    raise AssertionError("tagged payload not received")


def run(binary):
    for i in range(4):
        command("ip", "link", "add", f"g{i}", "type", "veth", "peer", "name", f"p{i}")
        command("ip", "link", "set", f"g{i}", "up")
        command("ip", "link", "set", f"p{i}", "up")
    command("ip", "link", "set", "lo", "up")
    with tempfile.TemporaryDirectory() as directory:
        config, path = os.path.join(directory, "switch.yaml"), os.path.join(directory, "api.sock")
        initial = {
            "version": 1, "routing": True, "bridges": [{"name": "sw0", "stp": False}],
            "taps": [{"name": "mtap0"}],
            "ports": [{"interface": f"p{i}", "bridge": "sw0", "pvid": 20 if i == 1 else 10}
                      for i in range(3)] +
                     [{"interface": "p3", "bridge": "sw0", "tagged_vlans": [10, 20]}],
            "vlans": [{"name": "v10", "bridge": "sw0", "id": 10, "address": "10.10.0.1/24"},
                      {"name": "v20", "bridge": "sw0", "id": 20, "address": "10.20.0.1/24"}],
        }
        with open(config, "w", encoding="utf-8") as file:
            json.dump(initial, file)
        original_forwarding = open("/proc/sys/net/ipv4/ip_forward", encoding="ascii").read()
        process = start(binary, config, path)
        try:
            assert os.stat(path).st_mode & 0o777 == 0o600
            assert link("sw0")["linkinfo"]["info_data"]["vlan_filtering"] == 1
            assert link("sw0")["linkinfo"]["info_data"]["vlan_default_pvid"] == 0
            assert link("v10")["linkinfo"]["info_data"]["id"] == 10
            assert link("p0")["master"] == "sw0"
            assert link("mtap0")["linkinfo"]["info_kind"] == "tun"
            command("ip", "neigh", "add", "10.20.0.2", "lladdr", link("g1")["address"], "dev", "v20")
            command("ip", "neigh", "add", "10.10.0.2", "lladdr", link("g0")["address"], "dev", "v10")
            with raw_socket("g0") as first, raw_socket("g1") as second, \
                    raw_socket("g2") as same_vlan, raw_socket("g3") as trunk:
                trunk.setsockopt(263, 8, 1)  # PACKET_AUXDATA retains hardware-stripped VLAN tags.
                payload = b"managed-vlan-ten"
                first.send(b"\xff" * 6 + mac("g0") + b"\x88\xb5" + payload)
                assert receive_payload(same_vlan, payload) is not None
                assert receive_payload(second, payload, 0.2) is None
                tagged = receive_tagged(trunk, payload)
                assert tagged[12:18] == b"\x81\x00\x00\x0a\x88\xb5", tagged.hex()
                payload = b"managed-vlan-twenty"
                trunk.send(b"\xff" * 6 + mac("g3") + b"\x81\x00\x00\x14\x88\xb5" + payload)
                assert receive_payload(second, payload) is not None
                assert receive_payload(first, payload, 0.2) is None
                payload = b"trunk-untagged-rejected"
                trunk.send(b"\xff" * 6 + mac("g3") + b"\x88\xb5" + payload)
                assert receive_payload(first, payload, 0.2) is None
                first.send(udp_frame(mac("g0"), mac("v10"), "10.10.0.2", "10.20.0.2", 12345, 9876))
                expect_no_udp(second, "10.10.0.2", "10.20.0.2")
                mutate(path, "POST", "policies", {"from": "v10", "to": "v20"})
                first.send(udp_frame(mac("g0"), mac("v10"), "10.10.0.2", "10.20.0.2", 12345, 9876))
                frame, _ = receive_udp(second, "10.10.0.2", "10.20.0.2", 9876)
                assert frame[22] == 63, frame.hex()
                second.send(udp_frame(mac("g1"), mac("v20"), "10.20.0.2", "10.10.0.2", 12345, 9876))
                expect_no_udp(first, "10.20.0.2", "10.10.0.2")
                mutate(path, "POST", "policies", {"from": "v20", "to": "v10"})
                second.send(udp_frame(mac("g1"), mac("v20"), "10.20.0.2", "10.10.0.2", 12345, 9876))
                receive_udp(first, "10.20.0.2", "10.10.0.2", 9876)
                mutate(path, "POST", "routes", {"destination": "203.0.113.0/24",
                       "interface": "v20", "gateway": "10.20.0.2"})
                first.send(udp_frame(mac("g0"), mac("v10"), "10.10.0.2", "203.0.113.9", 12345, 9876))
                receive_udp(second, "10.10.0.2", "203.0.113.9", 9876)

            before = api(path)[1]
            assert api(path, endpoint="/v1/missing")[0] == 404
            common = (f"POST /v1/taps HTTP/1.1\r\nContent-Type: application/json\r\n"
                      f'If-Match: "{before["revision"]}"').encode()
            assert raw_api(path, common + b"\r\nContent-Length: 262145") == 413
            assert raw_api(path, common + b"\r\nX-Large: " + b"x" * 8192) == 431
            assert raw_api(path, common) == 411
            duplicate = b'{"name":"first","name":"second"}'
            assert raw_api(path, common + f"\r\nContent-Length: {len(duplicate)}".encode(), duplicate) == 400
            # A partial body does not block another client's GET, and is completed correctly.
            body = json.dumps(before).encode()
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as slow:
                slow.settimeout(5)
                slow.connect(path)
                slow.sendall((f"PUT /v1/state HTTP/1.1\r\nContent-Type: application/json\r\n"
                              f'If-Match: "{before["revision"]}"\r\nContent-Length: {len(body)}'
                              "\r\n\r\n").encode() + body[:10])
                assert api(path)[1] == before
                slow.sendall(body[10:])
                response = http.client.HTTPResponse(slow)
                response.begin()
                assert response.status == 200
                before = json.loads(response.read())
            assert api(path, "PUT", body=before, revision=0)[0] == 412
            assert api(path, "PUT", body=before)[0] == 428
            invalid = dict(before, unknown=True)
            assert api(path, "PUT", body=invalid, revision=before["revision"])[0] == 400
            # A failed kernel operation after creating another bridge must undo that bridge.
            invalid = json.loads(json.dumps(before))
            invalid["bridges"].append({"name": "rolledback", "stp": False})
            invalid["ports"].append({"interface": "missing0", "bridge": "rolledback", "pvid": 10})
            assert api(path, "PUT", body=invalid, revision=before["revision"])[0] == 409
            assert api(path)[1] == before
            assert subprocess.run(["ip", "link", "show", "dev", "rolledback"], capture_output=True).returncode != 0
            # Existing interfaces are neither adopted nor deleted.
            command("ip", "link", "add", "collision", "type", "dummy")
            assert api(path, "POST", "/v1/taps", {"name": "collision"}, before["revision"])[0] == 409
            assert link("collision")["linkinfo"]["info_kind"] == "dummy"
            command("ip", "link", "add", "externalbr", "type", "bridge")
            command("ip", "link", "add", "busyport", "type", "dummy")
            command("ip", "link", "set", "busyport", "master", "externalbr")
            assert api(path, "POST", "/v1/ports",
                       {"interface": "busyport", "bridge": "sw0", "pvid": 10},
                       before["revision"])[0] == 409
            assert link("busyport")["master"] == "externalbr"
            mutate(path, "POST", "bridges", {"name": "extra0", "stp": False})
            mutate(path, "DELETE", "bridges", {"name": "extra0"})
            mutate(path, "POST", "taps", {"name": "mtap1"})
            command("ip", "link", "set", "mtap1", "address", "02:00:00:00:00:01")
            gateway_mac = mac("v10")
            bridge_mac = mac("sw0")
            mutate(path, "POST", "ports", {"interface": "mtap1", "bridge": "sw0", "pvid": 10})
            assert mac("sw0") == bridge_mac and mac("v10") == gateway_mac
            mutate(path, "DELETE", "ports", {"interface": "mtap1"})
            assert mac("sw0") == bridge_mac and mac("v10") == gateway_mac
            mutate(path, "DELETE", "taps", {"name": "mtap1"})
            before = api(path)[1]
            command("ip", "link", "add", "rogue", "type", "dummy")
            command("ip", "link", "set", "rogue", "master", "sw0")
            empty = {"version": 1, "taps": before["taps"]}
            assert api(path, "PUT", body=empty, revision=before["revision"])[0] == 409
            assert api(path)[1] == before
            assert link("rogue")["master"] == "sw0"
            command("ip", "link", "set", "rogue", "nomaster")
            # Persistence failure must preserve both running and previously stored state.
            backup = config + ".backup"
            os.rename(config, backup)
            os.mkdir(config)
            try:
                assert api(path, "POST", "/v1/taps", {"name": "persistfail"}, before["revision"])[0] == 500
                assert api(path)[1] == before
                assert subprocess.run(["ip", "link", "show", "dev", "persistfail"],
                                      capture_output=True).returncode != 0
            finally:
                os.rmdir(config)
                os.rename(backup, config)
            # Reload is incremental and preserves unaffected interface identities.
            bridge_index = link("sw0")["ifindex"]
            new_config = dict(before, taps=before["taps"] + [{"name": "reloadtap"}])
            with open(config, "w", encoding="utf-8") as file:
                json.dump(new_config, file)
            process.send_signal(signal.SIGUSR1)
            wait_until(lambda: api(path)[1]["revision"] == before["revision"] + 1)
            assert link("sw0")["ifindex"] == bridge_index
            with open(config, "w", encoding="utf-8") as file:
                file.write("version: 1\nunknown: bad\n")
            process.send_signal(signal.SIGUSR1)
            time.sleep(0.15)
            assert api(path)[1]["revision"] == before["revision"] + 1
            # Save the running state through the API after rejecting the edited file.
            persisted = mutate(path, "DELETE", "taps", {"name": "reloadtap"})
            assert os.stat(config).st_mode & 0o777 == 0o600
        finally:
            stop(process, path)
        for name in ("sw0", "mtap0", "v10", "v20"):
            assert subprocess.run(["ip", "link", "show", "dev", name], capture_output=True).returncode != 0
        for i in range(4):
            assert "master" not in link(f"p{i}")
        assert open("/proc/sys/net/ipv4/ip_forward", encoding="ascii").read() == original_forwarding
        process = start(binary, config, path)
        try:
            assert api(path)[1] == persisted
        finally:
            stop(process, path)
        launched = subprocess.run([binary, "--daemon", "--managed-config", config, "--api-socket", path],
                                  capture_output=True, text=True, timeout=5)
        assert launched.returncode == 0, launched.stderr
        pid = int(launched.stdout.strip().rsplit("pid=", 1)[1])
        try:
            assert api(path)[1] == persisted
            with open(config, "w", encoding="utf-8") as file:
                json.dump(dict(persisted, taps=persisted["taps"] + [{"name": "daemonreload"}]), file)
            os.kill(pid, signal.SIGUSR1)
            wait_until(lambda: api(path)[1]["revision"] == persisted["revision"] + 1)
            assert link("daemonreload")["linkinfo"]["info_kind"] == "tun"
        finally:
            os.kill(pid, signal.SIGTERM)
            wait_until(lambda: not os.path.exists(path))
            wait_until(lambda: "ba_switch_" not in command("nft", "list", "tables"))


def run_console(binary, script):
    with tempfile.TemporaryDirectory() as directory:
        config, path = os.path.join(directory, "switch.yaml"), os.path.join(directory, "api.sock")
        history = os.path.join(directory, "history")
        with open(config, "w", encoding="utf-8") as file:
            json.dump({"version": 1}, file)
        process = start(binary, config, path)
        try:
            result = subprocess.run(
                [sys.executable, script, "--socket", path, "--history-file", history],
                input=("configure terminal\nbridge swcli stp off\ntap vmcli\n"
                       "port vmcli bridge swcli pvid 10\n"
                       "vlan vcli bridge swcli id 10 address 10.77.0.1/24\n"
                       "show diff\ncommit\nshow running\nexit\nexit\n"),
                capture_output=True, text=True, timeout=10)
            assert result.returncode == 0, result.stdout + result.stderr
            assert "Committed revision 1 (YAML saved)." in result.stdout
            assert link("vmcli")["master"] == "swcli"
            assert link("vcli")["linkinfo"]["info_data"]["id"] == 10
            assert api(path)[1]["revision"] == 1
            result = subprocess.run(
                [sys.executable, script, "--socket", path, "--history-file", history],
                input=("configure terminal\nno vlan vcli\nno port vmcli\nno tap vmcli\n"
                       "no bridge swcli\ncommit\nexit\nexit\n"),
                capture_output=True, text=True, timeout=10)
            assert result.returncode == 0, result.stdout + result.stderr
            assert api(path)[1]["bridges"] == []
            assert subprocess.run(["ip", "link", "show", "dev", "swcli"], capture_output=True).returncode != 0
        finally:
            stop(process, path)


if __name__ == "__main__":
    if sys.argv[1] != "--inside":
        unshare, binary, *extra = sys.argv[1:]
        if not all(shutil.which(name) for name in ("ip", "nft")) or not os.path.exists("/dev/net/tun"):
            sys.exit(77)
        probe = subprocess.run([unshare, "-Urn", "true"], capture_output=True)
        if probe.returncode:
            sys.exit(77)
        sys.exit(subprocess.call([unshare, "-Urn", sys.executable, __file__, "--inside", binary, *extra]))
    if len(sys.argv) > 3:
        run_console(sys.argv[2], sys.argv[3])
    else:
        run(sys.argv[2])
