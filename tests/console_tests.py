import copy
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import pty
import select
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "bridgeanything-console.py"
spec = importlib.util.spec_from_file_location("bridgeanything_console", SCRIPT)
console = importlib.util.module_from_spec(spec)
spec.loader.exec_module(console)


def initial():
    return {"version": 1, "revision": 0, "routing": False,
            **{name: [] for name, _ in console.COLLECTIONS.values()}}


class FakeClient:
    def __init__(self):
        self.state = initial()
        self.writes = []
        self.failure = None

    def request(self, state=None, revision=None):
        if state is None:
            return copy.deepcopy(self.state)
        if self.failure:
            raise console.ConsoleError(self.failure)
        self.writes.append((copy.deepcopy(state), revision))
        self.state = copy.deepcopy(state)
        self.state["revision"] += 1
        return copy.deepcopy(self.state)


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, status, body):
        contents = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(contents)))
        self.end_headers()
        self.wfile.write(contents)

    def do_GET(self):
        self.send_json(200, self.server.state)

    def do_PUT(self):
        if self.headers["If-Match"] != f'"{self.server.state["revision"]}"':
            self.send_json(412, {"error": "configuration revision conflict"})
            return
        self.server.last_headers = dict(self.headers)
        state = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        state["revision"] = self.server.state["revision"] + 1
        self.server.state = state
        self.send_json(200, state)


class UnixServer(socketserver.UnixStreamServer):
    def __init__(self, path):
        super().__init__(path, Handler)
        self.state = initial()
        self.last_headers = {}


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.client = FakeClient()
        self.output = io.StringIO()
        self.shell = console.Console(self.client, stdout=self.output)

    def commands(self, *lines):
        for line in lines:
            self.shell.onecmd(line)

    def test_candidate_commit_and_resource_removal(self):
        self.commands("configure terminal", "bridge sw0 stp off", "tap vm0 owner 1000",
                      "port vm0 bridge sw0 pvid 10 tagged 20,30",
                      "vlan v10 bridge sw0 id 10 address 10.10.0.1/24",
                      "vlan v20 bridge sw0 id 20 address 10.20.0.1/24",
                      "routing on", "policy v10 to v20",
                      "route 203.0.113.0/24 interface v20 gateway 10.20.0.2")
        self.assertEqual(self.client.state, initial())
        self.commands("show diff", "commit")
        self.assertEqual(self.client.writes[0][1], 0)
        self.assertEqual(self.client.state["ports"][0]["tagged_vlans"], [20, 30])
        self.assertIn("Committed revision 1", self.output.getvalue())
        self.commands("no route 203.0.113.0/24", "no policy v10 to v20", "no vlan v10",
                      "no vlan v20", "no port vm0", "no tap vm0", "no bridge sw0", "routing off", "commit")
        expected = initial()
        expected["revision"] = 2
        self.assertEqual(self.client.state, expected)

    def test_invalid_input_does_not_mutate_or_repeat(self):
        self.commands("configure terminal", "tap vm0")
        before = copy.deepcopy(self.shell.candidate)
        self.commands("", "port vm0 bridge sw0 pvid invalid", "vlan v0 bridge sw0 id 4095",
                      "routing invalid", "tap vm1 owner -1", "bridge sw0 stp on stp off",
                      "port vm0 bridge sw0 tagged 10,,20")
        self.assertEqual(self.shell.candidate, before)
        self.assertFalse(self.shell.onecmd("exit"))
        self.assertIsNotNone(self.shell.candidate)
        self.commands("abort")
        self.assertIsNone(self.shell.candidate)
        self.assertEqual(self.client.state, initial())

    def test_failure_and_concurrent_updates_preserve_candidate(self):
        self.commands("configure terminal", "bridge sw0")
        before = copy.deepcopy(self.shell.candidate)
        self.client.failure = "API 412: configuration revision conflict"
        self.commands("commit")
        self.assertEqual(self.shell.candidate, before)
        self.assertEqual(self.shell.base["revision"], 0)
        self.assertIn("revision conflict", self.output.getvalue())
        self.client.state["revision"] = 7
        self.commands("show running")
        self.assertEqual(self.shell.base["revision"], 0)
        self.commands("abort", "configure terminal")
        self.assertEqual(self.shell.base["revision"], 7)

    def test_api_roundtrip_and_conflict(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "api.sock")
            with UnixServer(path) as server:
                worker = threading.Thread(target=server.serve_forever)
                worker.start()
                try:
                    client = console.ApiClient(path)
                    state = client.request()
                    state["bridges"] = [{"name": "sw0", "stp": False}]
                    self.assertEqual(client.request(state, 0)["revision"], 1)
                    self.assertEqual(server.last_headers["If-Match"], '"0"')
                    self.assertEqual(server.last_headers["Content-Type"], "application/json")
                    with self.assertRaisesRegex(console.ConsoleError, "candidate retained"):
                        client.request(state, 0)
                finally:
                    server.shutdown()
                    worker.join()

    def test_terminal_editing_completion_and_persistent_history(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "api.sock")
            history = Path(directory) / "history"
            with UnixServer(path) as server:
                worker = threading.Thread(target=server.serve_forever)
                worker.start()
                try:
                    for session in range(2):
                        master, slave = pty.openpty()
                        process = subprocess.Popen(
                            [sys.executable, str(SCRIPT), "--socket", path, "--history-file", str(history)],
                            stdin=slave, stdout=slave, stderr=slave, env=dict(os.environ, TERM="xterm"))
                        os.close(slave)
                        try:
                            self.read_prompt(master)
                            if session == 0:
                                os.write(master, b"show statx\x7fe\r")
                            else:
                                os.write(master, b"\x12show state\r")
                            output = self.read_prompt(master)
                            self.assertIn(b'"version": 1', output)
                            self.assertNotIn(b"Unknown command", output)
                            os.write(master, b"\x1b[A\r")
                            self.assertIn(b'"version": 1', self.read_prompt(master))
                            os.write(master, b"show cand\t\r")
                            self.assertIn(b"Enter configure terminal first", self.read_prompt(master))
                            os.write(master, b"configure terminal\r")
                            self.read_prompt(master)
                            os.write(master, b"tap vm-test\r")
                            self.read_prompt(master)
                            os.write(master, b"no tap vm-t\t\r")
                            self.assertIn(b"Removed candidate tap", self.read_prompt(master))
                            os.write(master, b"abort\r")
                            self.read_prompt(master)
                            os.write(master, b"exit\r")
                            self.assertEqual(process.wait(timeout=5), 0)
                        finally:
                            if process.poll() is None:
                                process.kill()
                                process.wait()
                            os.close(master)
                    self.assertIn("show state", history.read_text())
                    self.assertEqual(history.stat().st_mode & 0o777, 0o600)
                finally:
                    server.shutdown()
                    worker.join()

    def read_prompt(self, fd):
        output = b""
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
                output += os.read(fd, 65536)
                if output.endswith((b"bridgeanything# ", b"bridgeanything(config)# ")):
                    return output
        self.fail(f"console prompt timed out: {output!r}")


if __name__ == "__main__":
    unittest.main()
