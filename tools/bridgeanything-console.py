#!/usr/bin/env python3
"""Interactive console for the BridgeAnything managed-switch API."""

from __future__ import annotations

import argparse
import cmd
import copy
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import readline
import shlex
import socket
import stat
import sys
import tempfile
from typing import Any

JsonObject = dict[str, Any]
COLLECTIONS = {
    "bridge": ("bridges", ("name",)),
    "tap": ("taps", ("name",)),
    "port": ("ports", ("interface",)),
    "vlan": ("vlans", ("name",)),
    "route": ("routes", ("destination",)),
    "policy": ("policies", ("from", "to")),
}


class ConsoleError(Exception):
    pass


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class ApiClient:
    def __init__(self, path: str, timeout: float = 30):
        self.path = path
        self.timeout = timeout

    def request(self, state: JsonObject | None = None, revision: int | None = None) -> JsonObject:
        connection = UnixConnection(self.path, self.timeout)
        headers = {"Content-Type": "application/json"}
        if revision is not None:
            headers["If-Match"] = f'"{revision}"'
        body = None if state is None else json.dumps(state)
        try:
            connection.request("GET" if state is None else "PUT", "/v1/state", body, headers)
            response = connection.getresponse()
            data = response.read(262145)
            if len(data) > 262144:
                raise ConsoleError("API response exceeds 256 KiB")
            try:
                result = json.loads(data)
            except (ValueError, UnicodeError) as error:
                raise ConsoleError("API returned invalid JSON") from error
            if response.status != 200:
                message = str(result.get("error", response.reason) if isinstance(result, dict) else response.reason)
                if response.status == 412:
                    message += "; candidate retained. Abort and configure terminal again to refresh."
                raise ConsoleError(f"API {response.status}: {message}")
            if (not isinstance(result, dict) or type(result.get("revision")) is not int or
                    not all(isinstance(result.get(name), list) for name, _ in COLLECTIONS.values())):
                raise ConsoleError("API returned an invalid state document")
            return result
        except (OSError, http.client.HTTPException) as error:
            suffix = (" Commit outcome is unknown; use show running before retrying."
                      if state is not None else "")
            raise ConsoleError(f"Cannot reach API socket {self.path}: {error}.{suffix}") from error
        finally:
            connection.close()


def integer(value: str, minimum: int, maximum: int) -> int:
    try:
        result = int(value, 10)
    except ValueError as error:
        raise ConsoleError(f"Expected an integer: {value}") from error
    if not minimum <= result <= maximum:
        raise ConsoleError(f"Value must be between {minimum} and {maximum}: {value}")
    return result


def boolean(value: str) -> bool:
    if value not in ("on", "off"):
        raise ConsoleError("Expected on or off")
    return value == "on"


def options(tokens: list[str], allowed: set[str]) -> dict[str, str]:
    if len(tokens) % 2:
        raise ConsoleError("Options require keyword/value pairs")
    result: dict[str, str] = {}
    for key, value in zip(tokens[::2], tokens[1::2]):
        if key not in allowed or key in result:
            raise ConsoleError(f"Unknown or duplicate option: {key}")
        result[key] = value
    return result


class Console(cmd.Cmd):
    intro = "BridgeAnything console. Tab completes; ? shows help. Changes require commit."
    prompt = "bridgeanything# "

    def __init__(self, client: ApiClient, **kwargs: Any):
        super().__init__(**kwargs)
        self.client = client
        self.running = client.request()
        self.base: JsonObject | None = None
        self.candidate: JsonObject | None = None
        self.failed = False
        self.identchars += "-"

    def emptyline(self) -> None:
        pass

    def onecmd(self, line: str) -> bool:
        try:
            return bool(super().onecmd(line))
        except (ConsoleError, ValueError) as error:
            self.failed = True
            self.stdout.write(f"% {error}\n")
            return False

    def default(self, line: str) -> None:
        self.failed = True
        self.stdout.write(f"% Unknown command: {line}. Use ? for help.\n")

    def require_config(self) -> JsonObject:
        if self.candidate is None:
            raise ConsoleError("Enter configure terminal first")
        return self.candidate

    def do_configure(self, arg: str) -> None:
        """configure terminal: enter candidate configuration mode."""
        if shlex.split(arg) != ["terminal"]:
            raise ConsoleError("Usage: configure terminal")
        if self.candidate is not None:
            raise ConsoleError("Already in configuration mode")
        self.running = self.client.request()
        self.base = copy.deepcopy(self.running)
        self.candidate = copy.deepcopy(self.running)
        self.prompt = "bridgeanything(config)# "

    def do_show(self, arg: str) -> None:
        """show running|candidate|diff|bridges|taps|ports|vlans|routes|policies|state."""
        tokens = shlex.split(arg)
        if len(tokens) != 1:
            raise ConsoleError("Usage: show running|candidate|diff|bridges|taps|ports|vlans|routes|policies")
        target = tokens[0]
        if target == "candidate":
            value = self.require_config()
        elif target == "diff":
            candidate = self.require_config()
            value = {key: {"before": self.base[key], "after": item}
                     for key, item in candidate.items() if self.base[key] != item}
        else:
            if target not in ("running", "state", *(name for name, _ in COLLECTIONS.values())):
                raise ConsoleError(f"Unknown show target: {target}")
            self.running = self.client.request()
            value = self.running if target in ("running", "state") else self.running[target]
        self.stdout.write(json.dumps(value, indent=2) + "\n")

    def do_commit(self, arg: str) -> None:
        """commit: atomically apply and persist candidate; remain in configuration mode."""
        if arg.strip():
            raise ConsoleError("Usage: commit")
        candidate = self.require_config()
        if candidate == self.base:
            self.stdout.write("No pending changes.\n")
            return
        updated = self.client.request(candidate, self.base["revision"])
        self.running = updated
        self.base = copy.deepcopy(updated)
        self.candidate = copy.deepcopy(updated)
        self.stdout.write(f"Committed revision {updated['revision']} (YAML saved).\n")

    def do_abort(self, arg: str) -> None:
        """abort: discard candidate and return to operational mode."""
        if arg.strip():
            raise ConsoleError("Usage: abort")
        self.require_config()
        self.candidate = self.base = None
        self.prompt = "bridgeanything# "
        self.stdout.write("Candidate discarded.\n")

    def do_exit(self, arg: str) -> bool:
        """exit: leave clean configuration mode, or close the console."""
        if arg.strip():
            raise ConsoleError("Usage: exit")
        if self.candidate is not None:
            if self.candidate != self.base:
                raise ConsoleError("Uncommitted changes: use commit or abort before exit")
            self.candidate = self.base = None
            self.prompt = "bridgeanything# "
            return False
        return True

    def do_end(self, arg: str) -> bool:
        """end: leave clean configuration mode (pending changes require commit or abort)."""
        self.require_config()
        return self.do_exit(arg)

    def do_EOF(self, arg: str) -> bool:
        if self.candidate is not None and self.candidate != self.base:
            self.stdout.write("\n% Uncommitted candidate discarded on EOF.\n")
        else:
            self.stdout.write("\n")
        return True

    def resource(self, kind: str, arg: str) -> None:
        state = self.require_config()
        tokens = shlex.split(arg)
        if not tokens:
            raise ConsoleError(f"Use help {kind} for syntax")
        name, tail = tokens[0], tokens[1:]
        collection, keys = COLLECTIONS[kind]
        value: JsonObject = {keys[0]: name}
        if kind == "bridge":
            opts = options(tail, {"stp"})
            value["stp"] = boolean(opts.get("stp", "on"))
        elif kind == "tap":
            opts = options(tail, {"owner"})
            if "owner" in opts:
                value["owner_uid"] = integer(opts["owner"], 0, 4294967294)
        elif kind == "port":
            opts = options(tail, {"bridge", "pvid", "tagged"})
            if "bridge" not in opts:
                raise ConsoleError("port requires bridge NAME")
            tags = [integer(tag, 1, 4094) for tag in opts["tagged"].split(",")] if "tagged" in opts else []
            value.update(bridge=opts["bridge"], pvid=integer(opts.get("pvid", "0"), 0, 4094),
                         tagged_vlans=tags)
            if not value["pvid"] and not value["tagged_vlans"]:
                raise ConsoleError("port requires a nonzero PVID or tagged VLANs")
        elif kind == "vlan":
            opts = options(tail, {"bridge", "id", "address"})
            if not {"bridge", "id"} <= opts.keys():
                raise ConsoleError("vlan requires bridge NAME id VID")
            value.update(bridge=opts["bridge"], id=integer(opts["id"], 1, 4094))
            if "address" in opts:
                value["address"] = str(ipaddress.IPv4Interface(opts["address"]))
        elif kind == "route":
            opts = options(tail, {"interface", "gateway"})
            if "interface" not in opts:
                raise ConsoleError("route requires interface VLAN")
            value.update(destination=str(ipaddress.IPv4Network(name)), interface=opts["interface"])
            if "gateway" in opts:
                value["gateway"] = str(ipaddress.IPv4Address(opts["gateway"]))
        else:
            if len(tail) != 2 or tail[0] != "to":
                raise ConsoleError("Usage: policy FROM to TO")
            value["to"] = tail[1]
        items = state[collection]
        found = next((i for i, item in enumerate(items) if all(item[key] == value[key] for key in keys)), None)
        if found is None:
            items.append(value)
        else:
            items[found] = value
        self.stdout.write(f"Staged {kind} {name}.\n")

    def do_bridge(self, arg: str) -> None:
        """bridge NAME [stp on|off]: create/replace candidate bridge."""
        self.resource("bridge", arg)

    def do_tap(self, arg: str) -> None:
        """tap NAME [owner UID]: create/replace candidate TAP."""
        self.resource("tap", arg)

    def do_port(self, arg: str) -> None:
        """port IFACE bridge NAME [pvid VID] [tagged VID,VID]: create/replace candidate port."""
        self.resource("port", arg)

    def do_vlan(self, arg: str) -> None:
        """vlan NAME bridge NAME id VID [address IPv4/PREFIX]: create/replace candidate SVI."""
        self.resource("vlan", arg)

    def do_route(self, arg: str) -> None:
        """route CIDR interface VLAN [gateway IPv4]: create/replace candidate static route."""
        self.resource("route", arg)

    def do_policy(self, arg: str) -> None:
        """policy FROM to TO: allow directed IPv4 forwarding between candidate SVIs."""
        self.resource("policy", arg)

    def do_routing(self, arg: str) -> None:
        """routing on|off: enable/disable candidate IPv4 routing."""
        tokens = shlex.split(arg)
        if len(tokens) != 1:
            raise ConsoleError("Usage: routing on|off")
        state = self.require_config()
        state["routing"] = boolean(tokens[0])

    def do_no(self, arg: str) -> None:
        """no bridge|tap|port|vlan NAME; no route CIDR; no policy FROM to TO."""
        state = self.require_config()
        tokens = shlex.split(arg)
        if len(tokens) < 2 or tokens[0] not in COLLECTIONS:
            raise ConsoleError("Usage: no RESOURCE IDENTIFIER (see help no)")
        kind, identifier = tokens[0], tokens[1:]
        collection, keys = COLLECTIONS[kind]
        if kind == "policy":
            if len(identifier) != 3 or identifier[1] != "to":
                raise ConsoleError("Usage: no policy FROM to TO")
            values = [identifier[0], identifier[2]]
        else:
            if len(identifier) != 1:
                raise ConsoleError("Removal takes one identifier")
            values = [str(ipaddress.IPv4Network(identifier[0])) if kind == "route" else identifier[0]]
        items = state[collection]
        found = next((i for i, item in enumerate(items)
                      if all(item[key] == value for key, value in zip(keys, values))), None)
        if found is None:
            raise ConsoleError(f"No such candidate {kind}")
        del items[found]
        self.stdout.write(f"Removed candidate {kind}.\n")

    def complete_show(self, text: str, line: str, begidx: int, endidx: int) -> list[str]:
        return [name for name in ("running", "state", "candidate", "diff",
                                 *(name for name, _ in COLLECTIONS.values())) if name.startswith(text)]

    def complete_configure(self, text: str, line: str, begidx: int, endidx: int) -> list[str]:
        return ["terminal"] if "terminal".startswith(text) else []

    def complete_no(self, text: str, line: str, begidx: int, endidx: int) -> list[str]:
        tokens = line[:begidx].split()
        if len(tokens) == 1:
            return [name for name in COLLECTIONS if name.startswith(text)]
        if len(tokens) == 2 and tokens[1] in COLLECTIONS:
            collection, keys = COLLECTIONS[tokens[1]]
            state = self.candidate if self.candidate is not None else self.running
            return [item[keys[0]] for item in state[collection] if item[keys[0]].startswith(text)]
        return []

    def completenames(self, text: str, *ignored: Any) -> list[str]:
        return [name for name in super().completenames(text, *ignored) if name != "EOF"]


def load_history(path: Path) -> None:
    readline.clear_history()
    readline.set_history_length(1000)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return
    with os.fdopen(fd, "rb") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise ConsoleError("History path must be a regular file")
        contents = file.read(1048577)
        if len(contents) > 1048576:
            raise ConsoleError("History file exceeds 1 MiB")
        for line in contents.decode("utf-8").splitlines()[-1000:]:
            readline.add_history(line)


def save_history(path: Path) -> None:
    fd, temporary = tempfile.mkstemp(prefix=".bridgeanything-history-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            length = readline.get_current_history_length()
            for i in range(max(1, length - 999), length + 1):
                file.write(readline.get_history_item(i) + "\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", default="/run/bridgeanything.sock", help="managed daemon Unix socket")
    parser.add_argument("--history-file", type=Path, default=Path.home() / ".bridgeanything_history")
    parser.add_argument("--timeout", type=float, default=30, help="API timeout in seconds (default: 30)")
    args = parser.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("--timeout must be a positive finite number")
    try:
        load_history(args.history_file)
        readline.set_completer_delims(" \t\n")
        console = Console(ApiClient(args.socket, args.timeout))
        intro = console.intro
        try:
            while True:
                try:
                    console.cmdloop(intro=intro)
                    break
                except KeyboardInterrupt:
                    console.stdout.write("\n% Interrupted; candidate retained. Check show running after an interrupted commit.\n")
                    intro = ""
        finally:
            save_history(args.history_file)
    except (ConsoleError, OSError, UnicodeError) as error:
        print(f"bridgeanything-console: {error}", file=sys.stderr)
        return 1
    return int(console.failed and not sys.stdin.isatty())


if __name__ == "__main__":
    sys.exit(main())
