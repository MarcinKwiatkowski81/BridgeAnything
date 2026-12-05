import os
import subprocess
import sys
import tempfile


binary = os.path.abspath(sys.argv[1])

for arguments, expected in (
    (["--api-socket", "/tmp/example.sock"], "requires --managed-config"),
    (["--managed-config", "example.yaml", "--mode", "nat"], "cannot be combined"),
    (["--mode", "nat", "--managed-config", "example.yaml"], "cannot be combined"),
    (["--managed-config", "example.yaml", "--managed-config", "other.yaml"], "only be specified once"),
    (["--managed-config", "same.yaml", "--api-socket", "same.yaml"], "paths must differ"),
):
    result = subprocess.run([binary, *arguments], capture_output=True, text=True)
    assert result.returncode == 1 and expected in result.stderr, result.stderr


def invoke(path, *args):
    return subprocess.run([binary, "--config", path, *args], text=True, capture_output=True)


with tempfile.TemporaryDirectory() as directory:
    config = os.path.join(directory, "bridge.conf")

    def write(text):
        with open(config, "w", encoding="utf-8") as file:
            file.write(text)

    write("""
# Settings for an isolated test.
[bridgeanything]
mode = nat
uplink = no-such-uplink
bridge = br0
tap = ba0
nat-network = 192.168.10.0/24
nat-dns = 9.9.9.9
""")
    result = invoke(config)
    assert result.returncode == 1 and "uplink interface not found" in result.stderr, result.stderr

    result = invoke(config, "--uplink", "lo", "--tap", "override",
                    "--nat-network", "192.168.20.1/24")
    assert result.returncode == 1 and "must not contain host bits" in result.stderr, result.stderr
    result = invoke(config, "--uplink", "lo", "--tap", "override", "--tap", "other")
    assert result.returncode == 1 and "exactly one --tap" in result.stderr, result.stderr

    for text, expected in (
        ("uplink=lo\nunknown=value\n", "unknown option"),
        ("uplink=lo\nuplink=lo\n", "duplicate option"),
        ("[wrong]\n", "expected [bridge NAME] or [bridgeanything] section"),
        ("tap\n", "expected key=value"),
        ("tap=\n", "empty value"),
    ):
        write(text)
        result = invoke(config)
        assert result.returncode == 1 and expected in result.stderr, result.stderr
        assert config + ":" in result.stderr, result.stderr

    write("uplink=lo\ntap=ba0\ntap-owner=-1\n")
    result = invoke(config)
    assert result.returncode == 1 and "invalid UID" in result.stderr, result.stderr

    result = invoke(os.path.join(directory, "missing"))
    assert result.returncode == 1 and "cannot open config file" in result.stderr, result.stderr

    named = ("[bridge first]\nmode=nat\nuplink=up0\nbridge=br0\ntap=ba0\n"
             "nat-network=10.10.0.0/24\ngroup=lab\n"
             "[bridge second]\nmode=nat\nuplink=up1\nbridge=br1\ntap=ba1\n"
             "nat-network=10.20.0.0/24\ngroup=lab\n")
    write(named)
    result = invoke(config, "--nat-dns", "9.9.9.9")
    assert result.returncode == 1 and "require --section" in result.stderr, result.stderr
    result = invoke(config, "--section", "missing")
    assert result.returncode == 1 and "unknown bridge section" in result.stderr, result.stderr
    result = invoke(config, "--section", "first", "--nat-network", "10.20.0.0/24")
    assert result.returncode == 1 and "NAT networks must not overlap" in result.stderr, result.stderr
    result = invoke(config, "--section", "second", "--tap", "ba0")
    assert result.returncode == 1 and "names must be unique" in result.stderr, result.stderr
    result = invoke(config, "--section", "second", "--uplink", "br0")
    assert result.returncode == 1 and "uplinks cannot be configured bridge or TAP ports" in result.stderr, result.stderr
    result = invoke(config, "--section", "second", "--nat-network", "10.10.0.0/16")
    assert result.returncode == 1 and "NAT networks must not overlap" in result.stderr, result.stderr
    write("uplink=up0\n" + named)
    result = invoke(config)
    assert result.returncode == 1 and "cannot mix legacy and named" in result.stderr, result.stderr
    write("[bridgeanything]\nuplink=up0\n" + named)
    result = invoke(config)
    assert result.returncode == 1 and "cannot mix legacy and named" in result.stderr, result.stderr
    write(named + "[bridge first]\nuplink=up2\n")
    result = invoke(config)
    assert result.returncode == 1 and "duplicate bridge section" in result.stderr, result.stderr
    write("".join(f"[bridge node{i}]\n" for i in range(100)))
    result = invoke(config)
    assert result.returncode == 1 and "at most 99 bridge sections" in result.stderr, result.stderr

    write("[bridge first]\nmode=nat\nuplink=up0\nbridge=br0\ntap=ba0\n"
          "nat-network=10.10.0.0/24\n"
          "[bridge second]\nmode=routed\nuplink=up1\nbridge=br1\ntap=ba1\n"
          "routed-network=10.10.0.0/24\n")
    result = invoke(config)
    assert result.returncode == 1 and "NAT/routed networks must not overlap" in result.stderr
    result = invoke(config, "--section", "second", "--routed-dhcp", "maybe")
    assert result.returncode == 1 and "--routed-dhcp must be on or off" in result.stderr
    result = invoke(config, "--section", "first", "--routed-dhcp", "off")
    assert result.returncode == 1 and "require --mode routed" in result.stderr

    write("mode=wifi-l2\nuplink=up0\nbridge=br0\ntap=ba0\nhost-connectivity=on\n")
    result = invoke(config)
    assert result.returncode == 1 and "uplink interface not found" in result.stderr
    result = invoke(config, "--host-connectivity", "maybe")
    assert result.returncode == 1 and "--host-connectivity must be on or off" in result.stderr
    result = invoke(config, "--mode", "ethernet")
    assert result.returncode == 1 and "requires wifi-l2 and --bridge" in result.stderr
    write("mode=wifi-l2\nuplink=up0\ntap=ba0\nhost-connectivity=on\n")
    result = invoke(config)
    assert result.returncode == 1 and "requires wifi-l2 and --bridge" in result.stderr
    result = invoke(config, "--host-connectivity", "off")
    assert result.returncode == 1 and "uplink interface not found" in result.stderr

    result = invoke(config, "--host-connectivity", "off", "--daemon")
    assert result.returncode == 1 and "uplink interface not found" in result.stderr
    assert not result.stdout, result.stdout
    result = invoke(config, "--daemon", "--daemon")
    assert result.returncode == 1 and "--daemon may only be specified once" in result.stderr
