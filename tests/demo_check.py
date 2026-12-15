"""The demo shim (docs/assets/demo/xiaomi-router) runs the real CLI against the demo router: reads, a dry run, a
write that is verified, and state that persists between runs; `where` with canned answers, and commands that would
use the real network refused. Also checks the skills' frontmatter."""
import ipaddress
import os
import re
import socket
import subprocess
import sys
import time

import _env
from _env import ROOT

DEMO = os.path.join(ROOT, "docs", "assets", "demo")
s = socket.socket()
s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]
s.close()
home = os.path.join(_env.TMP, "demo-home")
cfg = os.path.join(home, "config")
os.makedirs(os.path.join(cfg, "routers"), mode=0o700)
fd = os.open(os.path.join(cfg, "routers", "127.0.0.1_%d.password" % port), os.O_WRONLY | os.O_CREAT, 0o600)
with os.fdopen(fd, "w") as f:
    f.write("demo-only-password")
env = dict(os.environ, DEMO_PORT=str(port), DEMO_HOME=home, XIAOMI_ROUTER_CONFIG_DIR=cfg)
router = subprocess.Popen([sys.executable, "-I", "-B", os.path.join(DEMO, "demo_router.py"), str(port)], env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
try:
    assert "demo router" in router.stdout.readline()

    def xr(*argv):
        p = subprocess.run([sys.executable, "-I", "-B", os.path.join(DEMO, "xiaomi-router")] + list(argv),
                           capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL, timeout=60)
        return p.returncode, p.stdout, p.stderr

    rc, out, err = xr("status")
    assert rc == 0 and "Xiaomi_Demo" in out and "http://192.168.31.1" in out and str(port) not in out, (out, err)
    rc, out, err = xr("portfwd", "list")
    assert rc == 0 and "nas-https" in out and "mail-smtp" not in out, (out, err)
    rc, out, err = xr("portfwd", "add", "mail-smtp", "25", "192.168.31.25", "--dry-run")
    assert rc == 0 and "dry run: nothing sent" in out
    rc, out, err = xr("portfwd", "add", "mail-smtp", "25", "192.168.31.25", "--yes")
    assert rc == 0 and "verified: the router lists mail-smtp tcp 25 -> 192.168.31.25:25" in out, (out, err)
    assert "mail-smtp" in xr("portfwd", "list")[1]  # the demo router keeps its state between runs
    assert xr("upnp", "status")[0] == 0 and xr("mesh")[0] == 0 and xr("devices")[0] == 0
    rc, out, err = xr("portfwd", "add", "vms", "40000-40010", "192.168.31.60", "--yes")
    assert rc == 0 and "verified: the router lists vms tcp 40000-40010 -> 192.168.31.60" in out, (out, err)
    assert "40000-40010" in xr("portfwd", "list")[1] and xr("wan", "port")[0] == 0 and xr("ports")[0] == 0
    rc, out, err = xr("where")  # the shim's canned route / ARP answers: no real program, no real gateway
    assert rc == 0 and "192.168.31.1 on en0, MAC 02:00:00:00:00:01" in out and "Xiaomi_Demo" in out, (out, err)
    for argv in (["where", "--probe"], ["scan"], ["modem"], ["--json", "oui", "update"], ["mcp"]):
        rc, out, err = xr(*argv)  # the shim refuses what would use this host's real network
        assert rc == 1 and "demo: this command would use the real network" in err, (argv, out, err)
finally:
    router.kill()
    router.wait()

# the whole tree stays free of real household data, checked by structure: no real value is spelled out here
# IPv4 literals: documentation and example ranges only, plus netmasks and the protocol / vendor-default constants the
# code needs (each named below). A regex-escaped address (192\\.168\\....) counts too; octets are read with int(), so
# leading zeros do not hide one; a wildcard form (a.b.x.x, a.b.c.x) must fall in an allowed range.
EXAMPLE_NETS = [ipaddress.ip_network(n) for n in (
    "192.168.31.0/24",  # Xiaomi's factory LAN
    "192.168.50.0/24",  # the example second LAN
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",  # documentation (RFC 5737)
    "233.252.0.0/24",  # documentation multicast (RFC 6676)
    "10.0.0.0/8",  # examples and test subnets
    "127.0.0.0/8")]
CONSTANTS = {
    "224.0.0.251": "mDNS", "239.255.255.250": "SSDP",
    "100.64.0.0": "CGNAT range", "169.254.0.0": "link-local range", "172.16.0.0": "private range",
    "192.168.0.0": "private range",
    "192.168.0.1": "modem default", "192.168.1.1": "modem default", "192.168.1.254": "modem default",
    "192.168.100.1": "cable modem default", "192.168.100.100": "the temporary address `modem` suggests for it"}
IPV4 = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3}|[xX*])\.(\d{1,3}|[xX*])(?!\d|\.\d)")
# IPv6 literals: documentation (2001:db8::/32), link-local, loopback, multicast and the unspecified :: only
V6_NETS = [ipaddress.ip_network(n) for n in ("2001:db8::/32", "fe80::/10", "::1/128", "ff00::/8", "::/128")]
IPV6 = re.compile(r"(?<![0-9A-Za-z:.])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![0-9A-Za-z:])")
# MACs: 02:00:00:xx (invented), all-zero, broadcast, group (multicast) addresses of protocols, and for vendor lookups
# a listed vendor prefix with an invented device number (5th octet 00: xx:xx:xx:xx:00:NN). Also 12 hex digits after
# mac= or "mac":.
FIXTURE_OUIS = {
    "44F770", "286C07",  # Xiaomi
    "3C0754",  # Apple
    "003088",  # Ericsson (a carrier router in the listen fixture)
    "001132",  # Synology
    "00005E",  # IANA (an unknown vendor)
    "A8BBCC", "445566", "A00000"}  # the test IEEE registry's demo assignments, and one it does not list
MAC = re.compile(r"(?<![0-9A-Fa-f])([0-9A-Fa-f]{1,2}([:-])[0-9A-Fa-f]{1,2}(?:\2[0-9A-Fa-f]{1,2}){4})(?![0-9A-Fa-f])")
MAC12 = re.compile(r"""(?i)(?:\bmac=|"mac"\s*:\s*"?)([0-9a-f]{12})(?![0-9a-f])""")
# setup Wi-Fi and mesh node names in the factory pattern (Xiaomi_XXXX, <hardware>_minet_xxxx, also with a suffix such
# as _5G): only invented ones, whose 4 hex digits start with 00, or the xx99 test hardware
FACTORY_NAME = re.compile(r"(?i)(?<![0-9A-Za-z])(?:xiaomi|redmi|miwifi)[_-]([0-9a-f]{4})(?![0-9A-Za-z])"
                          r"|(?<![0-9A-Za-z])([a-z]{2}\d{2})_minet_([0-9a-f]{4})(?![0-9A-Za-z])")


def ipv4_ok(octets):
    """`octets`: four strings, digits or a wildcard (x, *)."""
    nums = []
    for o in octets:
        if o in ("x", "X", "*"):
            nums.append(None)
            continue
        n = int(o)
        if n > 255:
            return True  # not an address (a version number)
        nums.append(n)
    if None in nums:  # a wildcard form: the fixed leading octets must lie in an allowed range or hold a constant
        k = nums.index(None)
        if any(x is not None for x in nums[k:]) or k < 2:
            return k >= 1 and nums[0] in (10, 127) or k == 0
        prefix = ipaddress.ip_network("%s/%d" % (".".join(str(x) for x in nums[:k] + [0] * (4 - k)), 8 * k))
        return any(prefix.overlaps(n) for n in EXAMPLE_NETS) or any(
            ipaddress.ip_address(c) in prefix for c in CONSTANTS)
    a = ipaddress.IPv4Address(".".join(str(x) for x in nums))
    inv = ~int(a) & 0xFFFFFFFF
    return any(a in n for n in EXAMPLE_NETS) or str(a) in CONSTANTS or (inv + 1) & inv == 0  # (a netmask, 0.0.0.0)


def is_ipv6(text):
    try:
        ipaddress.IPv6Address(text)
        return True
    except ValueError:
        return False


def ipv6_ok(text):
    if not is_ipv6(text):
        return True  # not an address (a MAC, a time, a Python slice)
    a = ipaddress.IPv6Address(text)
    if sum(1 for g in text.split(":") if g) < 2 and str(a) not in ("::", "::1"):
        return True  # one group and "::" (as in `x[1::]`): not taken as an address
    return any(a in n for n in V6_NETS)


def mac_ok(octets):
    """`octets`: six ints."""
    oui = "%02X%02X%02X" % tuple(octets[:3])
    return octets[:3] == [2, 0, 0] or octets in ([0] * 6, [255] * 6) or octets[0] & 1 or \
        (octets[4] == 0 and oui in FIXTURE_OUIS)


def name_ok(m):
    return (m.group(1) or m.group(3)).startswith("00") or (m.group(2) or "").lower() == "xx99"


def problems(line):
    """The kinds of real-looking values on `line` (never the values)."""
    line = line.replace("\\.", ".")  # a regex-escaped address
    out = ["an IPv4 address" for m in IPV4.finditer(line) if not ipv4_ok(m.groups())]
    v6 = [m for m in IPV6.finditer(line)]
    out += ["an IPv6 address" for m in v6 if not ipv6_ok(m.group(1))]
    spans = [m.span(1) for m in v6 if is_ipv6(m.group(1))]  # a MAC-like run inside an IPv6 address is not a MAC
    out += ["a MAC" for m in MAC.finditer(line) if not any(a <= m.start(1) < b for a, b in spans)
            and not mac_ok([int(x, 16) for x in re.split("[:-]", m.group(1))])]
    out += ["a MAC" for m in MAC12.finditer(line)
            if not mac_ok([int(m.group(1)[i:i + 2], 16) for i in range(0, 12, 2)])]
    out += ["a factory-style Wi-Fi name" for m in FACTORY_NAME.finditer(line) if not name_ok(m)]
    return out


# the rules refuse what they should (values built at run time, so this file holds none of them)
def built(sep, *parts):
    return sep.join(str(x) for x in parts)


for bad in (built(".", 192, 168, 7, 7), built(".", 100, 64, 1, 2), built("\\.", 192, 168, 77, 1),
            built(".", 192, 168, "077", "001"), built(".", 192, 168, 77, "x"), built(".", 172, 20, "x", "x"),
            built(":", 2001, "4860", "", 1).replace(":::", "::"), built(":", "44", "f7", "70", "12", "34", "56"),
            built("-", "02", *["1a"] * 5), built(":", "3c", "07", "54", "12", "34", "56"),
            built(":", "b0", "be", "76", "00", "00", "01"), "mac=" + built("", "44f770", "123456"),
            '"mac": "' + built("", "b0be76", "000001") + '"', built("_", "Xiaomi", "1A2B"),
            built("_", "Xiaomi", "1A2B", "5G"), built("_", "ab12", "minet", "9f3c"), built(":", *["44"] * 6) + ":"):
    assert problems(bad), bad
for good in ("192.168.31.20", "255.255.255.248", "0.0.0.0", "999.1.1.1", "192.168.31.x", "192.0.2.x", "10.x.x.x",
             "fe80::1", "2001:db8::5", "ff02::fb", "::1", "s[1::]", "02:00:00:00:00:31", "01:00:5e:7f:ff:fa",
             "44:F7:70:00:00:01", "a8-bb-cc-1f-00-00", "mac=020000000031", "Xiaomi_00a1_5G", "xx99_minet_0001",
             "Xiaomi_Demo", "12:34:56", "2026-01-02--03:04:05", "2001:db8:0:0:0:0:0:1"):
    assert not problems(good), (good, problems(good))

found = []
for root, dirs, names in os.walk(ROOT):
    dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".omc")]
    for n in names:
        if n.endswith((".gif", ".mp4", ".png", ".pyc")):
            continue
        path = os.path.join(root, n)
        with open(path, encoding="utf-8", errors="replace") as f:
            for i, line in enumerate(f, 1):
                found += ["%s:%d %s" % (os.path.relpath(path, ROOT), i, kind) for kind in problems(line)]
assert not found, "values that look real (use the example ranges and invented values; the value is not " \
    "printed):\n" + "\n".join(found[:20])

# skills: name = directory, description <= 1024 characters, no stray fields
skills = os.path.join(ROOT, "skills")
names = sorted(d for d in os.listdir(skills) if os.path.isdir(os.path.join(skills, d)))
assert names == ["home-network-port-forward", "network-identify", "xiaomi-router", "xiaomi-router-setup"], names
for d in names:
    text = open(os.path.join(skills, d, "SKILL.md"), encoding="utf-8").read()
    head = text.split("---\n")[1]
    fields = dict(re.findall(r"^([a-z-]+):\s*(.*)$", head, re.M))
    assert fields["name"] == d and re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", d) and len(d) <= 64
    assert 40 < len(fields["description"]) <= 1024, (d, len(fields["description"]))
    assert text.count("\n") < 500
    for ref in re.findall(r"\]\((references/[^)]+)\)", text):
        assert os.path.exists(os.path.join(skills, d, ref)), (d, ref)
print("demo checks ok (python %s)" % sys.version.split()[0])
