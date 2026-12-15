"""Offline checks of the network identification commands: oui (built-in table, IEEE cache from fake CSV files), where
(gateway kind, --probe), listen (tcpdump text fixtures, root check), scan (crafted mDNS / SSDP answers), modem, units'
wan_mac_guess and vendor lookups. Every program, socket and HTTP request is replaced: nothing reaches a real network,
router or the IEEE site, and tcpdump never runs."""
import json
import os
import struct
import sys

import _env
from _env import run
from fakerouter import PASSWORD, FakeRouter

from xiaomi_router import client, discover, netid, oui
from xiaomi_router.client import Router

HERE = os.path.dirname(os.path.abspath(__file__))


def jj(argv, **kw):
    rc, out, err = run(["--json"] + argv, **kw)
    assert "Traceback" not in err, err
    return rc, (json.loads(out) if out.strip() else None), out, err


def forbid(*a, **k):
    raise AssertionError("a real network call or program was attempted: %r" % (a,))


# nothing real, ever: every way out of the process is replaced (tests below install fakes per case)
oui.fetch = netid.http_get = netid.udp_query = netid.run_capture = discover.run_command = forbid
netid.is_root = lambda: False
discover.PLATFORM = "darwin"
_env.reset_config()
F = FakeRouter().start()
R = ["--router", F.url]

# --- oui: the built-in table, flags, the IEEE cache --------------------------------------------------------------------
rc, d, out, err = jj(["oui", "44:f7:70:00:00:01"])
assert rc == 0 and d["vendor"] == "Xiaomi" and d["source"] == "built-in" and not d["local"] and not d["multicast"], d
rc, d, out, err = jj(["oui", "02-00-00-00-00-01"])
assert d["vendor"] is None and d["local"] is True
rc, out, err = run(["oui", "01:00:5e:00:00:fb"])
assert rc == 0 and "multicast (a group address)" in out and "small built-in table" in out
assert jj(["oui", "0030.8800.0001"])[1]["vendor"] == "Ericsson"
for bad in (["oui", "zz"], ["oui"], ["oui", "a", "b"]):
    assert run(bad)[0] == 2, bad
CSV = {"oui.csv": "Registry,Assignment,Organization Name,Organization Address\n"
                  "MA-L,A8BBCC,Big Demo Corp,Somewhere\nMA-L,3C0754,\"Apple, Inc.\",Cupertino\n"
                  "MA-L,003088,Ericsson AB,Stockholm\nMA-L,0000ZZ,Broken Row,x\nMA-M,A8BBCC1,wrong registry,x\n"
                  "MA-L,445566,\"Demo\x1b[31m Escape\",x\n",
       "mam.csv": "﻿Registry,Assignment,Organization Name,Organization Address\nMA-M,A8BBCC1,Mid Demo Ltd,x\n",
       "oui36.csv": "Registry,Assignment,Organization Name,Organization Address\nMA-S,A8BBCC120,Small Demo GmbH,x\n"}
FETCHED = []


def fake_fetch(url, cap):
    FETCHED.append(url)
    assert url.startswith("https://standards-oui.ieee.org/") and cap == oui.MAX_FILE
    return CSV[url.rsplit("/", 1)[1]].encode("utf-8")


oui.fetch = fake_fetch
rc, d, out, err = jj(["oui", "update", "--dry-run"])
assert rc == 0 and d["dry_run"] and FETCHED == [] and not os.path.exists(oui.cache_path())
rc, d, out, err = jj(["oui", "update"])
assert rc == 0 and d["verified"] and d["counts"] == {"MA-L": 4, "MA-M": 1, "MA-S": 1} and len(FETCHED) == 3, d
assert os.stat(oui.cache_path()).st_mode & 0o777 == 0o600 and oui.cache_path().startswith(_env.CONFIG)
for mac, vendor, reg in (("A8:BB:CC:12:00:56", "Small Demo GmbH", "MA-S"), ("a8-bb-cc-1f-00-00", "Mid Demo Ltd", "MA-M"),
                         ("A8:BB:CC:F0:00:00", "Big Demo Corp", "MA-L"), ("3c:7:54:0:0:1", "Apple, Inc.", "MA-L")):
    hit = oui.lookup(mac)
    assert (hit["vendor"], hit["registry"], hit["source"]) == (vendor, reg, "ieee"), (mac, hit)
assert oui.lookup("44:55:66:00:00:01")["vendor"] == "Demo [31m Escape"  # control characters do not reach the cache
assert oui.lookup("44:F7:70:00:00:01")["vendor"] is None and oui.is_xiaomi("44:F7:70:00:00:01")  # not in this cache
assert discover.vendor("3C:07:54:00:00:01")["vendor"] == "Apple, Inc."
assert "not in the IEEE registry cache" in discover.vendor("A0:00:00:00:00:01")["guess"]
rc, out, err = run(["oui", "a8:bb:cc:12:00:56"])
assert "Small Demo GmbH  (MA-S A8BBCC120)" in out and "IEEE registry cache" in out, out
# a file that is not the registry: refused, the cache stays as it was
before = open(oui.cache_path()).read()
CSV["mam.csv"] = "<html>maintenance</html>"
rc, out, err = run(["oui", "update"])
assert rc == 1 and "not the IEEE registry CSV" in err and open(oui.cache_path()).read() == before
try:
    oui._HttpsOnly().redirect_request(None, None, 302, "Found", {}, "http://standards-oui.ieee.org/oui/oui.csv")
    raise AssertionError("a redirect off HTTPS was followed")
except oui.RouterError:
    pass
oui.fetch = forbid
os.remove(oui.cache_path())
assert oui.lookup("3C:07:54:00:00:01")["source"] == "built-in"

# --- where: the gateway's kind, from its vendor and address ----------------------------------------------------------
for ip, vendor, kind in (("192.168.1.1", "Ericsson AB", "isp-router"), ("192.168.1.1", "Juniper Networks", "isp-router"),
                         ("203.0.113.1", "Huawei Technologies", "isp-router"), ("203.0.113.1", None, "isp-router"),
                         ("192.168.1.1", "Huawei Technologies", "isp-or-home-gateway"),
                         ("192.168.1.1", "ZTE Corporation", "isp-or-home-gateway"),
                         ("192.168.1.1", "Apple", "home-router"), ("192.168.1.1", None, "unknown")):
    got, text = netid.classify(ip, vendor)
    assert got == kind, (ip, vendor, got)
    assert ("bridged" in text) == (kind == "isp-router"), text
CMDS, RAN = {}, []


def fake_run(argv):
    RAN.append(list(argv))
    assert tuple(argv) in CMDS, argv
    return CMDS[tuple(argv)]


discover.run_command = fake_run
discover._gateway_router = lambda ip, timeout: Router(F.url if ip == "192.168.31.1" else "http://127.0.0.1:9", timeout)
ROUTE = "   route to: default\ndestination: default\n    gateway: %s\n  interface: %s\n"
CMDS[("route", "-n", "get", "default")] = ROUTE % ("203.0.113.1", "en0")
CMDS[("arp", "-n", "203.0.113.1")] = "? (203.0.113.1) at 0:30:88:0:0:1 on en0 ifscope [ethernet]\n"
client.save_labels({"00:30:88:00:00:01": "isp-gw"})
rc, d, out, err = jj(["where"])
assert rc == 0 and d["xiaomi"] is False and d["gateway"]["kind"] == "isp-router" and d["gateway"]["label"] == "isp-gw", d
rc, out, err = run(["where"])
assert "kind:     an ISP-side router (Ericsson makes carrier routers)" in out and "ARP cannot see" in out, out
# --probe: GET / and a unicast M-SEARCH, read-only; descriptions only from the gateway's own address
HTTP, UDP = {}, {}


def fake_http(host, port, path, timeout):
    HTTP.setdefault("calls", []).append((host, port, path))
    v = HTTP.get((host, port, path))
    if v is None:
        raise ConnectionRefusedError(61, "refused")
    return v


def fake_udp(dest, port, payload, wait, multicast=False):
    UDP.setdefault("calls", []).append((dest, port, payload, multicast))
    return UDP.get((dest, port), [])


netid.http_get, netid.udp_query = fake_http, fake_udp
HTTP[("203.0.113.1", 80, "/")] = (302, {"location": "/login.html", "server": "demo-httpd"}, b"")
HTTP[("203.0.113.1", 80, "/login.html")] = (200, {"server": "demo-httpd"}, b"<html><title>BNG &amp; Demo</title>")
HTTP[("203.0.113.1", 49152, "/desc.xml")] = (200, {}, b"<root><device><friendlyName>Edge Demo</friendlyName>"
                                                       b"<manufacturer>Demo Networks</manufacturer><modelName>BNG-1"
                                                       b"</modelName><serialNumber>SN-SECRET-1</serialNumber></device>")
UDP[("203.0.113.1", 1900)] = [("203.0.113.1", b"HTTP/1.1 200 OK\r\nSERVER: Demo/1.0 UPnP/1.0\r\n"
                                              b"LOCATION: http://203.0.113.1:49152/desc.xml\r\nST: upnp:rootdevice\r\n\r\n"),
                              ("198.51.100.9", b"HTTP/1.1 200 OK\r\nLOCATION: http://198.51.100.9/x.xml\r\n\r\n")]
rc, d, out, err = jj(["where", "--probe"])
p = d["probe"]
assert rc == 0 and p["http"]["status"] == 200 and p["http"]["title"] == "BNG & Demo" and p["http"]["server"] == "demo-httpd"
assert p["http"]["redirect"] == "http://203.0.113.1:80/login.html" and p["upnp"]["answered"]
assert p["upnp"]["description"] == {"friendly_name": "Edge Demo", "manufacturer": "Demo Networks", "model_name": "BNG-1"}
assert "SN-SECRET-1" not in out and not any(h[0] == "198.51.100.9" for h in HTTP["calls"]), HTTP["calls"]
assert UDP["calls"][-1][:2] == ("203.0.113.1", 1900) and UDP["calls"][-1][3] is False
assert b"M-SEARCH * HTTP/1.1" in UDP["calls"][-1][2]
rc, out, err = run(["where", "--probe"])
assert 'web:      HTTP 200, Server demo-httpd, title "BNG & Demo"' in out and "UPnP:     answers, Server Demo/1.0" in out
# a redirect to another host or to HTTPS is reported, not followed; a description elsewhere is not fetched
HTTP.clear()
HTTP[("203.0.113.1", 80, "/")] = (301, {"location": "https://203.0.113.1/"}, b"")
UDP[("203.0.113.1", 1900)] = [("203.0.113.1", b"HTTP/1.1 200 OK\r\nLOCATION: http://198.51.100.9:80/d.xml\r\n\r\n")]
rc, d, out, err = jj(["where", "--probe"])
assert d["probe"]["http"]["redirect"] == "https://203.0.113.1/" and [c[2] for c in HTTP["calls"]] == ["/"]
assert "not fetched" in d["probe"]["upnp"]["description"]["error"]
UDP.clear()
HTTP.clear()
rc, out, err = run(["where", "--probe"])
assert rc == 0 and "no web page on port 80 (connection refused)" in out and "no answer to M-SEARCH" in out
# a Xiaomi gateway keeps its own lines; kind "xiaomi"
CMDS[("route", "-n", "get", "default")] = ROUTE % ("192.168.31.1", "en0")
CMDS[("arp", "-n", "192.168.31.1")] = "? (192.168.31.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n"
assert jj(["where"])[1]["gateway"]["kind"] == "xiaomi"

# --- listen: root needed; a fixture of tcpdump -v text --------------------------------------------------------------------
CMDS[("route", "-n", "get", "default")] = ROUTE % ("192.168.31.1", "en0")
rc, out, err = run(["listen", "--seconds", "5"])
assert rc == 2 and "listen needs root" in err and "sudo env XIAOMI_ROUTER_CONFIG_DIR=" in err, err
assert "listen --iface en0 --seconds 5" in err
for bad in (["listen", "--iface", "en0;x"], ["listen", "--seconds", "0"], ["listen", "--seconds", "601"],
            ["listen", "--via", "host"]):
    assert run(bad)[0] == 2, bad
netid.is_root = lambda: True
FIX = open(os.path.join(HERE, "fixtures", "tcpdump-v.txt")).read().splitlines(True)
CAP = []


def fake_capture(argv, seconds, on_line):
    CAP.append((argv, seconds))
    for line in FIX:
        on_line(line)
    return 0, "tcpdump: listening on en0, link-type EN10MB (Ethernet)\n"


netid.run_capture = fake_capture
client.save_labels({"00:30:88:00:00:01": "isp-gw", "02:00:00:00:20:01": "annex-wan"})
rc, d, out, err = jj(["listen", "--iface", "en0", "--seconds", "2"])
assert rc == 0 and CAP[-1] == (["tcpdump", "-nn", "-e", "-l", "-v", "-i", "en0"], 2), CAP
src = {x["mac"]: x for x in d["sources"]}
assert d["frames"] == 16 and len(src) == 14, (d["frames"], list(src))
assert src["02:00:00:00:10:01"]["lldp"] == {"chassis_id": "02:00:00:00:10:01", "port_id": "ge-0/0/1",
                                            "system_name": "edge-sw-01", "port_description": "uplink to customer"}
assert src["02:00:00:00:11:01"]["cdp"] == {"device_id": "switch-cdp", "port_id": "GigabitEthernet0/1",
                                           "platform": "cisco WS-C2960"}
assert src["02:00:00:00:12:01"]["stp"] == {"bridge_id": "8000.02:00:00:00:12:01", "root_id": "8000.02:00:00:00:12:00",
                                           "root_path_cost": "4"}
dh = src["02:00:00:00:20:01"]
assert dh["dhcp"] == {"requests": 1, "message": "Discover", "hostname": "device-0001", "vendor_class": "udhcp 1.23.2"}
assert dh["label"] == "annex-wan" and any("asks for an address by DHCP" in n for n in dh["notes"]) and dh["ips"] == []
assert src["02:00:00:00:30:01"]["arp_announces"] == ["192.0.2.10"] and src["02:00:00:00:30:02"]["ips"] == ["192.0.2.11"]
unk = src["02:00:00:00:40:01"]
assert unk["unknown_ethertypes"] == [{"ethertype": "0xfffa", "frames": 3, "per_s": 1.5}] and unk["frames"] == 3
assert any("ethertype 0xfffa at 1.5 frame(s)/s" in n for n in unk["notes"])
assert "llc-xid" in src["02:00:00:00:50:01"]["kinds"] and "ssdp" in src["02:00:00:00:13:01"]["kinds"]
assert src["02:00:00:00:14:01"]["mdns_names"] == ["printer-0001._http._tcp.local"]
bras = src["00:30:88:00:00:01"]
assert bras["kinds"] == ["pppoe-server"] and bras["pppoe"] == {"codes": ["PADO"], "ac_name": "bras-demo"}
assert bras["vendor"] == "Ericsson" and bras["label"] == "isp-gw" and "the ISP side (AC-Name bras-demo)" in bras["notes"][0]
assert src["02:00:00:00:60:01"]["kinds"] == ["pppoe-client"] and src["02:00:00:00:30:03"]["vlans"] == [10]
assert "ipv6-router" in src["02:00:00:00:70:01"]["kinds"]
rc, out, err = run(["listen", "--seconds", "2"])  # the default route's interface
assert rc == 0 and CAP[-1][0][-1] == "en0" and "00:30:88:00:00:01  [isp-gw] Ericsson  1 frame(s)  pppoe-server" in out
assert "    LLDP: chassis id 02:00:00:00:10:01, port id ge-0/0/1, system name edge-sw-01" in out, out
# without -v (tcpdump's short form): the LLDP system name and the CDP Device-ID are still read
s = netid.Survey()
for line in open(os.path.join(HERE, "fixtures", "tcpdump.txt")):
    s.feed(line)
s.close()
short = {x["mac"]: x for x in s.result(2, {})}
assert short["02:00:00:00:10:01"]["lldp"] == {"system_name": "edge-sw-01"}
assert short["02:00:00:00:11:01"]["cdp"] == {"device_id": "switch-cdp"}
# tcpdump fails before any frame: an error, exit 1
netid.run_capture = lambda argv, seconds, on_line: (1, "tcpdump: en9: No such device exists\n")
rc, out, err = run(["listen", "--iface", "en9", "--seconds", "1"])
assert rc == 1 and "No such device exists" in err
netid.run_capture, netid.is_root = forbid, (lambda: False)

# --- scan: mDNS and SSDP answers -------------------------------------------------------------------------------------------


def name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".") if p) + b"\0"


def rr(owner, typ, rdata):
    return name(owner) + struct.pack("!HHIH", typ, 1, 120, len(rdata)) + rdata


def answer(*records):
    return struct.pack("!6H", 0, 0x8400, 0, len(records), 0, 0) + b"".join(records)


def txt(**kv):
    return b"".join(bytes([len(s)]) + s for s in ("%s=%s" % x for x in kv.items()) for s in [s.encode()])


inst = "printer-0001._ipp._tcp.local"
UDP.clear()
UDP[("224.0.0.251", 5353)] = [
    ("192.168.31.30", answer(rr("_services._dns-sd._udp.local", 12, name("_ipp._tcp.local")),
                             rr("_services._dns-sd._udp.local", 12, name("_demo-svc._tcp.local")),
                             rr("_ipp._tcp.local", 12, name(inst)),
                             rr(inst, 33, struct.pack("!HHH", 0, 0, 631) + name("printer-0001.local")),
                             rr(inst, 16, txt(ty="Demo Laser 100", usb_MFG="DemoPrint", note="x")),
                             rr("printer-0001.local", 1, bytes([192, 168, 31, 30])))),
    ("192.168.31.31", b"\x00\x00\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00\xc0\x0c")]  # a pointer loop: ignored
UDP[("239.255.255.250", 1900)] = [("192.168.31.40", b"HTTP/1.1 200 OK\r\nSERVER: Linux UPnP/1.0 Demo/1\r\n"
                                                    b"LOCATION: http://192.168.31.40:5000/desc.xml\r\nST: upnp:rootdevice\r\n"
                                                    b"\r\n")]
HTTP[("192.168.31.40", 5000, "/desc.xml")] = (200, {}, b"<root><friendlyName>Living room TV</friendlyName>"
                                                       b"<manufacturer>Demo TV Co</manufacturer>"
                                                       b"<modelName>TV-55</modelName></root>")
CMDS[("arp", "-n", "192.168.31.30")] = "? (192.168.31.30) at 2:0:0:0:0:30 on en0 ifscope [ethernet]\n"
CMDS[("arp", "-n", "192.168.31.31")] = ""
CMDS[("arp", "-n", "192.168.31.40")] = "? (192.168.31.40) at 3c:7:54:0:0:40 on en0 ifscope [ethernet]\n"
client.save_labels({"02:00:00:00:00:30": "printer"})
rc, d, out, err = jj(["scan", "--wait", "1"])
by = {x["ip"]: x for x in d["responders"]}
p, tv = by["192.168.31.30"], by["192.168.31.40"]
assert rc == 0 and p["name"] == "printer-0001" and p["model"] == "Demo Laser 100" and p["vendor"] == "DemoPrint", p
assert p["mac"] == "02:00:00:00:00:30" and p["label"] == "printer" and p["services"] == ["_ipp._tcp.local"]
assert p["found_by"] == ["mdns"] and p["hosts"] == ["printer-0001.local"] and "note" not in p["txt"]
assert tv["name"] == "Living room TV" and tv["model"] == "TV-55" and tv["vendor"] == "Demo TV Co" and tv["found_by"] == ["ssdp"]
assert by["192.168.31.31"]["name"] is None
mdns_q = [c for c in UDP["calls"] if c[0] == "224.0.0.251"]
assert len(mdns_q) == 2 and all(c[3] for c in UDP["calls"][-3:]) and b"_demo-svc" in mdns_q[1][2], mdns_q
assert [c[:2] for c in UDP["calls"][-3:]] == [("224.0.0.251", 5353), ("224.0.0.251", 5353), ("239.255.255.250", 1900)]
rc, out, err = run(["scan", "--wait", "1"])
assert "192.168.31.30   02:00:00:00:00:30 printer  DemoPrint" in out and "mdns" in out, out
assert netid.dns_parse(b"\x00" * 5) == [] and netid.dns_parse(os.urandom(64)) is not None
assert run(["scan", "--wait", "0.1"])[0] == 2
UDP.clear()
rc, out, err = run(["scan", "--wait", "1"])
assert rc == 0 and "no mDNS or SSDP responder" in out


def deaf(dest, port, payload, wait, multicast=False):
    raise OSError(65, "No route to host")


netid.udp_query = deaf
rc, d, out, err = jj(["scan", "--wait", "1"])
assert rc == 0 and len(d["errors"]) == 2 and "No route to host" in d["errors"][0]
netid.udp_query = fake_udp

# --- modem: well-known addresses, route-aware timeouts, alias commands printed, not run ----------------------------------
CMDS.clear()
CMDS[("route", "-n", "get", "default")] = ROUTE % ("192.168.31.1", "en0")
CMDS[("route", "-n", "get", "192.168.100.1")] = "   route to: 192.168.100.1\n  interface: en1\n"
for ip in ("192.168.1.1", "192.168.0.1", "10.0.0.138", "192.168.1.254"):
    CMDS[("route", "-n", "get", ip)] = ROUTE % ("192.168.31.1", "en0")
HTTP.clear()
HTTP[("192.168.100.1", 80, "/")] = (200, {"server": "modem-httpd"}, b"<title>Cable Modem Demo</title>")
RAN.clear()
rc, d, out, err = jj(["modem"])
rows = {x["ip"]: x for x in d["addresses"]}
assert rc == 0 and rows["192.168.100.1"]["answered"] and rows["192.168.100.1"]["title"] == "Cable Modem Demo"
assert rows["192.168.100.1"]["route"] == "direct on en1" and rows["192.168.100.1"]["timeout_s"] == netid.MODEM_TIMEOUT
assert rows["192.168.1.1"]["route"] == "via 192.168.31.1" and rows["192.168.1.1"]["timeout_s"] == netid.QUICK_TIMEOUT
assert not rows["192.168.1.1"]["answered"] and d["alias_commands"]["macos"]["add"] == \
    "sudo ifconfig en0 alias 192.168.100.100 255.255.255.0"
assert d["alias_commands"]["linux"]["remove"] == "sudo ip addr del 192.168.100.100/24 dev en0"
assert RAN and all(c[:3] == ["route", "-n", "get"] for c in RAN), RAN  # only route lookups: nothing configured
CMDS[("ipconfig", "getoption", "en1", "router")] = ""  # en1 has no router: the modem's segment
CMDS[("route", "-n", "get", "-ifscope", "en1", "default")] = "route: writing to routing socket: not in table\n"
rc, out, err = run(["modem", "--iface", "en1"])
assert "sudo ifconfig en1 alias" in out and 'HTTP 200, Server modem-httpd, title "Cable Modem Demo"' in out
discover.PLATFORM = "linux"
CMDS.clear()
CMDS[("ip", "-4", "route", "show", "default")] = "default via 192.168.1.1 dev eth0\n"
CMDS[("ip", "-4", "route", "get", "192.168.100.1")] = "192.168.100.1 via 192.168.1.1 dev eth0\n"
for ip in ("192.168.1.1", "192.168.0.1", "10.0.0.138", "192.168.1.254"):
    CMDS[("ip", "-4", "route", "get", ip)] = "%s via 192.168.1.1 dev eth0\n" % ip
CMDS[("ip", "-4", "route", "get", "192.168.1.1")] = "192.168.1.1 dev eth0\n"
HTTP.clear()
HTTP[("192.168.1.1", 80, "/")] = (200, {}, b"<title>Home Router</title>")
rc, d, out, err = jj(["modem"])
rows = {x["ip"]: x for x in d["addresses"]}
assert rows["192.168.1.1"]["is_gateway"] and rows["192.168.1.1"]["answered"] and d["iface"] == "eth0"
assert "(this host's default gateway, not a separate modem)" in run(["modem"])[1]
discover.PLATFORM = "darwin"

# --- units: a factory RN06's guessed WAN MAC; vendors -------------------------------------------------------------------
assert discover.wan_mac_guess("Xiaomi_00a1", "RN06") == "44:F7:70:70:00:A1"
assert discover.wan_mac_guess("rn06_minet_00b2", None) == "44:F7:70:70:00:B2"
assert discover.wan_mac_guess("xx99_minet_0001", "XX99") is None and discover.wan_mac_guess("Xiaomi_00a1", None) is None
assert discover.wan_mac_guess("Office", "RN06") is None
F.candidates = [{"mac": "02:00:00:00:05:10", "ssid": "Xiaomi_00A1", "hardware": "RN06", "rssi": -41, "inited": 0}]
client.save_labels({"44:F7:70:70:00:A1": "annex"})
rc, d, out, err = jj(R + ["units"])
fac = d["units"][-1]
assert fac["wan_mac_guess"] == "44:F7:70:70:00:A1" and "a guess" in fac["wan_mac_guess_note"] and fac["label"] == "annex"
assert "WAN MAC guess 44:F7:70:70:00:A1" in run(R + ["units"])[1]
F.candidates = []
pw = client.password_path(F.url)
os.makedirs(os.path.dirname(pw), mode=0o700, exist_ok=True)
with open(pw, "w") as f:
    f.write(PASSWORD)
os.chmod(pw, 0o600)
rc, d, out, err = jj(R + ["devices"])
assert rc == 0 and all("vendor" in x for x in d["devices"]) and d["devices"][0]["vendor"] is None  # 02:... is local
rc, d, out, err = jj(R + ["nearby"])
assert all("wan_mac_guess" in n for n in d["networks"])
F.stop()
print("netid checks ok (python %s)" % sys.version.split()[0])
