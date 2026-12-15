"""Offline checks of `label`, `units`, `where` and the labels in `devices` / `mesh`, against the fake router. The
gateway and ARP commands are faked by replacing `discover.run_command` (an unexpected argv fails the test) and the
gateway's address by replacing `discover._gateway_router`: no real `route`, `arp`, `ip` or router is ever used."""
import json
import os
import sys

import _env
from _env import run
from fakerouter import CALLER_MAC, PASSWORD, FakeRouter

from xiaomi_router import client, discover
from xiaomi_router.client import Router


def jj(argv, **kw):
    rc, out, err = run(["--json"] + argv, **kw)
    assert "Traceback" not in err, err
    return rc, (json.loads(out) if out.strip() else None), out, err


def pw_for(fake, text=PASSWORD):
    path = client.password_path(fake.url)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, 0o600)


def authed(fake):
    """Requests that carried a session token (anything but the public init_info / topo_graph / login)."""
    return [x for x in fake.log if x[1] not in ("xqsystem/init_info", "misystem/topo_graph", "xqsystem/login", "web")]


_env.reset_config()
F = FakeRouter().start()
R = ["--router", F.url]

# --- label ------------------------------------------------------------------------------------------------------------
rc, out, err = run(["label"])
assert rc == 0 and "no labels yet" in out
rc, d, out, err = jj(["label", "02-00-00-00-00-01", "A"])
assert rc == 0 and d["applied"] and d["verified"] and d["mac"] == "02:00:00:00:00:01" and d["previous"] is None, d
assert os.stat(client.labels_path()).st_mode & 0o777 == 0o600 and os.stat(_env.CONFIG).st_mode & 0o777 == 0o700
assert json.load(open(client.labels_path())) == {"02:00:00:00:00:01": "A"}
assert not [n for n in os.listdir(_env.CONFIG) if ".tmp" in n]  # written by rename
rc, out, err = run(["label", "2:0:0:0:1:10", "B", "--dry-run"])  # macOS arp form; a dry run writes nothing
assert rc == 0 and "dry run: nothing written" in out and "02:00:00:00:01:10" in out
assert json.load(open(client.labels_path())) == {"02:00:00:00:00:01": "A"}
assert run(["label", "02:00:00:00:01:10", "X"])[0] == 0
rc, out, err = run(["label", "02:00:00:00:01:10", "B"])
assert rc == 0 and "label 02:00:00:00:01:10 as B (was X)" in out and "verified: labels.json has 02:00:00:00:01:10 = B" in out
rc, d, out, err = jj(["label", "02:00:00:00:01:10", "B"])
assert rc == 0 and d["previous"] == "B" and d["label"] == "B" and d["verified"]
for bad in (["label", "nope", "A"], ["label", "02:00:00:00:00:01", ""], ["label", "02:00:00:00:00:01", "x" * 33],
            ["label", "02:00:00:00:00:01", "a\x1b[31m"], ["label", "02:00:00:00:00:01"],
            ["label", "02:00:00:00:00:01", "A", "B"], ["label", "rm", "zz"]):
    assert run(bad)[0] == 2, bad
assert run(["label", "rm", "02:00:00:00:99:99"])[0] == 1
assert run(["label", "02:00:00:00:00:30", "P"])[0] == 0
rc, d, out, err = jj(["label", "list"])
assert rc == 0 and [x["label"] for x in d["labels"]] == ["A", "B", "P"], d
rc, d, out, err = jj(["label", "rm", "02:00:00:00:00:30", "--dry-run"])
assert rc == 0 and d["dry_run"] and "02:00:00:00:00:30" in client.load_labels()
rc, d, out, err = jj(["label", "rm", "02:00:00:00:00:30"])
assert rc == 0 and d["verified"] and d["previous"] == "P" and "02:00:00:00:00:30" not in client.load_labels()
assert F.log == []  # labels never touch a router
with open(client.labels_path(), "w") as f:
    f.write("not json")
assert client.load_labels() == {} and run(["label", "list"])[0] == 0  # an unreadable file is no labels
client.save_labels({"02:00:00:00:00:01": "A", "02:00:00:00:01:10": "B"})
assert discover.C._label_of(client.load_labels(), None, "02:00:00:00:01:10") == "B"

# --- units without a session: public endpoints only, never a login ---------------------------------------------------
pw_for(F)  # a stored password exists: units must still not log in
rc, d, out, err = jj(R + ["units"])
assert rc == 0 and d["session"] == "none" and F.login_attempts == 0 and authed(F) == [], (d, F.log)
u = d["units"]
assert [x["role"] for x in u] == ["main", "satellite", "satellite"], u
assert u[0]["hardware"] == "RN06" and u[0]["firmware"] == "2.0.83" and u[0]["country"] == "TW" and u[0]["inited"] is True
assert u[0]["model"] == "Xiaomi Router BE3600" and u[0]["lan_mac"] is None and u[0]["wan_ip"] is None
assert [x["backhaul"] for x in u[1:]] == ["wireless", "wired"] and [x["name"] for x in u[1:]] == ["mesh_node_0001",
                                                                                                  "mesh_node_0002"]
assert all(x["label"] is None for x in u)  # no MACs without a session
rc, out, err = run(R + ["units"])
assert rc == 0 and "no saved session" in out and "backhaul wireless (band not reported)" in out and "LAN MAC" in out
# factory units nearby, from init_info mesh_nodes
F.candidates = [{"mac": "02:00:00:00:05:10", "ssid": "xx99_minet_0001", "hardware": "RN06", "rssi": -41, "inited": 0}]
assert run(["label", "02:00:00:00:05:10", "annex"])[0] == 0
rc, d, out, err = jj(R + ["units"])
fac = d["units"][-1]
# its mesh_nodes MAC is not its sticker / LAN MAC (live: another last octet): seen_mac, never lan_mac
assert fac["role"] == "factory" and fac["lan_mac"] is None and fac["seen_mac"] == "02:00:00:00:05:10", fac
assert fac["ssid"] == "xx99_minet_0001" and fac["lan_mac_source"] is None and "not the sticker MAC" in fac["seen_mac_source"]
assert fac["rssi"] == -41 and fac["inited"] is False and fac["label"] == "annex" and "mesh_nodes" in fac["seen_mac_source"]
rc, out, err = run(R + ["units"])
assert "\nannex factory" in out and "setup Wi-Fi xx99_minet_0001, rssi -41" in out, out
assert " 02:00:00:00:05:10* " in out and "\n* as init_info mesh_nodes reports it, not the sticker MAC" in out, out
F.candidates = []

# --- units with a saved session: LAN and WAN MACs, WAN, labels by either MAC; still no login -------------------------
assert run(R + ["login"])[0] == 0 and F.login_attempts == 1
F.leaf_version = "2.0.83"
rc, d, out, err = jj(R + ["units"])
u = {x["name"]: x for x in d["units"]}
main, sat1, sat2 = u["Xiaomi_TEST"], u["mesh_node_0001"], u["mesh_node_0002"]
assert rc == 0 and d["session"] == "valid" and F.login_attempts == 1, d
assert main["lan_mac"] == "02:00:00:00:00:01" and main["wan_mac"] == "02:00:00:00:00:0F" and main["label"] == "A"
assert main["wan_mode"] == "PPPoE" and main["wan_ip"] == "203.0.113.7" and "lan_info" in main["lan_mac_source"]
assert sat1["lan_mac"] == "02:00:00:00:01:10" and sat1["label"] == "B" and sat1["firmware"] == "2.0.83"
assert sat1["backhaul"] == "wireless" and sat2["backhaul"] == "wired" and sat2["wan_mac"] is None
assert sat1["parent"] == "Xiaomi_TEST"
rc, out, err = run(R + ["units"])
assert "WAN PPPoE 203.0.113.7, WAN MAC 02:00:00:00:00:0F" in out and "no saved session" not in out, out
# wan_info (the only source of the WAN MAC) fails while pppoe_status works: said so, the WAN still shown
F.override["xqnetwork/wan_info"] = '{"code": 1523, "msg": "no"}'
rc, d, out, err = jj(R + ["units"])
assert rc == 0 and d["units"][0]["wan_mac"] is None and d["units"][0]["wan_ip"] == "203.0.113.7"
assert any(e.startswith("WAN MAC not reported (xqnetwork/wan_info") for e in d["errors"]), d["errors"]
del F.override["xqnetwork/wan_info"]
# long labels are shown whole
client.save_labels({"02:00:00:00:00:01": "office-1", "02:00:00:00:01:10": "office-2"})
rc, out, err = run(R + ["units"])
assert "\noffice-1 main" in out and "\noffice-2 satellite" in out and out.startswith("LABEL    ROLE"), out
# a label on the WAN MAC names the unit too (the ISP side sees the WAN MAC)
client.save_labels({"02:00:00:00:00:0F": "A-wan"})
rc, d, out, err = jj(R + ["units"])
assert d["units"][0]["label"] == "A-wan"
client.save_labels({"02:00:00:00:00:01": "A", "02:00:00:00:01:10": "B"})
# the session expired: reported, no login
F.expire()
rc, d, out, err = jj(R + ["units"])
assert rc == 0 and d["session"] == "expired" and F.login_attempts == 1 and d["units"][0]["lan_mac"] is None
rc, out, err = run(R + ["units"])
assert "saved session expired" in out
assert run(R + ["login"])[0] == 0 and F.login_attempts == 2
# pointed at a satellite (its topo_graph is that node only), a factory unit, a topo_graph that fails
F.override["misystem/topo_graph"] = json.dumps({"code": 0, "graph": {"name": "mesh_node_0001", "ip": "192.168.31.2",
                                                                     "hardware": "RN06", "mode": 3, "leafs": []}})
assert jj(R + ["units"])[1]["units"][0]["role"] == "satellite"
F.override["misystem/topo_graph"] = '{"code": 1, "msg": "no"}'
rc, d, out, err = jj(R + ["units"])
assert rc == 0 and d["units"][0]["role"] is None and d["errors"], d
del F.override["misystem/topo_graph"]
F.inited = 0
rc, d, out, err = jj(R + ["units"])
assert d["units"][0]["role"] == "factory" and d["units"][0]["inited"] is False
F.inited = 1
# the backhaul band, when topo_graph or the satellite's devicelist entry names one
assert discover._backhaul("wireless", "5G") == "5G" and discover._backhaul("5g", None) == "5G"
assert discover._backhaul("wired", None) == "wired" and discover._backhaul(None, "wired?") == "wired"
assert discover._backhaul("wireless", "mesh") == "wireless" and discover._backhaul(None, None) is None

# --- labels in devices and mesh -----------------------------------------------------------------------------------------
client.save_labels({})
rc, out, err = run(R + ["devices"])
assert rc == 0 and out.startswith("NAME ") and "LABEL" not in out  # no labels: the table is unchanged
before = len(F.sent("misystem/devicelist"))
assert run(R + ["mesh"])[0] == 0 and len(F.sent("misystem/devicelist")) == before  # no labels: mesh stays public
client.save_labels({"02:00:00:00:00:01": "A", "02:00:00:00:01:10": "B", "02:00:00:00:00:30": "P"})
rc, d, out, err = jj(R + ["devices"])
dv = {x["name"]: x for x in d["devices"]}
assert dv["Owner phone"]["label"] == "P" and dv["nas"]["label"] is None and dv["Node one"]["label"] == "B"
rc, out, err = run(R + ["devices"])
assert out.startswith("LABEL NAME ") and "\nP     Owner phone" in out and "\n-     nas" in out, out
rc, d, out, err = jj(R + ["mesh"])
assert [n["label"] for n in d["nodes"]] == ["A", "B", None] and d["nodes"][1]["mac"] == "02:00:00:00:01:10"
rc, out, err = run(R + ["mesh"])
assert "(label B, wireless link" in out and "(label A, " in out, out
rc, d, out, err = jj(R + ["mesh", "--clients"])
assert [n["label"] for n in d["nodes"]] == ["A", "B", None] and d["nodes"][1]["devices"][0]["label"] == "P"
rc, out, err = run(R + ["mesh", "--clients"])
assert "label B, wireless backhaul" in out and "[P] Owner phone" in out, out
rc, d, out, err = jj(R + ["whois", "phone"])
assert d["device"]["label"] == "P"
# plain mesh with labels but no session: still public only, labels empty, no login
client.drop_session(F.url)
n_log, n_login = len(F.log), F.login_attempts
rc, d, out, err = jj(R + ["mesh"])
assert rc == 0 and all(n["label"] is None for n in d["nodes"]) and F.login_attempts == n_login
assert [x[1] for x in F.log[n_log:]] == ["misystem/topo_graph"], F.log[n_log:]
assert run(R + ["login"])[0] == 0

# --- units --all: every router in routers.json, one row per unit (merged by LAN MAC) ----------------------------------
rc, out, err = run(["units", "--all"])
assert rc == 2 and "routers.json" in err
G = FakeRouter().start()  # a satellite added to routers.json by its own address: its view is that node only
G.override["misystem/topo_graph"] = json.dumps({"code": 0, "graph": {"name": "mesh_node_0001", "ip": "192.168.31.2",
                                                                     "hardware": "RN06", "mode": 3, "leafs": []}})
G.override["misystem/devicelist"] = json.dumps({"code": 0, "mac": CALLER_MAC, "list": []})  # the asking host's
G.override["xqnetwork/lan_info"] = json.dumps({"code": 0, "info": {"mac": "02:00:00:00:01:10", "ipv4": [
    {"ip": "192.168.31.2", "mask": "255.255.255.0"}]}})  # the satellite's own MAC
pw_for(G)
assert run(["--router", G.url, "login"])[0] == 0
assert run(["routers", "add", "main", F.url])[0] == 0 and run(["routers", "add", "sat", G.url])[0] == 0
assert run(["routers", "add", "gone", "http://127.0.0.1:9"])[0] == 0  # nothing listens there
logins = (F.login_attempts, G.login_attempts)
rc, d, out, err = jj(["units", "--all"])
assert rc == 0 and (F.login_attempts, G.login_attempts) == logins, (rc, err)
by = {x["name"]: x for x in d["routers"]}
assert by["main"]["role"] == "main" and by["sat"]["role"] == "satellite" and by["gone"]["exit_code"] == 6
sat = [x for x in d["units"] if x["lan_mac"] == "02:00:00:00:01:10"]
assert len(sat) == 1 and sat[0]["role"] == "satellite" and sat[0]["router_name"] == "main" and sat[0]["label"] == "B"
assert sat[0]["country"] == "TW" and sat[0]["model"] == "Xiaomi Router BE3600"  # filled in from the satellite's view
assert [x["role"] for x in d["units"]] == ["main", "satellite", "satellite"], d["units"]
rc, out, err = run(["units", "--all"])
assert out.startswith("FROM ") and "gone (http://127.0.0.1:9): router http://127.0.0.1:9 did not answer" in out, out
assert run(["units", "--all", "--via", "example-host"])[0] == 2
for n in ("main", "sat"):
    run(["routers", "rm", n])
rc, d, out, err = jj(["units", "--all"])
assert rc == 6 and d["units"] == [] and d["routers"][0]["name"] == "gone"
run(["routers", "rm", "gone"])
G.stop()

# --- where: macOS commands --------------------------------------------------------------------------------------------
CMDS, CALLS = {}, []


def fake_run(argv):
    CALLS.append(list(argv))
    assert tuple(argv) in CMDS, argv  # a command the test did not expect: fail rather than run anything
    return CMDS[tuple(argv)]


GW = {}  # gateway IP -> the URL that answers for it in this test (nothing else is ever contacted)
discover.run_command = fake_run
discover._gateway_router = lambda ip, timeout: Router(GW.get(ip, "http://127.0.0.1:9"), timeout)
real_platform = discover.PLATFORM
discover.PLATFORM = "darwin"
ROUTE = ("   route to: default\ndestination: default\n       mask: default\n    gateway: %s\n  interface: %s\n"
         "      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  "
         "hopcount      mtu     expire\n       0         0         0         0         0         0      1500         0\n")
CMDS[("route", "-n", "get", "default")] = ROUTE % ("192.168.31.1", "en0")
CMDS[("arp", "-n", "192.168.31.1")] = "? (192.168.31.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n"
GW["192.168.31.1"] = F.url
client.save_labels({"02:00:00:00:00:01": "A", "44:F7:70:00:00:0F": "A"})
n_login = F.login_attempts
rc, d, out, err = jj(["where"])
assert rc == 0 and d["xiaomi"] is True and F.login_attempts == n_login, (rc, d, err)
g, un = d["gateway"], d["unit"]
assert g == {"ip": "192.168.31.1", "iface": "en0", "mac": "02:00:00:00:00:01", "label": "A",
             "vendor": "private / randomized MAC (locally administered): no vendor information",
             "registry_name": None, "kind": "xiaomi", "kind_note": "a Xiaomi unit"}, g
assert un["hardware"] == "RN06" and un["firmware"] == "2.0.83" and un["country"] == "TW" and un["inited"] is True
assert un["factory"] is False and un["lan_mac"] == "02:00:00:00:00:01" and un["label"] == "A"
assert F.sent("xqsystem/init_info")[-1][0] == "GET" and not [c for c in CALLS if c[0] not in ("route", "arp")]
rc, out, err = run(["where"])
assert "gateway:  192.168.31.1 on en0, MAC 02:00:00:00:00:01 (label A)" in out and "set up (inited 1)" in out, out
assert "unit:     Xiaomi Router BE3600 (RN06), firmware 2.0.83, country TW, name Xiaomi_TEST" in out
assert run(["routers", "add", "home", "http://192.168.31.1"])[0] == 0
assert jj(["where"])[1]["gateway"]["registry_name"] == "home"
run(["routers", "rm", "home"])
# --arp: the ARP table with labels and Xiaomi OUIs; incomplete, broadcast and multicast entries left out
CMDS[("arp", "-an")] = ("? (192.168.31.1) at 2:0:0:0:0:1 on en0 ifscope [ethernet]\n"
                        "? (192.168.31.20) at 2:0:0:0:0:20 on en0 ifscope [ethernet]\n"
                        "? (192.168.31.9) at (incomplete) on en0 ifscope [ethernet]\n"
                        "? (192.168.31.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]\n"
                        "? (233.252.0.1) at 1:0:5e:7c:0:1 on en0 ifscope permanent [ethernet]\n"
                        "? (203.0.113.9) at 3c:7:54:0:0:1 on en1 ifscope [ethernet]\n"
                        "? (203.0.113.7) at 44:f7:70:0:0:f on en1 ifscope [ethernet]\n")
rc, d, out, err = jj(["where", "--arp"])
arp = {e["ip"]: e for e in d["arp"]}
assert rc == 0 and list(arp) == ["192.168.31.1", "192.168.31.20", "203.0.113.7", "203.0.113.9"], list(arp)
assert arp["192.168.31.1"]["gateway"] and arp["192.168.31.1"]["label"] == "A" and not arp["192.168.31.1"]["xiaomi"]
assert arp["203.0.113.7"]["xiaomi"] and arp["203.0.113.7"]["mac"] == "44:F7:70:00:00:0F" and arp["203.0.113.7"]["label"] == "A"
assert arp["203.0.113.9"]["vendor"] == "Apple" and not arp["203.0.113.9"]["xiaomi"] and arp["192.168.31.20"]["private_mac"]
assert "switch behind it" in d["arp_note"]
rc, out, err = run(["where", "--arp"])
assert "203.0.113.7     44:F7:70:00:00:0F en1     yes    A     Xiaomi" in out, out
assert "(gateway)" in out and "look at the cables" in out
# --iface: the DHCP router option, else the route of that interface; a gateway that is not a Xiaomi router
CMDS[("ipconfig", "getoption", "en1", "router")] = "203.0.113.1\n"
CMDS[("arp", "-n", "203.0.113.1")] = "? (203.0.113.1) at 3c:7:54:0:0:1 on en1 ifscope [ethernet]\n"
rc, d, out, err = jj(["where", "--iface", "en1"])
assert rc == 0 and d["xiaomi"] is False and d["unit"] is None and d["gateway"]["ip"] == "203.0.113.1", d
assert d["gateway"]["vendor"] == "Apple" and "not a Xiaomi router" in d["error"]
rc, out, err = run(["where", "--iface", "en1"])
assert "not a Xiaomi router" in out and "MAC vendor: Apple" in out
CMDS[("ipconfig", "getoption", "en2", "router")] = ""
CMDS[("route", "-n", "get", "-ifscope", "en2", "default")] = ROUTE % ("192.168.31.1", "en2")
assert jj(["where", "--iface", "en2"])[1]["gateway"]["iface"] == "en2"
# a gateway that answers, but not with MiWiFi's init_info
F.override["xqsystem/init_info"] = "<html>a web page</html>"
rc, d, out, err = jj(["where"])
assert rc == 0 and d["xiaomi"] is False and "not JSON" in d["error"]
del F.override["xqsystem/init_info"]
# a factory unit as the gateway: it redirects to router.miwifi.com, which is followed
U = FakeRouter().start()
U.inited, U.host_redirect = 0, True
GW["192.168.31.1"] = U.url
rc, d, out, err = jj(["where"])
assert rc == 0 and d["unit"]["factory"] is True and d["unit"]["host_header"] == "router.miwifi.com", d
assert "router.miwifi.com" in U.hosts and U.login_attempts == 0 and U.factory_logins == []
assert "FACTORY (inited 0)" in run(["where"])[1]
U.stop()
GW["192.168.31.1"] = F.url
# no default route: exit 1, unless --arp (the table is still listed)
CMDS[("route", "-n", "get", "default")] = "route: writing to routing socket: not in table\n"
rc, out, err = run(["where"])
assert rc == 1 and "no default gateway" in err
rc, d, out, err = jj(["where", "--arp"])
assert rc == 0 and d["gateway"] is None and len(d["arp"]) == 4
# interface names are checked before any command runs
CALLS.clear()
for bad in ("-a", "en0;reboot", "en 0", "x" * 40):
    assert run(["where", "--iface", bad])[0] == 2, bad
assert CALLS == []
assert run(["where", "--via", "example-host"])[0] == 2 and CALLS == []

# --- where: Linux commands --------------------------------------------------------------------------------------------
discover.PLATFORM = "linux"
CMDS.clear()
CMDS[("ip", "-4", "route", "show", "default")] = ("default via 192.168.31.1 dev eth0 proto dhcp src 192.168.31.50 "
                                                  "metric 100\ndefault via 203.0.113.1 dev eth1 metric 200\n")
CMDS[("ip", "-4", "neigh", "show", "192.168.31.1", "dev", "eth0")] = "192.168.31.1 lladdr 02:00:00:00:00:01 REACHABLE\n"
rc, d, out, err = jj(["where"])
assert rc == 0 and d["gateway"]["mac"] == "02:00:00:00:00:01" and d["gateway"]["iface"] == "eth0" and d["xiaomi"]
CMDS[("ip", "-4", "neigh", "show")] = ("192.168.31.1 dev eth0 lladdr 02:00:00:00:00:01 REACHABLE\n"
                                       "192.168.31.9 dev eth0  FAILED\n"
                                       "203.0.113.7 dev eth1 lladdr 44:f7:70:00:00:0f STALE\n")
rc, d, out, err = jj(["where", "--arp"])
assert [(e["ip"], e["iface"], e["xiaomi"]) for e in d["arp"]] == [("192.168.31.1", "eth0", False),
                                                                ("203.0.113.7", "eth1", True)], d["arp"]
CMDS[("ip", "-4", "route", "show", "default", "dev", "eth1")] = "default via 203.0.113.1 proto static metric 200\n"
CMDS[("ip", "-4", "neigh", "show", "203.0.113.1", "dev", "eth1")] = "203.0.113.1 lladdr 3c:07:54:00:00:01 REACHABLE\n"
rc, d, out, err = jj(["where", "--iface", "eth1"])
assert rc == 0 and d["gateway"]["iface"] == "eth1" and d["gateway"]["vendor"] == "Apple" and d["xiaomi"] is False
CMDS[("ip", "-4", "neigh", "show", "dev", "eth1")] = "203.0.113.1 lladdr 3c:07:54:00:00:01 REACHABLE\n"
rc, d, out, err = jj(["where", "--iface", "eth1", "--arp"])
assert [e["iface"] for e in d["arp"]] == ["eth1"] and d["arp"][0]["gateway"]
discover.PLATFORM = "win32"
assert run(["where"])[0] == 2
discover.PLATFORM = real_platform
F.stop()

print("identify checks ok (python %s)" % sys.version.split()[0])
