"""Offline checks of every read and write against the fake router: output fields, secrets never shown, unexpected
reply shapes, and for each write the plan / dry run / no confirmation / declined / applied+verified / not verified
paths."""
import json
import os
import subprocess
import threading
import sys

import _env
from _env import CONFIG, ROOT, run
from fakerouter import CALLER_MAC, PASSWORD, PPPOE_SECRET, SSID, WIFI_SECRET, FakeRouter

from xiaomi_router import client, commands

fake = FakeRouter().start()
R = ["--router", fake.url]


def j(argv, **kw):
    rc, out, err = run(R + ["--json"] + argv, **kw)
    assert "Traceback" not in err, err
    return rc, (json.loads(out) if out.strip() else None), err


# --- reads without login -----------------------------------------------------------------------------------------
_env.reset_config()
rc, d, err = j(["status"])
assert rc == 0 and d["hardware"] == "RN06" and d["firmware"] == "2.0.83" and d["login_hash"] == "sha256", d
assert d["mesh"] == {"nodes": 3, "satellites": 2} and d["session"] == "none" and d["system"] is None
assert not os.path.exists(CONFIG), "status created the config dir"
rc, out, err = run(R + ["status"])
assert rc == 0 and "Xiaomi Router BE3600" in out and "not logged in" in out
rc, d, err = j(["mesh"])
assert rc == 0 and [n["role"] for n in d["nodes"]] == ["main", "satellite", "satellite"]
assert d["nodes"][1]["ssid"] == SSID and d["nodes"][1]["link"] == "wireless" and d["nodes"][0]["clients"] == 2
rc, out, err = run(R + ["mesh"])
assert rc == 0 and "mesh_node_0002" in out and "wired link" in out
assert not os.path.exists(CONFIG) and fake.login_attempts == 0
# commands that need a session, with none and nothing stored: exit 4, nothing sent
for argv in (["devices"], ["wan"], ["wifi"], ["portfwd"], ["dhcp", "list"], ["upnp"]):
    rc, out, err = run(R + argv)
    assert rc == 4 and "not logged in" in err and fake.login_attempts == 0, (argv, rc, err)

# --- log in, then the reads that need a session -----------------------------------------------------------------
assert run(R + ["login"], tty=True, password=PASSWORD)[0] == 0
rc, d, err = j(["status"])
assert rc == 0 and d["session"] == "valid" and d["system"]["uptime_s"] == 93784 and d["system"]["devices_online"] == 7
rc, d, err = j(["devices"])
dv = {x["name"]: x for x in d["devices"]}
assert rc == 0 and list(dv) == ["nas", "Owner phone", "tv", "laptop", "Node one", "Node two"], list(dv)
# the main router's own clients: its MAC is lan_info's, not devicelist's top-level `mac` (the asking host's)
assert dv["laptop"]["node"] == "Xiaomi_TEST" and dv["laptop"]["node_ip"] == "192.168.31.1", dv["laptop"]
assert dv["laptop"]["node_match"] == "prefix" and CALLER_MAC.lower() not in json.dumps(d).lower()
assert d["connection_source"] == "router" and fake.sent("misystem/devicelist")[-1][2] == {"mlo": "1"}
assert dv["nas"]["connection"] == "wired" and dv["Owner phone"]["connection"] == "5G" and dv["tv"]["connection"] == "2.4G"
assert dv["Node one"]["connection"] == "mesh" and dv["Node one"]["is_ap"] and not dv["nas"]["is_ap"]
assert dv["nas"]["ips"] == ["192.168.31.20"] and dv["nas"]["online_s"] == 3600
# nodes: a client's parent is a node radio MAC (last octet differs from the node's own entry); wired has none
assert dv["nas"]["node"] is None and dv["nas"]["node_match"] is None
assert dv["Owner phone"]["node"] == "mesh_node_0001" and dv["Owner phone"]["node_ip"] == "192.168.31.2"
assert dv["Owner phone"]["node_match"] == "prefix"
assert dv["tv"]["node"] is None and dv["tv"]["node_match"] is None  # a parent no node entry matches
rc, out, err = run(R + ["devices"])
assert rc == 0 and "Owner phone" in out and "01:00:00" in out and "NODE" in out and "mesh_node_0001" in out, out
nas_line = next(x for x in out.splitlines() if x.startswith("nas "))
assert nas_line.split()[3:5] == ["wired", "-"], nas_line
assert next(x for x in out.splitlines() if x.startswith("tv ")).split()[3:5] == ["2.4G", "?"]
# the typeDict is read from the router's home page once per router and firmware, then cached (mode 600)
tdp = os.path.join(CONFIG, "typedict.json")
assert os.path.exists(tdp) and os.stat(tdp).st_mode & 0o777 == 0o600
homes = lambda: len(fake.sent("web/home"))
n = homes()
assert j(["devices"])[1]["connection_source"] == "cache" and homes() == n
fake.rom = "2.0.99"  # another firmware: read again
assert j(["devices"])[1]["connection_source"] == "router" and homes() == n + 1
fake.rom = "2.0.83"
# older pages write the keys bare or quoted: the same mapping
os.remove(tdp)
saved_home = fake.pages["home"]
fake.pages["home"] = "<script>var typeDict = {mesh:0, wired:1, '2g':2, '5g':3, guest:7};</script>"
rc, d, err = j(["devices"])
assert d["connection_source"] == "router" and {x["name"]: x for x in d["devices"]}["nas"]["connection"] == "wired", d
fake.pages["home"] = saved_home
# a page without typeDict: the old published mapping, marked with ? (and not cached)
os.remove(tdp)
saved_home = fake.pages["home"]
fake.pages["home"] = "<script>$.get('/cgi-bin/luci/;stok=%(stok)s/api/misystem/devicelist')</script>"
rc, d, err = j(["devices"])
dv = {x["name"]: x for x in d["devices"]}
assert d["connection_source"] == "published", d
assert all(x["connection_source"] == "published" for x in d["devices"]) and not os.path.exists(tdp)
assert dv["Owner phone"]["connection"] == "guest?" and dv["tv"]["connection"] == "5G?", dv
fake.pages["home"] = saved_home
# matching a parent to a node, including the unsure cases
mk = lambda *macs: [{"mac": m, "name": "n%d" % i, "ip": ""} for i, m in enumerate(macs)]
nodes = mk("02:00:00:00:03:10", "02:00:00:00:03:20", "02:00:00:00:04:10")
assert commands.match_node("02:00:00:00:03:10", nodes)[1] == "exact"
assert commands.match_node("02:00:00:00:04:18", nodes) == (nodes[2], "prefix")
assert commands.match_node("02:00:00:00:03:1c", nodes) == (nodes[1], "nearest")
assert commands.match_node("02:00:00:00:03:18", nodes) == (None, "unsure")
assert commands.match_node("02:00:00:00:09:18", nodes) == (None, None)
assert commands.match_node("not a mac", nodes) == (None, None)
# a router page never leaks the token through `devices`/`endpoints` output
assert client.load_session(fake.url) not in j(["devices"])[1].__str__()
for argv in (["wan"], ["--json", "wan"]):
    rc, out, err = run(R + argv)
    assert rc == 0 and PPPOE_SECRET not in out + err and "user@isp" not in out, out
rc, d, err = j(["wan"])
assert d["source"] == "xqnetwork/pppoe_status" and d["type"] == "pppoe" and d["status"] == 2
assert d["ipv4"] == [{"ip": "203.0.113.7", "mask": "255.255.255.255"}]
assert d["gateway"] == "203.0.113.1" and d["dns"] == ["203.0.113.53", "203.0.113.54"]
fake.override = {"xqnetwork/pppoe_status": '{"code": 1, "msg": "no such api"}'}  # older firmware: wan_info
rc, d, err = j(["wan"])
assert rc == 0 and d["source"] == "xqnetwork/wan_info" and d["uptime_s"] == 3600 and d["link"] == 1, d
assert d["ipv4"] == [{"ip": "203.0.113.7", "mask": "255.255.255.255"}] and "no such api" in d["fallback_from"]
rc, out, err = run(R + ["wan"])
assert rc == 0 and PPPOE_SECRET not in out + err and "uptime 01:00:00" in out
fake.override = {}
for argv in (["wifi"], ["--json", "wifi"]):
    rc, out, err = run(R + argv)
    assert rc == 0 and WIFI_SECRET not in out + err, "Wi-Fi password shown"
rc, d, err = j(["wifi"])
assert [(w["band"], w["enabled"], w["password_set"]) for w in d["networks"]] == \
    [("2.4G", True, True), ("5G/6G", True, True), ("2.4G", False, True)] and d["band_steering"] is True
assert all(set(w) == {"ifname", "ssid", "enabled", "band", "channel", "bandwidth", "encryption", "hidden", "txpwr",
                      "password_set"} for w in d["networks"])
for shape in ("flat", "nested"):
    fake.pf_shape = shape
    rc, d, err = j(["portfwd", "list"])
    assert rc == 0 and d["rules"][0] == {"name": "nas-https", "type": "port", "proto": "tcp", "dest_ip": "192.168.31.20",
                                         "port": 8443, "dest_port": 443}, (shape, d)
    assert d["rules"][1] == {"name": "game", "type": "range", "proto": "udp", "dest_ip": "192.168.31.21",
                             "port": 27000, "to_port": 27010}, d
rc, out, err = run(R + ["portfwd"])
assert rc == 0 and "8443 -> 192.168.31.20:443" in out and "27000-27010" in out
rc, d, err = j(["dhcp"])
assert rc == 0 and d["reservations"] == [{"name": "nas", "mac": "02:00:00:00:00:20", "ip": "192.168.31.20"}]
rc, d, err = j(["upnp"])
assert rc == 0 and d["enabled"] is False and d["mappings"] == []
assert fake.writes() == [], fake.writes()

# --- unexpected replies: a clear error naming the endpoint, no traceback --------------------------------------------
cases = [("misystem/devicelist", '{"code":0,"list":"oops"}', ["devices"], 1, "misystem/devicelist: unexpected reply"),
         ("xqnetwork/wifi_detail_all", "[1, 2]", ["wifi"], 1, "xqnetwork/wifi_detail_all: unexpected reply"),
         ("xqnetwork/macbind_info", '{"code":0,"list":[1,2]}', ["dhcp"], 1, "xqnetwork/macbind_info: unexpected"),
         ("misystem/devicelist", '{"code":1523,"msg":"boom"}', ["devices"], 1, "code 1523: boom"),
         ("misystem/devicelist", "not json", ["devices"], 1, "misystem/devicelist: unexpected reply (not JSON)"),
         ("misystem/devicelist", "<html>login</html>", ["devices"], 4, "login page"),
         ("misystem/topo_graph", '{"code":0,"graph":{"name":"x","leafs":"y"}}', ["mesh"], 1, "misystem/topo_graph"),
         ("xqsystem/init_info", '{"code":"x"}', ["status"], 1, "xqsystem/init_info: unexpected reply"),
         ("xqsystem/portforward", '{"code":0,"list":{"a":1}}', ["portfwd"], 1, "xqsystem/portforward?ftype=1")]
for ep, body, argv, code, text in cases:
    fake.override = {ep: body}
    rc, out, err = run(R + argv)
    assert rc == code and text in err and "Traceback" not in err, (ep, rc, err)
    assert fake.url + "/cgi-bin/luci/;stok" not in err  # the URL with the token is never printed
fake.override = {"xqnetwork/pppoe_status": '{"code":0,"ip":[1]}', "xqnetwork/wan_info": '{"code":0,"info":[1]}'}
rc, out, err = run(R + ["wan"])
assert rc == 1 and "xqnetwork/pppoe_status: unexpected reply" in err and "xqnetwork/wan_info: unexpected" in err, err
fake.override = {}
rc, out, err = run(["--router", "http://127.0.0.1:1", "status"])
assert rc == 6 and "did not answer" in err, (rc, err)
assert run(["--router", "ftp://x", "status"])[0] == 2
assert run(R + ["portfwd", "add", "x", "99999", "192.168.31.5"])[0] == 2
assert run(R + ["portfwd", "add", "x", "8080", "198.51.100.8"])[0] == 2
# a public address (built here: the tree holds no real one) is refused by _lan_ip itself, before anything is read
PUBLIC = ".".join(str(n) for n in (11, 22, 33, 44))
fake.log.clear()
rc, out, err = run(R + ["portfwd", "add", "x", "8080", PUBLIC])
assert rc == 2 and "is not a LAN address (a private IPv4 address" in err and fake.log == [], (rc, err, fake.log)
try:
    commands._lan_ip(PUBLIC)
    raise AssertionError("a public address was taken as a LAN address")
except commands.UsageError as e:
    assert "not a LAN address" in str(e)
assert run(R + ["dhcp", "add", "zz", "192.168.31.5"])[0] == 2
assert run(R + ["reboot", "--wait", "-1"])[0] == 2
assert fake.writes() == []


# --- writes ------------------------------------------------------------------------------------------------------
def write_paths(argv, check_applied, check_untouched):
    """dry run, no terminal, declined, applied (verified), applied but not verified."""
    rc, d, err = j(argv + ["--dry-run"])
    assert rc == 0 and d["dry_run"] and d["applied"] is False and d["plan"]["requests"], (argv, rc, d, err)
    rc, d, err = j(argv)
    assert rc == 3 and d["plan"] and d["applied"] is False and "--yes" in err, (argv, rc, err)
    rc, out, err = run(R + argv, tty=True, answer="n")
    assert rc == 1 and "not confirmed" in out and "Apply? [y/N]" in err, (argv, rc, out, err)
    assert fake.writes() == [] and check_untouched(), argv
    fake.noop_writes = True
    rc, d, err = j(argv + ["--yes"])
    assert rc == 1 and d["applied"] and d["verified"] is False, (argv, rc, d)
    assert check_untouched()
    fake.noop_writes = False
    fake.log.clear()
    rc, out, err = run(R + argv, tty=True, answer="y")
    assert rc == 0 and "verified: " in out and check_applied(), (argv, rc, out, err)
    w = fake.writes()
    fake.log.clear()
    return w


fake.log.clear()
has = lambda port, proto: any(r["srcport"] == port and r["proto"] == proto for r in fake.pf)
w = write_paths(["portfwd", "add", "web", "8080", "192.168.31.50", "--to", "80"], lambda: has(8080, 1),
                lambda: not has(8080, 1))
assert [x[1] for x in w] == ["xqsystem/add_redirect", "xqsystem/redirect_apply"] and w[0][0] == "POST"
assert w[0][2] == {"name": "web", "proto": "1", "sport": "8080", "ip": "192.168.31.50", "dport": "80"}, w
# a port that is already forwarded (also inside a range): refused, nothing sent
for argv in (["portfwd", "add", "dup", "8443", "192.168.31.9", "--yes"],
             ["portfwd", "add", "dup", "27005", "192.168.31.9", "--proto", "both", "--yes"]):
    rc, out, err = run(R + argv)
    assert rc == 1 and "already forwarded" in err and fake.writes() == [], (argv, err)
assert run(R + ["portfwd", "add", "udp-ok", "8443", "192.168.31.9", "--proto", "udp", "--yes"])[0] == 0
fake.log.clear()
w = write_paths(["portfwd", "rm", "8080"], lambda: not has(8080, 1), lambda: has(8080, 1))
assert [(x[1], x[2]) for x in w] == [("xqsystem/delete_redirect", {"port": "8080", "proto": "1"}),
                                     ("xqsystem/redirect_apply", {})], w
rc, out, err = run(R + ["portfwd", "rm", "8443", "--proto", "udp", "--yes"])  # only the udp rule
assert rc == 0 and has(8443, 1) and not has(8443, 2), (rc, err)
fake.log.clear()
rc, out, err = run(R + ["portfwd", "rm", "27000", "--yes"])  # a range rule, by its first port
assert rc == 0 and fake.pf_range == [] and fake.sent("xqsystem/delete_redirect")[0][2] == {"port": "27000",
                                                                                         "proto": "2"}
for argv in (["portfwd", "rm", "9999", "--yes"], ["portfwd", "rm", "8443", "--proto", "udp", "--yes"]):
    fake.log.clear()
    rc, out, err = run(R + argv)
    assert rc == 1 and "no port forward" in err and fake.writes() == [], (argv, err)
assert run(R + ["portfwd", "rm", "0", "--yes"])[0] == 2 and fake.writes() == []
# batching: --no-apply saves without redirect_apply; `portfwd apply` applies once; the plan warns about the restart
fake.log.clear()
n0 = fake.applies
rc, d, err = j(["portfwd", "add", "a", "8081", "192.168.31.50", "--no-apply", "--yes"])
assert rc == 0 and d["verified"] and "--no-apply" in d["plan"]["note"] and fake.applies == n0, (d, fake.applies)
rc, d, err = j(["portfwd", "rm", "8081", "--no-apply", "--yes"])
assert rc == 0 and [x[1] for x in fake.writes()] == ["xqsystem/add_redirect", "xqsystem/delete_redirect"]
rc, out, err = run(R + ["portfwd", "add", "b", "8082", "192.168.31.50", "--dry-run"])
assert rc == 0 and "WARNING: redirect_apply restarts the router firewall" in out, out
rc, out, err = run(R + ["portfwd", "apply"], tty=True, answer="y")
assert rc == 0 and "about 20 s" in err and "verified: " in out and fake.applies == n0 + 1, (out, err)
assert run(R + ["portfwd", "apply"])[0] == 3 and fake.applies == n0 + 1
# the firewall restart cuts the next requests (no reply at all): the read-back waits and still verifies
commands_mod = sys.modules["xiaomi_router.commands"]
fake.apply_drop = 3
rc, d, err = j(["portfwd", "add", "c", "8083", "192.168.31.50", "--yes"])
assert rc == 0 and d["verified"] is True and fake.drop == 0, (rc, d, err)
commands_mod.SETTLE = 0.05
fake.apply_drop = 1000
rc, d, err = j(["portfwd", "rm", "8083", "--yes"])
assert rc == 1 and d["applied"] and d["verified"] is False and "did not answer" in d["check"], (rc, d, err)
fake.drop = fake.apply_drop = 0
commands_mod.SETTLE = 30.0
assert not has(8083, 1)
fake.log.clear()

# endpoints: the api/... paths of the router's own pages, never the token
rc, d, err = j(["endpoints", "prosetting/nat", "web/home", "prosetting/none"])
assert rc == 0 and [p["page"] for p in d["pages"]] == ["prosetting/nat", "home", "prosetting/none"]
nat = {e["api"]: e["name"] for e in d["pages"][0]["endpoints"]}
assert nat == {"xqsystem/portforward": "getRedirect", "xqsystem/add_redirect": "addPort",
               "xqsystem/redirect_apply": "applyRedirect", "xqnetwork/lan_info": None}, nat
assert d["pages"][1]["endpoints"] == [{"api": "misystem/devicelist", "name": None}] and "HTTP 404" in d["pages"][2]["error"]
rc, out, err = run(R + ["endpoints"])
token = client.load_session(fake.url)
assert rc == 0 and token not in out + err and "stok" not in out and "addPort" in out, out
assert run(R + ["endpoints", "../x"])[0] == 2
fake.expire()
rc, out, err = run(R + ["endpoints", "home"])
assert rc == 4 and "web/home: the session has expired" in err, err
assert run(R + ["login"], tty=True, password=PASSWORD)[0] == 0
assert fake.writes() == []
assert run(R + ["portfwd", "add", "tmp", "9999", "192.168.31.78", "--yes", "--no-apply"])[0] == 0
assert run(R + ["portfwd", "rm", "9999", "--yes", "--no-apply"])[0] == 0
deletes = fake.sent("xqsystem/delete_redirect")
assert fake.pf and [x[2] for x in deletes] == [{"port": "9999", "proto": "1"}], deletes
# the apply-time guard: a delete without a valid port (which would wipe every rule) is never sent
saved = (commands._port, commands._pf_list)
fake.log.clear()
commands._port = lambda text, name: 0
commands._pf_list = lambda r: {"rules": [{"name": "x", "type": "port", "proto": "tcp", "port": 0, "dest_ip": "192.168.31.9",
                                          "dest_port": 9}]}
rc, out, err = run(R + ["portfwd", "rm", "9", "--yes"])
commands._port, commands._pf_list = saved
assert rc == 1 and "refusing" in err and fake.sent("xqsystem/delete_redirect") == [] and fake.writes() == [], (rc, err)
assert run(R + ["portfwd", "rm", "0", "--yes"])[0] == 2 and fake.writes() == []

# --- port ranges: add_range_redirect (from the router's own 2.0.61 page), rm by the range's first port --------------
fake.log.clear()
hasr = lambda f, t, proto: any(x["fport"] == f and x["tport"] == t and x["proto"] == proto for x in fake.pf_range)
w = write_paths(["portfwd", "add", "vms", "40000-40010", "192.168.31.50"], lambda: hasr(40000, 40010, 1),
                lambda: not hasr(40000, 40010, 1))
assert [x[1] for x in w] == ["xqsystem/add_range_redirect", "xqsystem/redirect_apply"] and w[0][0] == "POST", w
assert list(w[0][2].items()) == [("name", "vms"), ("proto", "1"), ("fport", "40000"), ("tport", "40010"),
                                 ("ip", "192.168.31.50")], w  # the page's fields, in its order
rc, d, err = j(["portfwd", "add", "vms2", "40100-40110", "192.168.31.50", "--proto", "both", "--dry-run"])
assert rc == 0 and d["plan"]["requests"] == ["POST xqsystem/add_range_redirect name=vms2 proto=3 fport=40100 "
                                             "tport=40110 ip=192.168.31.50", "POST xqsystem/redirect_apply"], d
assert "verified live on RN06 2.0.61" in d["plan"]["note"] and d["plan"]["unit"].startswith(fake.url + " = routerId"), d
TARGET = "TARGET UNIT: %s = routerId %s" % (fake.url, fake.router_id)
assert TARGET in run(R + ["portfwd", "add", "vms2", "40100-40110", "192.168.31.50", "--dry-run"])[1]
rc, d, err = j(["portfwd", "list"])
assert {"name": "vms", "type": "range", "proto": "tcp", "dest_ip": "192.168.31.50", "port": 40000,
        "to_port": 40010} in d["rules"], d
# refused before anything is sent: overlap (single or range, same or both protocols), --to, port 0, A >= B, an
# address outside the router's LAN, a LAN the router does not report
fake.log.clear()
for argv, code, text in ((["8440-8450", "192.168.31.9"], 1, "overlap what is already forwarded: nas-https"),
                         (["40005-40020", "192.168.31.9"], 1, "already forwarded: vms tcp 40000-40010"),
                         (["39990-40000", "192.168.31.9", "--proto", "both"], 1, "already forwarded: vms"),
                         (["40005", "192.168.31.9"], 1, "is already forwarded: vms"),
                         (["40200-40210", "192.168.31.9", "--to", "80"], 2, "--to is for a single port"),
                         (["0-10", "192.168.31.9"], 2, "from 1 to 65535"), (["0", "192.168.31.9"], 2, "1 to 65535"),
                         (["40210-40200", "192.168.31.9"], 2, "needs A < B"), (["5-5", "192.168.31.9"], 2, "A < B"),
                         (["65530-65536", "192.168.31.9"], 2, "1 to 65535"), (["40-", "192.168.31.9"], 2, "range end"),
                         (["40200-40210", "10.0.0.9"], 2, "outside the router's LAN 192.168.31.0/24"),
                         (["9000", "10.0.0.5"], 2, "outside the router's LAN")):
    rc, out, err = run(R + ["portfwd", "add", "x"] + argv + ["--yes"])
    assert rc == code and text in err and fake.writes() == [], (argv, rc, err)
assert run(R + ["portfwd", "add", "u", "40000-40010", "192.168.31.9", "--proto", "udp", "--dry-run"])[0] == 0
fake.override = {"xqnetwork/lan_info": '{"code":0,"info":{}}'}
rc, out, err = run(R + ["portfwd", "add", "x", "40200-40210", "192.168.31.9", "--yes"])
fake.override = {}
assert rc == 1 and "did not report its LAN address" in err and fake.writes() == [], err
# rm: a port inside a range but not its first is refused, naming the range; A-B must match a range exactly
for argv, text in ((["40005"], "inside the range vms tcp 40000-40010"), (["40005"], "`portfwd rm 40000`"),
                   (["40000-40009"], "no port forward with external ports 40000-40009"),
                   (["40000", "--proto", "udp"], "no port forward with external port 40000/udp")):
    rc, out, err = run(R + ["portfwd", "rm"] + argv + ["--yes"])
    assert rc == 1 and text in err and fake.writes() == [], (argv, err)
w = write_paths(["portfwd", "rm", "40000"], lambda: not hasr(40000, 40010, 1), lambda: hasr(40000, 40010, 1))
assert [(x[1], x[2]) for x in w] == [("xqsystem/delete_redirect", {"port": "40000", "proto": "1"}),
                                     ("xqsystem/redirect_apply", {})], w
# --no-apply, rm A-B, then `portfwd apply`
n0 = fake.applies
assert run(R + ["portfwd", "add", "vms", "40000-40010", "192.168.31.50", "--no-apply", "--yes"])[0] == 0
assert run(R + ["portfwd", "rm", "40000-40010", "--no-apply", "--yes"])[0] == 0 and not hasr(40000, 40010, 1)
assert [(x[1], x[2]["fport"] if "fport" in x[2] else x[2]) for x in fake.writes()] == [
    ("xqsystem/add_range_redirect", "40000"), ("xqsystem/delete_redirect", {"port": "40000", "proto": "1"})]
assert run(R + ["portfwd", "apply", "--yes"])[0] == 0 and fake.applies == n0 + 1
# a tcp single inside a udp range stays removable by itself; inside the range for udp is refused
assert run(R + ["portfwd", "add", "g", "41000-41010", "192.168.31.21", "--proto", "udp", "--no-apply", "--yes"])[0] == 0
assert run(R + ["portfwd", "add", "s", "41005", "192.168.31.22", "--no-apply", "--yes"])[0] == 0
assert run(R + ["portfwd", "rm", "41005", "--no-apply", "--yes"])[0] == 0 and not has(41005, 1) and hasr(41000, 41010, 2)
fake.log.clear()
rc, out, err = run(R + ["portfwd", "rm", "41005", "--proto", "udp", "--yes"])
assert rc == 1 and "inside the range g udp 41000-41010" in err and fake.writes() == [], err
assert run(R + ["portfwd", "rm", "41000", "--yes"])[0] == 0 and fake.pf_range == []
# the router's own address, the LAN's network and broadcast addresses are not devices: refused
fake.log.clear()
for ip, text in (("192.168.31.1", "the router's own LAN address"), ("192.168.31.0", "network address"),
                 ("192.168.31.255", "broadcast address")):
    for port in ("42000-42010", "42000"):
        rc, out, err = run(R + ["portfwd", "add", "x", port, ip, "--yes"])
        assert rc == 2 and text in err and fake.writes() == [], (ip, port, rc, err)
# a listed rule this CLI cannot read (no port, a range without its end, an unknown protocol): refused, named
for pf, rng, name in (([{"name": "weird", "proto": 4, "srcport": 46000, "ip": "192.168.31.9", "dport": 1}], [], "weird"),
                      ([{"name": "noport", "proto": 1, "srcport": None, "ip": "192.168.31.9", "dport": 1}], [], "noport"),
                      ([], [{"name": "noend", "proto": 2, "fport": 45000, "tport": None, "ip": "192.168.31.9"}], "noend")):
    saved_pf = (list(fake.pf), list(fake.pf_range))
    fake.pf += pf
    fake.pf_range += rng
    for port in ("43000-43010", "43000"):
        rc, out, err = run(R + ["portfwd", "add", "x", port, "192.168.31.50", "--yes"])
        assert rc == 1 and "cannot read" in err and "'%s'" % name in err and fake.writes() == [], (name, port, err)
    fake.pf, fake.pf_range = saved_pf
# rm P where P starts both a single rule and a range (other protocols): --proto or P-B, nothing sent until then
assert run(R + ["portfwd", "add", "r", "47000-47010", "192.168.31.21", "--proto", "udp", "--no-apply", "--yes"])[0] == 0
assert run(R + ["portfwd", "add", "s", "47000", "192.168.31.22", "--no-apply", "--yes"])[0] == 0
fake.log.clear()
rc, out, err = run(R + ["portfwd", "rm", "47000", "--yes"])
assert rc == 2 and "starts both a single rule and a range" in err and "`portfwd rm 47000-47010`" in err, err
assert fake.writes() == []
assert TARGET in run(R + ["portfwd", "rm", "47000-47010", "--dry-run"])[1]
assert run(R + ["portfwd", "rm", "47000", "--proto", "tcp", "--no-apply", "--yes"])[0] == 0 and not has(47000, 1)
assert hasr(47000, 47010, 2)
assert run(R + ["portfwd", "rm", "47000", "--yes"])[0] == 0 and not hasr(47000, 47010, 2)  # only the range is left
# the apply-time guard for a range: a listed range whose first port reads as 0 is never sent as port=0
saved = (commands._port, commands._pf_list)
fake.log.clear()
commands._port = lambda text, name: 0
commands._pf_list = lambda r: {"rules": [{"name": "x", "type": "range", "proto": "udp", "port": 0, "to_port": 10,
                                          "dest_ip": "192.168.31.9"}]}
rc, out, err = run(R + ["portfwd", "rm", "9", "--yes"])
commands._port, commands._pf_list = saved
assert rc == 1 and "refusing" in err and fake.sent("xqsystem/delete_redirect") == [] and fake.writes() == [], (rc, err)

binds = lambda: {b["mac"].upper(): b["ip"] for b in fake.binds}
w = write_paths(["dhcp", "add", "02-00-00-00-00-aa", "192.168.31.60", "--name", "printer"],
                lambda: binds().get("02:00:00:00:00:AA") == "192.168.31.60",
                lambda: "02:00:00:00:00:AA" not in binds())
assert w[0][1] == "xqnetwork/mac_bind" and json.loads(w[0][2]["data"]) == [
    {"mac": "02:00:00:00:00:AA", "ip": "192.168.31.60", "name": "printer"}], w
for argv, text in ((["dhcp", "add", "02:00:00:00:00:aa", "192.168.31.61", "--yes"], "already has a reservation"),
                   (["dhcp", "add", "02:00:00:00:00:bb", "192.168.31.60", "--yes"], "already reserved"),
                   (["dhcp", "rm", "02:00:00:00:00:cc", "--yes"], "no DHCP reservation")):
    rc, out, err = run(R + argv)
    assert rc == 1 and text in err and fake.writes() == [], (argv, err)
w = write_paths(["dhcp", "rm", "02:00:00:00:00:AA"], lambda: "02:00:00:00:00:AA" not in binds(),
                lambda: "02:00:00:00:00:AA" in binds())
assert [(x[1], x[2]) for x in w] == [("xqnetwork/mac_unbind", {"mac": "02:00:00:00:00:AA"})], w

w = write_paths(["upnp", "on"], lambda: fake.upnp_on, lambda: not fake.upnp_on)
assert [(x[1], x[2]) for x in w] == [("xqsystem/upnp_switch", {"switch": "1"})], w
rc, d, err = j(["upnp", "on"])
assert rc == 0 and d["applied"] is False and fake.writes() == []  # already on: nothing sent
rc, out, err = run(R + ["upnp"])
assert rc == 0 and "UPnP: on, 1 mapping(s)" in out and "exPort=3074" in out
w = write_paths(["upnp", "off"], lambda: not fake.upnp_on, lambda: fake.upnp_on)
assert [(x[1], x[2]) for x in w] == [("xqsystem/upnp_switch", {"switch": "0"})], w

# reboot: verified when init_info goes away and answers again
rc, d, err = j(["reboot", "--dry-run"])
assert rc == 0 and d["plan"]["requests"] == ["GET xqsystem/reboot client=web"] and fake.reboots == 0
assert j(["reboot"])[0] == 3 and fake.reboots == 0
rc, d, err = j(["reboot", "--yes", "--wait", "5"])
assert rc == 0 and d["verified"] is True and fake.reboots == 1, (rc, d, err)
assert fake.sent("xqsystem/reboot")[0][:3] == ("GET", "xqsystem/reboot", {"client": "web"})
assert run(R + ["login"], tty=True, password=PASSWORD)[0] == 0  # the reboot ended the session
rc, d, err = j(["reboot", "--yes", "--wait", "0"])
assert rc == 0 and d["verified"] is None and fake.reboots == 2
rc, out, err = run(R + ["login"], tty=True, password=PASSWORD)  # still restarting: nothing posted
assert rc == 1 and "HTTP 503" in err and fake.login_attempts == 3, (rc, err)
fake.down = 0
assert run(R + ["login"], tty=True, password=PASSWORD)[0] == 0
fake.reboot_down = 0
rc, d, err = j(["reboot", "--yes", "--wait", "1"])
assert rc == 1 and d["verified"] is False and "kept answering" in d["check"], d

# --- devices --find / --node, mesh --clients, watch, endpoints --grep, wan mode, status health --------------------------
_env.reset_config()
pwf = client.password_path(fake.url)
os.makedirs(os.path.dirname(pwf), mode=0o700)
with open(pwf, "w") as f:
    f.write(PASSWORD)
os.chmod(pwf, 0o600)
rc, d, err = j(["devices", "--find", "PHONE"])
assert rc == 0 and [x["name"] for x in d["devices"]] == ["Owner phone"] and d["filter"]["find"] == "PHONE"
assert [x["name"] for x in j(["devices", "--find", "192.168.31.20"])[1]["devices"]] == ["nas"]
assert [x["name"] for x in j(["devices", "--find", "02:00:00:00:00:31"])[1]["devices"]] == ["tv"]
rc, d, err = j(["devices", "--node", "mesh_node_0001"])
assert rc == 0 and [x["name"] for x in d["devices"]] == ["Owner phone"]
assert [x["name"] for x in j(["devices", "--node", "192.168.31.2"])[1]["devices"]] == ["Owner phone"]
rc, out, err = run(R + ["devices", "--node", "nope"])
assert rc == 2 and "mesh_node_0001" in err, err
rc, out, err = run(R + ["devices", "--find", "zzz"])
assert rc == 0 and "no device matches" in out
rc, d, err = j(["mesh", "--clients"])
nd = {n["name"]: n for n in d["nodes"]}
assert rc == 0 and nd["mesh_node_0001"]["mac"] == "02:00:00:00:01:10" and nd["Xiaomi_TEST"]["mac"] == "02:00:00:00:00:01"
assert [x["name"] for x in nd["mesh_node_0001"]["devices"]] == ["Owner phone"] and nd["mesh_node_0001"]["link"] == "wireless"
assert [x["name"] for x in nd["Xiaomi_TEST"]["devices"]] == ["laptop"]  # the main router's own Wi-Fi client
assert [x["name"] for x in d["wired"]] == ["nas"] and [x["name"] for x in d["unmatched"]] == ["tv"]
rc, out, err = run(R + ["mesh", "--clients"])
assert rc == 0 and "wireless backhaul" in out and "mac 02:00:00:00:01:10" in out and "wired (port not reported)" in out \
    and "node unknown or unsure" in out and "Owner phone" in out, out
assert "Xiaomi_TEST  192.168.31.1  main  (mac 02:00:00:00:00:01, 1 client(s))" in out and CALLER_MAC not in out, out
# watch: one session for every poll; appears, gone, timeout
assert run(R + ["watch", "nas", "--wait", "1", "--interval", "0.05"])[0] == 0  # already there
fake.hidden = {"02:00:00:00:00:20"}
rc, out, err = run(R + ["--json", "watch", "nas", "--wait", "0.3", "--interval", "0.05"])
assert rc == 1 and json.loads(out)["state"] == "timeout" and "not on the network" in json.loads(out)["error"]
logins = fake.login_attempts


def later(fn, delay):
    threading.Timer(delay, fn).start()


later(lambda: fake.hidden.clear(), 0.3)
rc, out, err = run(R + ["--json", "watch", "192.168.31.20", "--wait", "10", "--interval", "0.05"])
w = json.loads(out)
assert rc == 0 and w["state"] == "appeared" and w["device"]["name"] == "nas" and fake.login_attempts == logins, (rc, out)
later(lambda: fake.hidden.add("02:00:00:00:00:20"), 0.3)
rc, out, err = run(R + ["watch", "02-00-00-00-00-20", "--gone", "--wait", "10", "--interval", "0.05"])
assert rc == 0 and "gone" in out, (rc, out)
fake.hidden.clear()
polls = len(fake.sent("misystem/devicelist"))
fake.expire()  # a 401 mid-watch: one re-login, then the watch goes on
fake.hidden = {"02:00:00:00:00:20"}
later(lambda: fake.hidden.clear(), 0.3)
rc, out, err = run(R + ["watch", "nas", "--wait", "10", "--interval", "0.05"])
assert rc == 0 and fake.login_attempts == logins + 1 and "appeared" in out, (rc, out, err)
fake.expire()  # a second expiry in the same run: stopped, not logged in again
fake.accept_tokens = False
rc, out, err = run(R + ["watch", "nas", "--wait", "10", "--interval", "0.05"])
assert rc == 4 and fake.login_attempts == logins + 2, (rc, err)
fake.accept_tokens = True
assert run(R + ["watch", "nas", "--wait", "-1"])[0] == 2 and run(R + ["watch", "x", "--interval", "0"])[0] == 2
assert run(R + ["login"], tty=True)[0] == 0
# endpoints --grep: code around matches, every session token masked (also in JSON), bad input refused
tok = client.load_session(fake.url)
rc, out, err = run(R + ["endpoints", "home", "--grep", "typeDict|devicelist", "--context", "1"])
assert rc == 0 and tok not in out + err and "stok=***" in out and "typeDict" in out and "stok=" + tok not in out, out
rc, out, err = run(R + ["--json", "endpoints", "home", "--grep", "devicelist"])
d = json.loads(out)
assert rc == 0 and tok not in out and any(x["match"] for x in d["pages"][0]["lines"])
fake.pages["home"] = "x = '%s';\nvar url = '/cgi-bin/luci/;stok=%%(stok)s/api/a';" % ("ab" * 20)
rc, out, err = run(R + ["endpoints", "home", "--grep", "x|url"])
assert rc == 0 and "ab" * 20 not in out and tok not in out and "***" in out, out
fake.pages["home"] = saved_home_page = None or fake.pages["home"]
assert run(R + ["endpoints", "home", "--grep", "("])[0] == 2 and run(R + ["endpoints", "home", "--grep", "a", "--context", "99"])[0] == 2
rc, out, err = run(R + ["endpoints", "home"])  # the plain listing masks too
assert rc == 0 and tok not in out + err
# wan in words, status health
rc, d, err = j(["wan"])
assert d["mode"] == "PPPoE" and d["link_state"] == "up" and PPPOE_SECRET not in json.dumps(d) and "user@isp" not in json.dumps(d)
rc, out, err = run(R + ["wan"])
assert "mode:     PPPoE" in out and "(ISP side)" in out and PPPOE_SECRET not in out
rc, d, err = j(["status"])
assert rc == 0 and d["summary"]["wan_up"] is True and d["summary"]["port_forwards"] == len(fake.pf) + len(fake.pf_range)
assert d["summary"]["mesh"] == {"nodes": 3, "wired": 1, "wireless": 1} and d["summary"]["upnp"] is fake.upnp_on
rc, out, err = run(R + ["status"])
assert out.startswith("health:   fw 2.0.83 \u00b7 up 1d 02:03:04") and "WAN up" in out and "mesh 3 nodes (1 wired, 1 wireless)" in out \
    and "UPnP " in out, out
fake.expire()
rc, out, err = run(R + ["status"])  # an expired session: no health line, no login
assert rc == 0 and "health:" not in out and "expired" in out
assert run(R + ["login"], tty=True)[0] == 0

# a write that changes something else too is NOT VERIFIED; so is one that failed after a request went out
class Sneaky(FakeRouter):
    def ep_xqsystem_add_redirect(self, p):
        r = FakeRouter.ep_xqsystem_add_redirect(self, p)
        self.pf = [x for x in self.pf if x["name"] != "nas-https"]  # a side effect on another rule
        return r

    def ep_xqnetwork_mac_bind(self, p):
        r = FakeRouter.ep_xqnetwork_mac_bind(self, p)
        self.binds = self.binds[1:] + self.binds[-1:]  # the first reservation is gone
        return r

    def ep_xqnetwork_mac_unbind(self, p):
        r = FakeRouter.ep_xqnetwork_mac_unbind(self, p)
        self.binds = []  # every reservation is gone, not just the one asked for
        return r


sn = Sneaky().start()
S = ["--router", sn.url, "--json"]
_env.reset_config()
pwf = client.password_path(sn.url)
os.makedirs(os.path.dirname(pwf), mode=0o700)
with open(pwf, "w") as f:
    f.write(PASSWORD)
os.chmod(pwf, 0o600)
rc, out, err = run(S + ["portfwd", "add", "web", "8080", "192.168.31.50", "--yes"])
d = json.loads(out)
assert rc == 1 and d["applied"] is True and d["verified"] is False and "other entries changed" in d["check"], (rc, d)
rc, out, err = run(S + ["dhcp", "add", "02:00:00:00:00:aa", "192.168.31.60", "--yes"])
d = json.loads(out)
assert rc == 1 and d["applied"] is True and d["verified"] is False and "other entries changed" in d["check"], (rc, d)
sn.binds = [{"name": "nas", "mac": "02:00:00:00:00:20", "ip": "192.168.31.20"},
            {"name": "x", "mac": "02:00:00:00:00:21", "ip": "192.168.31.21"}]
rc, out, err = run(S + ["dhcp", "rm", "02:00:00:00:00:21", "--yes"])
d = json.loads(out)
assert rc == 1 and d["verified"] is False, (rc, d)
sn.stop()
part = FakeRouter().start()
with open(client.password_path(part.url), "w") as f:
    f.write(PASSWORD)
os.chmod(client.password_path(part.url), 0o600)
part.override["xqsystem/redirect_apply"] = json.dumps({"code": 9, "msg": "busy"})
rc, out, err = run(["--router", part.url, "--json", "portfwd", "add", "web", "8080", "192.168.31.50", "--yes"],)
d = json.loads(out) if out.strip() else None
assert rc == 1 and d and d["applied"] is True and d["verified"] is False and "already sent" in d["error"], (rc, out, err)
assert any(x["srcport"] == 8080 for x in part.pf)  # the first request did change the router
part.override.clear()
part.override["xqsystem/add_redirect"] = json.dumps({"code": 9, "msg": "no"})  # refused outright: nothing applied
rc, out, err = run(["--router", part.url, "--json", "portfwd", "add", "web2", "8081", "192.168.31.50", "--yes"])
assert rc == 1 and "answered code 9" in err and out.strip() == "", (rc, out, err)
part.override.clear()
# text from the router is data: control characters never reach the terminal
part.override["xqsystem/upnp"] = json.dumps({"code": 0, "status": 1, "list": [
    {"name": "evil\x1b[2J\nfake line", "protocol": "TCP", "exPort": "1", "inPort": "1", "ip": "192.168.31.9"}]})
rc, out, err = run(["--router", part.url, "upnp"])
assert rc == 0 and "\x1b" not in out and out.count("\n") == 2 and "evil?[2J?fake line" in out, repr(out)
part.stop()
assert commands._int(float("inf")) is None and commands._int("1e999", 7) == 7 and commands._int("12") == 12

# global options after the command, and the installed entry points
assert run(["status", "--router", fake.url, "--json"])[0] == 0
env = dict(os.environ, XIAOMI_ROUTER_CONFIG_DIR=os.path.join(_env.TMP, "e2e"))
for exe in ("xiaomi-router", "xr"):
    p = subprocess.run([sys.executable, "-I", "-B", os.path.join(ROOT, "bin", exe), "--router", fake.url, "--json",
                        "status"], capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL, timeout=60)
    assert p.returncode == 0 and json.loads(p.stdout)["hardware"] == "RN06", (exe, p.returncode, p.stderr)
fake.stop()
assert client.DEFAULT_ROUTER == "http://192.168.31.1"
print("offline checks ok (python %s)" % sys.version.split()[0])
