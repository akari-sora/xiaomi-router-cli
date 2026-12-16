"""Offline check of `xiaomi-router mcp`: drive the server over pipes (JSON-RPC 2.0, one message per line) against the
fake router. Results must be the `--json` objects; write tools only plan without confirm: true; positional strings
may not start with '-'; nothing but JSON-RPC reaches stdout."""
import json
import os
import sys
import threading
import urllib.parse

import _env
from _env import CONFIG
from fakerouter import PASSWORD, WIFI_SECRET, FakeRouter

from xiaomi_router import discover, mcp
from xiaomi_router.client import Router

fake = FakeRouter().start()
# `where` asks this host's route and ARP tables: faked, so no real command runs and no real gateway is asked
WHERE = {("ip", "-4", "route", "show", "default"): "default via 192.168.31.1 dev eth0 proto dhcp metric 100\n",
         ("ip", "-4", "neigh", "show", "192.168.31.1", "dev", "eth0"): "192.168.31.1 lladdr 02:00:00:00:00:01 REACHABLE\n",
         ("ip", "-4", "neigh", "show"): "192.168.31.1 dev eth0 lladdr 02:00:00:00:00:01 REACHABLE\n"}
discover.PLATFORM = "linux"
discover.run_command = lambda argv: WHERE[tuple(argv)]
discover._gateway_router = lambda ip, timeout: Router(fake.url if ip == "192.168.31.1" else "http://127.0.0.1:9", timeout)
from xiaomi_router import netid, oui  # noqa: E402


def _forbid(*a, **k):
    raise AssertionError("a real network call or program was attempted: %r" % (a,))


netid.is_root = lambda: False  # listen: exit 2 with the sudo command; tcpdump never runs
netid.run_capture = oui.fetch = _forbid
netid.http_get = lambda host, port, path, timeout: (200, {"server": "demo"}, b"<title>Demo</title>")
netid.udp_query = lambda dest, port, payload, wait, multicast=False: []
_env.reset_config()
os.makedirs(CONFIG, mode=0o700)
from xiaomi_router import client  # noqa: E402

pw_file = client.password_path(fake.url)
os.makedirs(os.path.dirname(pw_file), mode=0o700, exist_ok=True)
fd = os.open(pw_file, os.O_WRONLY | os.O_CREAT, 0o600)
with os.fdopen(fd, "w") as f:
    f.write(PASSWORD)  # the server logs in by itself, once, with the stored password

r_in, w_in = os.pipe()
r_out, w_out = os.pipe()
server_in, client_out = os.fdopen(r_in, "r", encoding="utf-8"), os.fdopen(w_in, "w", encoding="utf-8")
client_in, server_out = os.fdopen(r_out, "r", encoding="utf-8"), os.fdopen(w_out, "w", encoding="utf-8")
real_stdout = sys.stdout


def serve():
    mcp.serve(server_in, server_out, fake.url, 5.0)
    server_out.close()


t = threading.Thread(target=serve, daemon=True)
t.start()
seq = [0]


def send(obj):
    client_out.write((obj if isinstance(obj, str) else json.dumps(obj)) + "\n")
    client_out.flush()


def rpc(method, params=None):
    seq[0] += 1
    send({"jsonrpc": "2.0", "id": seq[0], "method": method, "params": params or {}})
    line = client_in.readline()
    msg = json.loads(line)  # every line on the protocol stream is JSON
    assert msg["id"] == seq[0], msg
    return msg


def call(name, args=None):
    m = rpc("tools/call", {"name": name, "arguments": args or {}})
    return m.get("result"), m.get("error")


init = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t"}})["result"]
assert init["protocolVersion"] == "2025-06-18" and init["serverInfo"]["name"] == "xiaomi-router-cli"
assert "confirm: true" in init["instructions"]
send({"jsonrpc": "2.0", "method": "notifications/initialized"})
tools = {x["name"]: x for x in rpc("tools/list")["result"]["tools"]}
reads = {"status", "mesh", "credentials_status", "devices", "wan", "wifi", "portfwd_list", "dhcp_list", "upnp_status",
         "endpoints", "mesh_clients", "watch", "endpoints_grep", "lan", "mode", "routers_list", "init_status", "mesh_scan", "candidates", "nearby", "whois", "ports", "topology",
         "units", "where", "label_list", "api_get", "firmware_check", "led_status", "block_list", "bandwidth",
         "qos_status", "oui_lookup", "listen", "scan", "modem", "wan_port_get", "audit", "track", "probe"}
writes = {"portfwd_add", "portfwd_rm", "portfwd_apply", "dhcp_add", "dhcp_rm", "upnp_set", "reboot", "mesh_add",
          "wan_static", "lan_set", "label_set", "label_rm", "diag_export", "led_set", "block", "unblock", "wifi_set",
          "admin_password_set", "config_backup", "bandwidth_test", "oui_update", "wan_port_set"}
assert set(tools) == reads | writes, set(tools)
assert all(tools[n]["annotations"]["readOnlyHint"] and not tools[n]["annotations"]["destructiveHint"] for n in reads)
assert all(not tools[n]["annotations"]["readOnlyHint"] and tools[n]["annotations"]["destructiveHint"] for n in writes)
assert all("confirm" in tools[n]["inputSchema"]["properties"] for n in writes)
assert not any("login" in n or "reset" in n or "shutdown" in n for n in tools)

# reads
res, err = call("status")
st = json.loads(res["content"][0]["text"])
assert not res["isError"] and res["_meta"]["exit_code"] == 0 and st["hardware"] == "RN06"
res, err = call("portfwd_list")
rules = json.loads(res["content"][0]["text"])["rules"]
assert res["_meta"]["exit_code"] == 0 and rules[0]["port"] == 8443 and fake.login_attempts == 1
res, err = call("wifi")
assert res["_meta"]["exit_code"] == 0 and WIFI_SECRET not in res["content"][0]["text"]
res, err = call("credentials_status")
assert PASSWORD not in res["content"][0]["text"] and json.loads(res["content"][0]["text"])["source"] == "file"

# the newer reads: filters, mesh_clients, watch (bounded), endpoints_grep (masked)
res, err = call("devices", {"find": "phone", "node": "192.168.31.2"})
assert [x["name"] for x in json.loads(res["content"][0]["text"])["devices"]] == ["Owner phone"]
res, err = call("devices", {"find": "--yes"})  # a value, not an option
assert res["_meta"]["exit_code"] == 0 and json.loads(res["content"][0]["text"])["devices"] == []
res, err = call("mesh_clients")
assert res["_meta"]["exit_code"] == 0 and json.loads(res["content"][0]["text"])["wired"][0]["name"] == "nas"
res, err = call("watch", {"target": "nas", "timeout": 5, "interval": 1})
assert res["_meta"]["exit_code"] == 0 and json.loads(res["content"][0]["text"])["state"] == "appeared"
res, err = call("watch", {"target": "nothing-like-this", "timeout": 0})
assert res["isError"] and res["_meta"]["exit_code"] == 1
res, err = call("watch", {"target": "nas", "timeout": 171})
assert res is None and "out of range" in err["message"]
res, err = call("watch", {"target": "-x"})
assert res is None and "does not start with '-'" in err["message"]
# wifi_set: radio / band_steering / allow_no_wifi reach the CLI (plan only without confirm); enums enforced
res, err = call("wifi_set", {"band": "5g", "radio": "off", "band_steering": "off"})
assert res is not None and "--radio" not in json.dumps(err or {}), (res, err)
for bad in ({"radio": "maybe"}, {"band_steering": "auto"}, {"allow_no_wifi": "yes"}):
    res, err = call("wifi_set", bad)
    assert res is None and err, bad
assert mcp.TOOLS["wifi_set"][3]({"band": "2g", "radio": "off", "allow_no_wifi": True}) == [
    "wifi", "set", "--band", "2g", "--radio", "off", "--allow-no-wifi", "--dry-run"]
# track: bounded, read-only; targets comma-separated and never an option; probe needs root (the sudo command back)
res, err = call("track", {"targets": "nas,192.168.31.30", "seconds": 10, "every": 10})
d = json.loads(res["content"][0]["text"])
assert res["_meta"]["exit_code"] == 0 and [x["name"] for x in d["devices"]] == ["nas", "Owner phone"], d
for bad in ({"targets": "nas", "seconds": 151}, {"targets": "-x"}, {"targets": "nas,-x"}, {"targets": "a b"},
            {"targets": ",".join("d%d" % i for i in range(9))}):
    res, err = call("track", bad)
    assert res is None and err, bad
res, err = call("probe", {"ip": "192.168.31.30", "seconds": 10})
assert res["isError"] and res["_meta"]["exit_code"] == 2 and "sudo" in res["content"][0]["text"], res
res, err = call("probe", {"ip": "-x"})
assert res is None and "wrong form" in err["message"]
res, err = call("endpoints_grep", {"page": "home", "grep": "devicelist", "context": 1})
tok = open(client.stok_path(fake.url)).read().strip()
assert res["_meta"]["exit_code"] == 0 and tok not in res["content"][0]["text"] and "stok=***" in res["content"][0]["text"]
res, err = call("endpoints_grep", {"page": "home"})
assert res is None and "missing argument" in err["message"]

# a write without confirm: the plan only
fake.log.clear()
res, err = call("portfwd_add", {"name": "web", "port": 8080, "ip": "192.168.31.50", "to": 80})
d = json.loads(res["content"][0]["text"])
assert d["applied"] is False and d["dry_run"] and fake.writes() == [] and "20 s" in d["plan"]["note"], d
res, err = call("portfwd_add", {"name": "web", "port": 8080, "ip": "192.168.31.50", "to": 80, "confirm": False})
assert json.loads(res["content"][0]["text"])["applied"] is False and fake.writes() == []
# confirmed: applied and read back
res, err = call("portfwd_add", {"name": "web", "port": 8080, "ip": "192.168.31.50", "to": 80, "confirm": True})
d = json.loads(res["content"][0]["text"])
assert not res["isError"] and d["applied"] and d["verified"], d
assert [x[1] for x in fake.writes()] == ["xqsystem/add_redirect", "xqsystem/redirect_apply"]
assert any(r["srcport"] == 8080 and r["dport"] == 80 for r in fake.pf)
fake.log.clear()
res, err = call("portfwd_add", {"name": "batch", "port": 8090, "ip": "192.168.31.50", "apply": False, "confirm": True})
assert json.loads(res["content"][0]["text"])["verified"] and [x[1] for x in fake.writes()] == ["xqsystem/add_redirect"]
res, err = call("portfwd_apply", {"confirm": True})
assert res["_meta"]["exit_code"] == 0 and [x[1] for x in fake.writes()][-1] == "xqsystem/redirect_apply"
# a port range: add_range_redirect with the page's fields; `to` with a range and a port inside a range are refused
fake.log.clear()
res, err = call("portfwd_add", {"name": "vms", "port": 40000, "port_end": 40010, "ip": "192.168.31.50",
                                "confirm": True})
d = json.loads(res["content"][0]["text"])
assert not res["isError"] and d["verified"] and "add_range_redirect name=vms proto=1 fport=40000 tport=40010 " \
    "ip=192.168.31.50" in d["plan"]["requests"][0], d
assert [x[1] for x in fake.writes()] == ["xqsystem/add_range_redirect", "xqsystem/redirect_apply"]
res, err = call("portfwd_add", {"name": "x", "port": 40100, "port_end": 40110, "ip": "192.168.31.50", "to": 80})
assert res["isError"] and res["_meta"]["exit_code"] == 2 and "--to is for a single port" in res["content"][0]["text"]
res, err = call("portfwd_rm", {"port": 40005, "confirm": True})
assert res["isError"] and "inside the range vms" in res["content"][0]["text"]
fake.log.clear()
res, err = call("portfwd_rm", {"port": 40000, "port_end": 40010, "confirm": True})
assert json.loads(res["content"][0]["text"])["verified"] and fake.sent("xqsystem/delete_redirect")[-1][2] == {
    "port": "40000", "proto": "1"}
res, err = call("upnp_set", {"enabled": True, "confirm": True})
assert json.loads(res["content"][0]["text"])["verified"] is True and fake.upnp_on
res, err = call("dhcp_add", {"mac": "02:00:00:00:00:aa", "ip": "192.168.31.60", "name": "-printer", "confirm": True})
assert json.loads(res["content"][0]["text"])["verified"] and fake.binds[-1]["name"] == "-printer"
res, err = call("endpoints", {"page": "prosetting/nat"})
assert res["_meta"]["exit_code"] == 0 and "stok" not in res["content"][0]["text"]

# refused arguments (JSON-RPC errors, nothing sent)
fake.log.clear()
for name, args, text in (("portfwd_add", {"name": "-x", "port": 1, "ip": "192.168.31.5"}, "does not start with '-'"),
                         ("dhcp_rm", {"mac": "--yes"}, "does not start with '-'"),
                         ("endpoints", {"page": "--router=http://192.0.2.1"}, "does not start with '-'"),
                         ("portfwd_rm", {"port": 0}, "out of range"), ("portfwd_rm", {"port": "80"}, "must be integer"),
                         ("portfwd_add", {"name": "x", "port": 1, "port_end": 70000, "ip": "192.168.31.5"},
                          "out of range"), ("portfwd_rm", {"port": 1, "port_end": "2"}, "must be integer"),
                         ("portfwd_rm", {"port": 80, "router": "http://192.0.2.1"}, "unknown argument"),
                         ("upnp_set", {}, "missing argument"), ("nope", {}, "unknown tool")):
    res, err = call(name, args)
    assert res is None and err["code"] == -32602 and text in err["message"], (name, err)
assert fake.writes() == []
# arguments argparse or the command refuses: an error result with the CLI exit code, nothing on stdout
res, err = call("dhcp_add", {"mac": "zz", "ip": "192.168.31.5", "confirm": True})
assert res["isError"] and res["_meta"]["exit_code"] == 2 and "MAC" in res["content"][0]["text"]
res, err = call("portfwd_rm", {"port": 9999, "confirm": True})
assert res["isError"] and res["_meta"]["exit_code"] == 1 and fake.writes() == []
send("not json")
assert json.loads(client_in.readline())["error"]["code"] == -32700
assert rpc("ping")["result"] == {}

# a stored password the router refuses: one attempt, an error result (exit 4), no attempt on the next call
with open(pw_file, "w") as f:
    f.write("wrong")
fake.expire()
n = fake.login_attempts
res, err = call("devices")
assert res["isError"] and res["_meta"]["exit_code"] == 4 and fake.login_attempts == n + 1
res, err = call("devices")
assert res["isError"] and res["_meta"]["exit_code"] == 4 and fake.login_attempts == n + 1
res, err = call("status")  # needs no login
assert res["_meta"]["exit_code"] == 0

with open(pw_file, "w") as f:
    f.write(PASSWORD)  # a different password than the refused one: tried once
# local labels: label_set / label_rm write a file on this machine only, and only with confirm: true
res, err = call("label_set", {"mac": "02-00-00-00-00-01", "label": "A", "confirm": True})
assert json.loads(res["content"][0]["text"])["verified"] and client.load_labels() == {"02:00:00:00:00:01": "A"}
for args in ({"mac": "rm", "label": "02:00:00:00:00:01"}, {"mac": "--yes", "label": "A"}, {"mac": "02:00:00:00:00:01"}):
    res, err = call("label_set", args)
    assert res is None and err["code"] == -32602, (args, err)
res, err = call("label_rm", {"mac": "list"})
assert res is None and "wrong form" in err["message"]
# every write tool without confirm (or with confirm: false) only plans: nothing is written, the router is not rebooted
admin_pw = os.path.join(_env.TMP, "mcp-admin.pw")
fd = os.open(admin_pw, os.O_WRONLY | os.O_CREAT, 0o600)
with os.fdopen(fd, "w") as f:
    f.write("New-Admin-Pass-42")
fake.blocked.add("02:00:00:00:00:31")  # so unblock has something to plan
fake.log.clear()
reboots = fake.reboots
for name, args in (("portfwd_add", {"name": "new", "port": 9000, "ip": "192.168.31.50"}),
                   ("portfwd_add", {"name": "vms", "port": 40000, "port_end": 40010, "ip": "192.168.31.50"}),
                   ("portfwd_rm", {"port": 8443}), ("portfwd_rm", {"port": 27000}),
                   ("portfwd_rm", {"port": 27000, "port_end": 27010}), ("portfwd_apply", {}),
                   ("dhcp_add", {"mac": "02:00:00:00:00:dd", "ip": "192.168.31.70"}),
                   ("dhcp_rm", {"mac": "02:00:00:00:00:20"}), ("upnp_set", {"enabled": False}), ("reboot", {}),
                   ("dhcp_add", {"mac": "02:00:00:00:00:de", "auto": True}),
                   ("mesh_add", {"mac": "02:00:00:00:05:10"}),
                   ("wan_static", {"ip_mask": "203.0.113.10/29", "gateway": "203.0.113.9", "dns1": "203.0.113.53"}),
                   ("lan_set", {"cidr": "192.168.50.1/24", "dhcp_start": 100, "dhcp_end": 200}),
                   ("label_set", {"mac": "02:00:00:00:00:01", "label": "Z"}), ("label_rm", {"mac": "02:00:00:00:00:01"}),
                   ("diag_export", {"file": os.path.join(_env.TMP, "mcp-diag.json")}), ("led_set", {"on": False}),
                   ("block", {"mac": "02:00:00:00:00:20"}), ("unblock", {"mac": "02:00:00:00:00:31"}),
                   ("wifi_set", {"ssid": "Mcp_Demo", "hidden": True}),
                   ("admin_password_set", {"new_password_file": admin_pw}),
                   ("config_backup", {"file": os.path.join(_env.TMP, "mcp.backup")}), ("bandwidth_test", {}),
                   ("oui_update", {}), ("wan_port_set", {"mode": "fixed", "port": 4}),
                   ("wan_port_set", {"mode": "all-lan"})):
    for extra in ({}, {"confirm": False}):
        res, err = call(name, dict(args, **extra))
        d = json.loads(res["content"][0]["text"])
        assert err is None and not res["isError"] and d["applied"] is False and d.get("dry_run"), (name, extra, res)
        assert fake.writes() == [] and fake.reboots == reboots, (name, fake.writes())
        assert client.load_labels() == {"02:00:00:00:00:01": "A"}, name
        assert not os.path.exists(os.path.join(_env.TMP, "mcp-diag.json")) and fake.led == 1 and fake.bw_tests == 0
assert not os.path.exists(os.path.join(_env.TMP, "mcp.backup")) and fake.blocked == {"02:00:00:00:00:31"}
fake.blocked.clear()
# admin_password_set never sends, even with confirm: true
res, err = call("admin_password_set", {"new_password_file": admin_pw, "confirm": True})
assert res["isError"] and res["_meta"]["exit_code"] == 1 and fake.sent("xqsystem/set_name_password") == []
assert "New-Admin-Pass-42" not in res["content"][0]["text"]
# api_get: masked replies; writes refused before anything is sent
res, err = call("api_get", {"endpoint": "misystem/newstatus"})
assert res["_meta"]["exit_code"] == 0 and WIFI_SECRET not in res["content"][0]["text"] and '"***"' in res["content"][0]["text"]
res, err = call("api_get", {"endpoint": "xqsystem/portforward", "params": "ftype=2"})
assert json.loads(res["content"][0]["text"])["params"] == {"ftype": "2"}
n = len(fake.log)
res, err = call("api_get", {"endpoint": "xqsystem/reboot"})
assert res["isError"] and res["_meta"]["exit_code"] == 2 and len(fake.log) == n and fake.reboots == reboots
for ep, params in (("misystem/qos_mode", None), ("misystem/led", "on=0"), ("xqsystem/usbmode", None),
                   ("misystem/devicelist", "x=1")):  # not a known read, or a read with a parameter it does not take
    res, err = call("api_get", dict({"endpoint": ep}, **({"params": params} if params else {})))
    assert res["isError"] and res["_meta"]["exit_code"] == 2 and len(fake.log) == n, ep
res, err = call("api_get", {"endpoint": "xqsystem/usbmode", "params": "i_know_this_is_read_only=1"})
assert res["isError"] and len(fake.log) == n  # no override through MCP
for args in ({"endpoint": "-x/y"}, {"endpoint": "../x"}, {"endpoint": "a/b", "params": "-k=1"},
             {"endpoint": "a/b", "params": "k=1&&"}):
    res, err = call("api_get", args)
    assert res is None and err["code"] == -32602, args
# confirmed writes: led_set, block, wifi_set (the password never in the result)
res, err = call("led_set", {"on": False, "confirm": True})
assert json.loads(res["content"][0]["text"])["verified"] and fake.led == 0
res, err = call("block", {"mac": "02:00:00:00:00:31", "confirm": True})
assert json.loads(res["content"][0]["text"])["verified"] and fake.blocked == {"02:00:00:00:00:31"}
res, err = call("unblock", {"mac": "02:00:00:00:00:31", "confirm": True})
assert json.loads(res["content"][0]["text"])["verified"] and fake.blocked == set()
res, err = call("wifi_set", {"ssid": "Mcp_Demo", "confirm": True})
assert json.loads(res["content"][0]["text"])["verified"] and fake.wifi[0]["ssid"] == "Mcp_Demo"
assert WIFI_SECRET not in res["content"][0]["text"]
for name in ("firmware_check", "led_status", "block_list", "bandwidth", "qos_status"):
    res, err = call(name)
    assert err is None and res["_meta"]["exit_code"] == 0, (name, res)
n_writes = len(fake.writes())
res, err = call("audit")
rep = json.loads(res["content"][0]["text"])
assert err is None and [i["id"] for i in rep["items"]][0] == "wifi_chip" and len(fake.writes()) == n_writes, res
assert "not an attack detector" in rep["scope"] and PASSWORD not in res["content"][0]["text"]

res, err = call("lan")
assert res["_meta"]["exit_code"] == 0 and json.loads(res["content"][0]["text"])["ip"] == "192.168.31.1"
res, err = call("mode")
assert json.loads(res["content"][0]["text"])["mode_name"] == "router"
res, err = call("init_status")
assert json.loads(res["content"][0]["text"])["state"] == "initialised"
res, err = call("routers_list")
assert res["_meta"]["exit_code"] == 0 and PASSWORD not in res["content"][0]["text"]
res, err = call("mesh_scan")
assert json.loads(res["content"][0]["text"])["candidates"][0]["mac"] == "02:00:00:00:05:10"
for name, args in (("candidates", {}), ("nearby", {"open": True}), ("whois", {"target": "nas"}), ("ports", {}),
                   ("topology", {})):
    res, err = call(name, args)
    assert err is None and res["_meta"]["exit_code"] == 0, (name, res)
res, err = call("whois", {"target": "-x"})
assert res is None and "does not start with '-'" in err["message"]
# units, where, label_list
n = fake.login_attempts
res, err = call("units")
d = json.loads(res["content"][0]["text"])
assert res["_meta"]["exit_code"] == 0 and d["units"][0]["label"] == "A" and fake.login_attempts == n, d
res, err = call("units", {"all": True})
assert res["isError"] and res["_meta"]["exit_code"] == 2  # routers.json is empty here
res, err = call("where", {"arp": True})
d = json.loads(res["content"][0]["text"])
assert res["_meta"]["exit_code"] == 0 and d["xiaomi"] and d["gateway"]["label"] == "A" and d["arp"][0]["gateway"], d
res, err = call("where", {"probe": True})
d = json.loads(res["content"][0]["text"])
assert res["_meta"]["exit_code"] == 0 and d["probe"]["http"]["title"] == "Demo" and not d["probe"]["upnp"]["answered"]
res, err = call("oui_lookup", {"mac": "44:F7:70:00:00:01"})
assert json.loads(res["content"][0]["text"])["vendor"] == "Xiaomi"
res, err = call("listen", {"seconds": 5})
assert res["isError"] and res["_meta"]["exit_code"] == 2 and "sudo" in res["content"][0]["text"]
res, err = call("listen", {"seconds": 171})
assert res is None and "out of range" in err["message"]
res, err = call("scan", {"wait": 1})
assert res["_meta"]["exit_code"] == 0 and json.loads(res["content"][0]["text"])["responders"] == []
WHERE[("ip", "-4", "route", "get", "192.168.100.1")] = "192.168.100.1 via 192.168.31.1 dev eth0\n"
for ip in ("192.168.1.1", "192.168.0.1", "10.0.0.138", "192.168.1.254"):
    WHERE[("ip", "-4", "route", "get", ip)] = "%s via 192.168.31.1 dev eth0\n" % ip
res, err = call("modem")
assert res["_meta"]["exit_code"] == 0 and len(json.loads(res["content"][0]["text"])["addresses"]) == 5
res, err = call("where", {"iface": "-a"})
assert res["isError"] and res["_meta"]["exit_code"] == 2
res, err = call("label_list")
assert json.loads(res["content"][0]["text"])["labels"] == [{"mac": "02:00:00:00:00:01", "label": "A"}]
res, err = call("label_rm", {"mac": "02:00:00:00:00:01", "confirm": True})
assert json.loads(res["content"][0]["text"])["verified"] and client.load_labels() == {}
res, err = call("wan_static", {"ip_mask": "-x", "gateway": "g", "dns1": "d"})
assert res is None and "does not start with '-'" in err["message"]

# a write that failed after a request went out says applied: true, so the agent does not apply it again
fake.override["xqsystem/redirect_apply"] = json.dumps({"code": 9, "msg": "busy"})
res, err = call("portfwd_add", {"name": "part", "port": 9100, "ip": "192.168.31.50", "confirm": True})
d = json.loads(res["content"][0]["text"])
assert res["isError"] and res["_meta"]["exit_code"] == 1 and d["applied"] is True and d["verified"] is False, res
del fake.override["xqsystem/redirect_apply"]

# wan_port_get / wan_port_set: the WAN port role; a change is planned, then applied and read back
res, err = call("wan_port_get")
d = json.loads(res["content"][0]["text"])
assert d["wan_port"]["mode"] == 2 and [p["service"] for p in d["ports"]] == ["LAN", "LAN", "LAN", "WAN"], d
fake.log.clear()
res, err = call("wan_port_set", {"mode": "fixed", "port": 4, "confirm": True})
d = json.loads(res["content"][0]["text"])
assert not res["isError"] and d["verified"] and (fake.ps_mode, fake.ps_port) == (1, 4), d
assert fake.sent("misystem/set_ps_service")[-1][2] == {"service": "wan", "mode": "1", "wan_port": "4"}
res, err = call("wan_port_set", {"mode": "fixed", "port": 7, "confirm": True})
assert res["isError"] and res["_meta"]["exit_code"] == 2 and "not one the router lists" in res["content"][0]["text"]
res, err = call("wan_port_set", {"mode": "sometimes"})
assert res is None and "must be one of" in err["message"]
fake.log.clear()
res, err = call("wan_port_set", {"mode": "auto", "confirm": True,
                                 "expect_router_id": "22222222-2222-2222-2222-222222222222"})
assert res["isError"] and "Not that unit" in res["content"][0]["text"] and fake.sent("misystem/set_ps_service") == []
res, err = call("wan_port_set", {"mode": "auto", "confirm": True})
assert json.loads(res["content"][0]["text"])["verified"] and fake.ps_mode == 2

# expect_router_id on every write tool that talks to the router: another unit is refused before any login or token
assert all("expect_router_id" in tools[n]["inputSchema"]["properties"] for n in writes
           if n not in mcp.LOCAL_WRITES), [n for n in writes if "expect_router_id" not in tools[n]["inputSchema"]["properties"]]
OTHER = "22222222-2222-2222-2222-222222222222"
for name, args in (("portfwd_add", {"name": "x", "port": 9300, "ip": "192.168.31.50", "confirm": True}),
                   ("led_set", {"on": False, "confirm": True}), ("wifi_set", {"ssid": "Other_Demo", "confirm": True}),
                   ("config_backup", {"file": os.path.join(_env.TMP, "other.backup"), "confirm": True})):
    fake.log.clear()
    n, seen = fake.login_attempts, len(fake.tokens_seen)
    res, err = call(name, dict(args, expect_router_id=OTHER))
    assert res["isError"] and "Not that unit" in res["content"][0]["text"], (name, res)
    assert fake.login_attempts == n and len(fake.tokens_seen) == seen and fake.writes() == [], (name, fake.log)
res, err = call("portfwd_add", {"name": "x", "port": 9300, "ip": "192.168.31.50", "expect_router_id": fake.router_id})
assert "(matches --expect-router-id)" in json.loads(res["content"][0]["text"])["plan"]["unit"], res

client_out.close()
t.join(5)
assert not t.is_alive(), "EOF ends the server"
assert sys.stdout is real_stdout
fake.stop()

# the server's --host-header, --proxy-command (--via) and --expect-router-id reach every Router it makes, as on the CLI
_real_open = client._OPENER.open


def _local_only(req, *a, **kw):
    host = urllib.parse.urlsplit(req.full_url).hostname
    assert host == "127.0.0.1", "the tests never contact %s" % host
    return _real_open(req, *a, **kw)


client._OPENER.open = _local_only
h = FakeRouter().start()
h.host_check = True  # it answers only when the Host header is its LAN address (192.168.31.1)
res = mcp.Server(h.url, 5.0).call_tool("status", {})
assert res["isError"] and "HTTP 502" in res["content"][0]["text"], res
res = mcp.Server(h.url, 5.0, host_header="192.168.31.1").call_tool("status", {})
assert not res["isError"] and h.hosts[-1] == "192.168.31.1", (res, h.hosts[-3:])
relay_log = os.path.join(_env.TMP, "mcp-relay.log")
os.environ["XR_RELAY_LOG"] = relay_log
relay = "%s %s 127.0.0.1 %d %%h %%p" % (sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                                     "_relay.py"), h.httpd.server_address[1])
via = mcp.Server("http://192.168.31.1", 5.0, proxy_command=relay)
res = via.call_tool("status", {})
assert not res["isError"] and h.hosts[-1] == "192.168.31.1" and "192.168.31.1 80" in open(relay_log).read(), res
res = via.call_tool("where", {})  # runs on this host: the tunnel is not used for it
assert res["_meta"]["exit_code"] in (0, 1) and "invalid arguments" not in res["content"][0]["text"], res
h.log.clear()
pinned = mcp.Server(h.url, 5.0, host_header="192.168.31.1", expect_router_id=OTHER)
res = pinned.call_tool("upnp_set", {"enabled": True, "confirm": True})
assert res["isError"] and "Not that unit" in res["content"][0]["text"] and h.writes() == [] and h.login_attempts == 0
res = pinned.call_tool("upnp_set", {"enabled": True, "expect_router_id": h.router_id})
assert res["isError"] and "differs from the server's --expect-router-id" in res["content"][0]["text"], res
assert [x[1] for x in h.log] == ["xqsystem/init_info"], h.log  # only the unit check, no login, no write
res = mcp.Server(h.url, 5.0, host_header="192.168.31.1", expect_router_id=h.router_id).call_tool("status", {})
assert not res["isError"], res
h.stop()
client._OPENER.open = _real_open

# the real server process: stdout carries JSON-RPC and nothing else, even for a bad request and a failing tool
import subprocess  # noqa: E402

fake2 = FakeRouter().start()
env = dict(os.environ, XIAOMI_ROUTER_CONFIG_DIR=os.path.join(_env.TMP, "proc-config"))
msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "status", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "devices", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "portfwd_add", "arguments": {
            "name": "x", "port": 1, "ip": "bad"}}}]
p = subprocess.run([sys.executable, "-I", "-B", os.path.join(_env.ROOT, "bin", "xiaomi-router"), "--router",
                    fake2.url, "mcp"], input="\n".join(json.dumps(m) for m in msgs) + "\nnot json\n",
                   capture_output=True, text=True, env=env, timeout=60)
lines = p.stdout.splitlines()
replies = [json.loads(x) for x in lines]  # every stdout line parses as JSON
assert p.returncode == 0 and all(r["jsonrpc"] == "2.0" for r in replies) and len(replies) == 5, (p.stdout, p.stderr)
assert [r.get("id") for r in replies] == [1, 2, 3, 4, None] and replies[4]["error"]["code"] == -32700
assert replies[2]["result"]["_meta"]["exit_code"] == 4 and replies[3]["result"]["_meta"]["exit_code"] == 2
fake2.stop()
print("mcp checks ok (python %s)" % sys.version.split()[0])
