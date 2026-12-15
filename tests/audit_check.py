"""Offline checks of `audit`, `audit fix` and `audit --notify-url-file` against the fake router: every item's PASS / WARN /
FAIL / SKIP, the chip table (built-in rows, chips.json rows, unknown codes), fix dry-run / apply / verify, the webhook
and its state file (mode 600). No real router, no real network (the webhook is a local listener)."""
import json
import os
import stat
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import _env
from _env import run
from fakerouter import CALLER_MAC, PASSWORD, FakeRouter

from xiaomi_router import audit, client


def jj(argv, **kw):
    rc, out, err = run(["--json"] + argv, **kw)
    assert "Traceback" not in err, err
    return rc, (json.loads(out) if out.strip() else None), out, err


_env.reset_config()
F = FakeRouter().start()
R = ["--router", F.url]
pw = client.password_path(F.url)
os.makedirs(os.path.dirname(pw), mode=0o700, exist_ok=True)
with open(pw, "w") as f:
    f.write(PASSWORD)
os.chmod(pw, 0o600)


def items(argv=()):
    rc, d, out, err = jj(R + ["audit"] + list(argv))
    return rc, {i["id"]: i for i in d["items"]}, d


# --- baseline: the fake as shipped ---------------------------------------------------------------------------------------
rc, it, d = items()
assert list(it) == list(audit.ITEMS), list(it)
assert it["wifi_chip"]["status"] == "PASS" and {e["vendor"] for e in it["wifi_chip"]["evidence"] if "vendor" in e} == {"Qualcomm"}
assert all(e["source"].startswith("https://") and e["retrieved"] for e in it["wifi_chip"]["evidence"] if "vendor" in e)
assert it["firmware"]["status"] == "PASS" and it["upnp"]["status"] == "PASS"
assert it["port_forwards"]["status"] == "WARN" and len(it["port_forwards"]["evidence"]) == 2
assert it["wifi_security"]["status"] == "WARN" and "WPS: not read" in json.dumps(it["wifi_security"]["evidence"])
unk = {e["mac"] for e in it["unknown_devices"]["evidence"]}
assert it["unknown_devices"]["status"] == "WARN" and unk == {"02:00:00:00:00:30", "02:00:00:00:00:31", "02:00:00:00:00:32"}, unk
assert it["wan"]["status"] == "PASS" and rc == 0 and d["summary"]["fail"] == 0 and d["status"] == "WARN"
assert "not an attack detector" in d["scope"] and F.writes() == []
rc, out, err = run(R + ["audit"])
assert rc == 0 and "WARN unknown_devices" in out and "hint:" in out, out

# --- firmware ---------------------------------------------------------------------------------------------------------------
F.rom_update = "2.0.99"
rc, it, d = items()
assert it["firmware"]["status"] == "WARN" and it["firmware"]["evidence"][0]["update_available"] is True
assert "never upgrades" in it["firmware"]["hint"]
F.rom_update = None
F.override["xqsystem/check_rom_update"] = '{"code": 1, "msg": "no"}'
rc, it, d = items()
assert it["firmware"]["status"] == "SKIP" and rc == 0
del F.override["xqsystem/check_rom_update"]

# --- upnp / port forwards -----------------------------------------------------------------------------------------------------
F.upnp_on = True
rc, it, d = items()
assert it["upnp"]["status"] == "WARN" and it["upnp"]["evidence"][0]["exPort"] == "3074"
F.upnp_on = False
F.pf, F.pf_range = [], []
assert items()[1]["port_forwards"]["status"] == "PASS"
F.pf = [{"name": "nas-https", "proto": 1, "srcport": 8443, "ip": "192.168.31.20", "dport": 443}]
F.pf_range = [{"name": "game", "proto": 2, "fport": 27000, "tport": 27010, "ip": "192.168.31.21"}]

# --- wifi security: PASS / WARN / FAIL / SKIP; a disabled network is not judged -------------------------------------------------
def enc(value, wl=("wl1", "wl0")):
    for w in F.wifi:
        if w["ifname"] in wl:
            w["encryption"] = value
for value, want in (("psk2", "PASS"), ("psk2+sae", "PASS"), ("sae", "PASS"), ("sae-mixed", "PASS"),
                    ("psk2+ccmp", "PASS"), ("mixed-psk", "WARN"), ("psk-mixed", "WARN"), ("psk+psk2", "WARN"),
                    ("psk", "WARN"), ("none", "FAIL"), ("wep-open", "FAIL"), ("weird-x", "SKIP"),
                    ("wpa2-psk", "PASS"), ("WPA2-PSK/WPA3-SAE", "PASS"), ("wpa/wpa2-psk", "WARN"), ("wpa-psk", "WARN"),
                    ("psk2+tkip", "WARN"), ("psk2+tkip+ccmp", "WARN")):
    enc(value)
    st = items()[1]["wifi_security"]["status"]
    assert st == want, (value, st)
enc("none", wl=("wl14",))  # the guest network is off: not judged
enc("psk2")
assert items()[1]["wifi_security"]["status"] == "PASS"
enc("none", wl=("wl0",))
rc, it, d = items()
assert rc == 1 and d["status"] == "FAIL" and it["wifi_security"]["status"] == "FAIL", rc  # exit 1 on a FAIL
enc("mixed-psk")

# --- unknown devices: a label, a reservation, offline, a node ---------------------------------------------------------------
rc, out, err = run(R + ["label", "02:00:00:00:00:30", "Owner phone"])
assert rc == 0, err
rc, it, d = items()
assert {e["mac"] for e in it["unknown_devices"]["evidence"]} == {"02:00:00:00:00:31", "02:00:00:00:00:32"}
F.binds.append({"name": "tv", "mac": "02:00:00:00:00:31", "ip": "192.168.31.31", "tag": 0})
F.binds.append({"name": "laptop", "mac": "02:00:00:00:00:32", "ip": "192.168.31.35", "tag": 0})
assert items()[1]["unknown_devices"]["status"] == "PASS"
F.binds = F.binds[:1]
ev = items()[1]["unknown_devices"]["evidence"]
assert {e["mac"] for e in ev} == {"02:00:00:00:00:31", "02:00:00:00:00:32"}
assert all(e["vendor"] is None for e in ev)  # 02:00:00 is locally administered: no vendor
assert all(e["mac"] not in ("02:00:00:00:01:10", "02:00:00:00:02:10") for e in ev)  # nodes are never unknown

# --- wan -----------------------------------------------------------------------------------------------------------------------
F.wan_cfg["proto"] = "static"
assert items()[1]["wan"]["status"] == "WARN" and "wan port fixed N" in items()[1]["wan"]["hint"]
F.ps_mode, F.ps_port = 1, 4
assert items()[1]["wan"]["status"] == "PASS"
F.ps_mode, F.ps_port = 2, -1
F.override["misystem/get_ps_service"] = '{"code": 1, "msg": "no"}'
assert items()[1]["wan"]["status"] == "SKIP"
del F.override["misystem/get_ps_service"]
F.wan_cfg["proto"] = "pppoe"

# --- wifi_chip: unknown code is SKIP, never PASS; chips.json rows; MediaTek Wi-Fi 6 is WARN -----------------------------------------
F.hw = "ZZ99"
st = items()[1]["wifi_chip"]
assert st["status"] == "SKIP" and "not in the table" in json.dumps(st["evidence"]), st
F.hw, F.leaf_hw = "", "RN06"
assert items()[1]["wifi_chip"]["status"] == "SKIP"
F.hw = "RN06"
with open(audit.chips_path(), "w") as f:
    json.dump({"zz99": {"vendor": "MediaTek", "wifi_gen": 6, "chips": "invented test chips",
                        "source": "https://example.invalid/spec", "retrieved": "2026-01-01"},
               "YY88": {"vendor": "MediaTek", "wifi_gen": 7, "chips": "invented", "source": "https://example.invalid/y",
                        "retrieved": "2026-01-01"},
               "BAD": {"vendor": "X"}}, f)
F.leaf_hw = "ZZ99"
st = items()[1]["wifi_chip"]
assert st["status"] == "WARN" and audit.MTK_HINT in st["hint"] and "firmware check" in st["hint"], st
assert any("BAD ignored" in e.get("note", "") for e in st["evidence"])
F.leaf_hw = "YY88"
st = items()[1]["wifi_chip"]
assert st["status"] == "WARN" and "hostapd" in json.dumps(st["evidence"])  # any MediaTek row is WARN
F.leaf_hw = "RN06"
assert items()[1]["wifi_chip"]["status"] == "PASS"
os.remove(audit.chips_path())

# --- a reply without the field an item reads is SKIP, never PASS; a failed topo_graph never makes wifi_chip PASS ----------
F.leaf_hw = "ZZ99"
assert items()[1]["wifi_chip"]["status"] == "SKIP"
F.override["misystem/topo_graph"] = '{"code": 1, "msg": "no"}'
st = items()[1]["wifi_chip"]
assert st["status"] == "SKIP" and "satellites not read" in json.dumps(st["evidence"]), st
F.leaf_hw = "RN06"
assert items()[1]["wifi_chip"]["status"] == "SKIP"  # every known unit, but the satellites were not read
del F.override["misystem/topo_graph"]
for ep, item in (("xqnetwork/wifi_detail_all", "wifi_security"), ("xqsystem/upnp", "upnp"),
                 ("misystem/get_ps_service", "wan"), ("misystem/devicelist", "unknown_devices")):
    F.override[ep] = '{"code": 0}'
    st = items()[1][item]["status"]
    assert st == "SKIP", (ep, st)
    del F.override[ep]
for w in F.wifi:
    w["was"] = w["status"]
    w["status"] = "0"
st = items()[1]["wifi_security"]
assert st["status"] == "PASS" and st["title"] == "no Wi-Fi network is on", st
for w in F.wifi:
    w["status"] = w.pop("was")
# a chips.json row with the wrong types is ignored, never a crash
with open(audit.chips_path(), "w") as f:
    json.dump({"ZZ98": {"vendor": 7, "wifi_gen": 6, "chips": "x", "source": "https://example.invalid/", "retrieved": "x"},
               "ZZ97": {"vendor": "MediaTek", "wifi_gen": True, "chips": "x", "source": "https://example.invalid/",
                        "retrieved": "x"}}, f)
F.leaf_hw = "ZZ98"
rc, it, d = items()
assert it["wifi_chip"]["status"] == "SKIP" and "ZZ98 ignored" in json.dumps(it["wifi_chip"]["evidence"])
assert "ZZ97 ignored" in json.dumps(it["wifi_chip"]["evidence"])
F.leaf_hw = "RN06"
os.remove(audit.chips_path())

# --- a failing read is that item's SKIP, never a crash --------------------------------------------------------------------------
F.override["xqnetwork/wifi_detail_all"] = '{"code": 1, "msg": "no"}'
assert items()[1]["wifi_security"]["status"] == "SKIP"
del F.override["xqnetwork/wifi_detail_all"]

# --- audit fix ----------------------------------------------------------------------------------------------------------------
F.upnp_on = True
rc, d, out, err = jj(R + ["audit", "fix", "--dry-run"])
assert rc == 0 and d["dry_run"] and d["plan"] == ["upnp off"] and F.writes() == [] and F.upnp_on, d
assert "unknown_devices: blocks only the devices you name" in out
assert d["results"][0]["plan"]["requests"] == ["POST xqsystem/upnp_switch switch=0"] and d["results"][0]["plan"]["unit"]
rc, out, err = run(R + ["audit", "fix", "--dry-run"])
assert "TARGET UNIT" in out and "POST xqsystem/upnp_switch switch=0" in out, out  # the sub-plans before any confirm
assert "redirect_apply" not in out and out.count("dry run: nothing sent") == 1
rc, out, err = run(R + ["audit", "fix", "--no-input"])  # no --yes, no terminal: exit 3, nothing sent
assert rc == 3 and F.writes() == [] and F.upnp_on and "TARGET UNIT" in out, (rc, out)
rc, d, out, err = jj(R + ["audit", "fix", "--yes", "--block", "02:00:00:00:00:31"])
assert rc == 0 and d["applied"] and d["verified"] is True and not F.upnp_on and "02:00:00:00:00:31" in F.blocked, d
assert d["after"]["upnp"] == "PASS" and d["after"]["unknown_devices"] == "WARN" and d["not_sent"] == []
assert [x["action"] for x in d["results"]] == ["upnp off", "block 02:00:00:00:00:31"]
assert all(x["verified"] is True for x in d["results"])
# only a device that is unknown now can be blocked; a node never; nothing is sent
n = len(F.writes())
for bad in ("02:00:00:00:00:20", "02:00:00:00:01:10", "02:00:00:00:77:77"):
    rc, out, err = run(R + ["audit", "fix", "--yes", "--block", bad])
    assert rc == 2 and len(F.writes()) == n, (bad, rc, err)
# this host's own MAC is an unknown device when not labelled, but blocking it is refused in the pre-flight, before
# UPnP (planned first) is touched
F.upnp_on = True
F.extra_devices = [{"mac": CALLER_MAC, "oname": "this-host", "name": "", "isap": 0, "parent": "", "online": 1,
                    "type": 1, "ip": [{"ip": "192.168.31.98", "active": 1, "online": "5"}]}]
rc, out, err = run(R + ["audit", "fix", "--yes", "--block", CALLER_MAC])
assert rc == 2 and len(F.writes()) == n and F.upnp_on and "own MAC" in err, (rc, out, err)
F.extra_devices = []
rc, out, err = run(R + ["audit", "fix", "--only", "bogus", "--yes"])
assert rc == 2
rc, out, err = run(R + ["audit", "fix", "--only", "upnp", "--block", "02:00:00:00:00:31"])
assert rc == 2 and "belongs to the unknown_devices item" in err
rc, d, out, err = jj(R + ["audit", "fix", "--only", "wifi_chip", "--yes"])
assert rc == 0 and d["plan"] == [] and "no setting fixes it" in out and len(F.writes()) == n
rc, d, out, err = jj(R + ["audit", "fix", "--only", "firmware", "--yes"])
assert rc == 0 and d["plan"] == [] and "never changes it" in " ".join(d["notes"])
rc, out, err = run(R + ["audit", "--only", "upnp"])  # --only belongs to fix
assert rc == 2
# a write that does not take is reported as not verified, and nothing after it is sent
F.upnp_on, F.noop_writes = True, True
rc, d, out, err = jj(R + ["audit", "fix", "--yes", "--block", "02:00:00:00:00:32"])
assert rc == 1 and d["applied"] and d["verified"] is False and d["not_sent"] == ["block 02:00:00:00:00:32"], d
assert "02:00:00:00:00:32" not in F.blocked and [x["action"] for x in d["results"]] == ["upnp off"]
F.noop_writes = False
F.upnp_on = False

# --- webhook and state ------------------------------------------------------------------------------------------------------------
got = []


class Hook(BaseHTTPRequestHandler):
    def do_POST(self):
        got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
        if Hook.redirect:
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
        else:
            self.send_response(200 if not Hook.fail else 500)
        self.end_headers()

    def do_GET(self):
        self.send_response(200)
        self.end_headers()

    def log_message(self, *a):
        pass


Hook.fail = Hook.redirect = False
hook = HTTPServer(("127.0.0.1", 0), Hook)
threading.Thread(target=hook.serve_forever, daemon=True).start()
URL = "http://127.0.0.1:%d/hook-token-sentinel" % hook.server_port
UF = os.path.join(os.environ["HOME"], "hook.url")


def url_file(text, mode=0o600):
    with open(UF, "w") as f:
        f.write(text + "\n")
    os.chmod(UF, mode)


url_file(URL, 0o644)  # readable by others: refused, nothing read or sent
rc, out, err = run(R + ["audit", "--notify-url-file", UF])
assert rc == 2 and "chmod 600" in err and got == [] and "hook-token-sentinel" not in out + err
url_file(URL + " x")  # a pasted URL with a space: refused without echoing it
rc, out, err = run(R + ["audit", "--notify-url-file", UF])
assert rc == 2 and "hook-token-sentinel" not in out + err, err
url_file("ftp://x/hook-token-sentinel")
rc, out, err = run(R + ["audit", "--notify-url-file", UF])
assert rc == 2 and "hook-token-sentinel" not in out + err
rc, out, err = run(R + ["audit", "--notify-url", URL])  # no URL in argv: the option does not exist
assert rc == 2
url_file(URL)
rc, out, err = run(R + ["audit", "--notify-url-file", UF])
assert rc == 0 and "baseline recorded" in out and got == []
sp = audit.state_path()
assert stat.S_IMODE(os.stat(sp).st_mode) == 0o600 and stat.S_IMODE(os.stat(os.path.dirname(sp)).st_mode) == 0o700
assert "hook-token-sentinel" not in open(sp).read()
rc, out, err = run(R + ["audit", "--notify-url-file", UF])
assert "nothing new" in out and got == []
# unknown_devices is SKIP for one run: the saved devices are kept, so they are not "new" afterwards
F.override["misystem/devicelist"] = '{"code": 1, "msg": "busy"}'
rc, out, err = run(R + ["audit", "--notify-url-file", UF])
assert "nothing new" in out and got == [], out
del F.override["misystem/devicelist"]
rc, out, err = run(R + ["audit", "--notify-url-file", UF])
assert "nothing new" in out and got == [], out
F.extra_devices = [{"mac": "02:00:00:00:00:99", "oname": "stranger", "name": "", "isap": 0, "parent": "", "online": 1,
                    "type": 1, "ip": [{"ip": "192.168.31.99", "active": 1, "online": "5"}]}]
Hook.fail = True
rc, out, err = run(R + ["audit", "--notify-url-file", UF])
assert rc == 1 and "HTTP 500" in err and "hook-token-sentinel" not in out + err and len(got) == 1  # state not moved
Hook.fail, Hook.redirect = False, True  # a redirect is not followed (the POST would lose its body): not posted
rc, out, err = run(R + ["audit", "--notify-url-file", UF])
assert rc == 1 and "HTTP 302" in err and "hook-token-sentinel" not in out + err and len(got) == 2, (rc, err)
Hook.redirect = False
rc, out, err = run(R + ["audit", "--notify-url-file", UF])
assert "posted: 1 new unknown device(s)" in out and len(got) == 3
assert [x["mac"] for x in got[2]["new_unknown_devices"]] == ["02:00:00:00:00:99"] and got[2]["new_fail"] == []
rc, out, err = run(R + ["audit", "--notify-url-file", UF])
assert "nothing new" in out and len(got) == 3
enc("none", wl=("wl1",))  # an item turns FAIL
rc, out, err = run(R + ["audit", "--notify-url-file", UF])
assert rc == 1 and len(got) == 4 and got[3]["new_fail"][0]["id"] == "wifi_security" and got[3]["new_unknown_devices"] == []
enc("mixed-psk")
rc, out, err = run(R + ["audit", "--watch", "30"])
assert rc == 2
rc, out, err = run(R + ["audit", "--watch", "1", "--notify-url-file", UF])
assert rc == 2
rc, out, err = run(R + ["audit", "fix", "--notify-url-file", UF])
assert rc == 2
# --watch loops: two runs, then the (replaced) sleep ends it; --json gives one JSON object per run
ticks = []


def fake_sleep(s):
    ticks.append(s)
    if len(ticks) == 2:
        raise KeyboardInterrupt


audit.SLEEP = fake_sleep
rc, out, err = run(R + ["--json", "audit", "--watch", "30", "--notify-url-file", UF])
runs = [json.loads(x) for x in out.splitlines() if x.strip()]
assert rc == 130 and ticks == [30, 30] and len(runs) == 2 and runs[0]["notify"] == ["nothing new"], (rc, out, ticks)
# a failed post is tried again next time (the device stays "new" until a post succeeds)
n_got = len(got)


def flaky_sleep(s):
    ticks.append(s)
    if len(ticks) == 1:  # after a quiet first run: a new device, and the webhook fails once
        F.extra_devices.append({"mac": "02:00:00:00:00:98", "oname": "stranger2", "name": "", "isap": 0, "parent": "",
                                "online": 1, "type": 1, "ip": [{"ip": "192.168.31.97", "active": 1, "online": "5"}]})
        Hook.fail = True
    elif len(ticks) == 2:
        Hook.fail = False
    else:
        raise KeyboardInterrupt


ticks[:] = []
audit.SLEEP = flaky_sleep
rc, out, err = run(R + ["audit", "--watch", "30", "--notify-url-file", UF])
assert rc == 130 and err.count("will try again") == 1 and "HTTP 500" in err and "hook-token-sentinel" not in out + err
assert "posted: 1 new unknown device(s)" in out and len(got) == n_got + 2, (out, err)
assert [x["mac"] for x in got[-1]["new_unknown_devices"]] == ["02:00:00:00:00:98"]
# the first run fails fast: a webhook that does not answer is an error, not something to wait for
F.extra_devices.append({"mac": "02:00:00:00:00:97", "oname": "stranger3", "name": "", "isap": 0, "parent": "",
                        "online": 1, "type": 1, "ip": [{"ip": "192.168.31.96", "active": 1, "online": "5"}]})
Hook.fail = True
ticks[:] = []
rc, out, err = run(R + ["audit", "--watch", "30", "--notify-url-file", UF])
assert rc == 1 and ticks == [] and "HTTP 500" in err, (rc, ticks, err)
Hook.fail = False
F.extra_devices = []
# an expired session ends the watch (exit 4), never a login loop


def expire_sleep(s):
    ticks.append(s)
    F.expire()
    if len(ticks) > 5:
        raise KeyboardInterrupt


ticks[:] = []
audit.SLEEP = expire_sleep
rc, out, err = run(R + ["audit", "--watch", "30", "--notify-url-file", UF])
assert rc == 4 and len(ticks) <= 2 and "will try again" not in err, (rc, ticks, err)
hook.shutdown()

F.stop()
print("audit checks ok (python %s)" % sys.version.split()[0])
