"""Offline checks of the 0.5.0 router features against the fake router: api (read-only, masked), diag export, firmware
check, led, block / unblock, wifi set, admin-password (plan only), config backup, bandwidth, qos, Wi-Fi clients of the
main router's own radios, and the WAN port in wan / status / units. No real router; secrets are sentinels that must
never reach any output."""
import json
import os
import sys

import _env
from _env import run
from fakerouter import CALLER_MAC, PASSWORD, PPPOE_SECRET, WIFI_SECRET, FakeRouter

from xiaomi_router import admin, client, commands

SECRETS = (WIFI_SECRET, PPPOE_SECRET, "TEST-SN-0001", "00000/TEST00000", "ROMTOKEN-SENTINEL", PASSWORD)


def jj(argv, **kw):
    rc, out, err = run(["--json"] + argv, **kw)
    assert "Traceback" not in err, err
    return rc, (json.loads(out) if out.strip() else None), out, err


def clean(*texts):
    """No secret sentinel and no session token in any of `texts`."""
    tok = client.load_session(F.url)
    for t in texts:
        for s in SECRETS + ((tok,) if tok else ()):
            assert s not in t, (s, t[:400])


def secret(name, text, mode=0o600):
    path = os.path.join(_env.TMP, name)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)
    return path


_env.reset_config()
F = FakeRouter().start()
R = ["--router", F.url]
pw = client.password_path(F.url)
os.makedirs(os.path.dirname(pw), mode=0o700, exist_ok=True)
with open(pw, "w") as f:
    f.write(PASSWORD)
os.chmod(pw, 0o600)

# --- api: a read-only passthrough, every secret masked ------------------------------------------------------------------
rc, d, out, err = jj(R + ["api", "misystem/newstatus"])
assert rc == 0 and d["reply"]["2g"]["passwd"] == "***" and d["reply"]["hardware"]["sn"] == "***", d
assert d["reply"]["hardware"]["mac"] == "02:00:00:00:00:0F" and d["endpoint"] == "misystem/newstatus"
clean(out, err)
rc, out, err = run(R + ["api", "xqnetwork/wifi_detail_all"])
assert rc == 0 and '"password": "***"' in out and '"ssid": "Xiaomi_TEST"' in out
clean(out, err)
rc, out, err = run(R + ["api", "xqnetwork/pppoe_status"])  # the PPPoE password and account name
assert rc == 0 and '"password": "***"' in out and '"username": "***"' in out and "user@isp" not in out
clean(out, err)
rc, d, out, err = jj(R + ["api", "xqsystem/portforward", "ftype=2"])
assert rc == 0 and d["params"] == {"ftype": "2"} and d["reply"]["list"][0]["fport"] == 27000
assert F.sent("xqsystem/portforward")[-1][2] == {"ftype": "2"}
rc, d, out, err = jj(R + ["api", "xqnetwork/macbind_info"])  # a read whose name holds "bind"
assert rc == 0 and d["reply"]["list"][0]["mac"] == "02:00:00:00:00:20"
# init_info's `id` in serial-number form is masked; a session token or long hex string in text too
masked = admin.mask_secrets({"id": "12345/ABCDEF", "list": [{"id": 7, "key": "", "Token": None,
                                                              "url": "/cgi-bin/luci/;stok=0123456789abcdef/x",
                                                              "h": "ab" * 16}], "n": "a\x1bb"})
assert masked == {"id": "***", "list": [{"id": 7, "key": "", "Token": None, "url": "/cgi-bin/luci/;stok=***/x",
                                         "h": "***"}], "n": "a?b"}, masked
# safe by construction: only known reads (with their own parameters); anything else needs the override, no
# parameters, and a name without a write verb. Every write endpoint the fake knows is refused, even with the override
for w in F.WRITES:
    assert admin.api_refusal("xqsystem/" + w, (), True) and admin.api_refusal("misystem/" + w), w
for ep in admin.API_READS:
    assert admin.api_refusal(ep) is None and not any(v in ep.split("/")[1] for v in ("set_", "add_", "del")), ep
assert admin.api_refusal("misystem/devicelist", ["mlo"]) is None and admin.api_refusal("xqsystem/portforward", ["ftype"]) is None
for ep, params in (("misystem/devicelist", ["x"]), ("xqnetwork/lan_dhcp", ["start"]), ("xqsystem/init_info", ["a"])):
    assert "takes" in admin.api_refusal(ep, params), ep  # a known read with another parameter
assert "not on the list" in admin.api_refusal("misystem/led") and admin.api_refusal("misystem/led", ["on"])
for ep in ("misystem/qos_mode", "xqsystem/usbmode", "misystem/web_access_opt", "xqnetwork/set_lan_ip",
           "xqnetwork/set_lan_dhcp", "misystem/effect_light", "misystem/ethled", "misystem/allled", "xqsystem/login",
           "web/logout", "xqnetwork/wifi_down", "xqnetwork/dmz_off", "misystem/r_ip_conflict", "xqsystem/shutdown",
           "xqsystem/reset", "misystem/c_download", "xqnetdetect/netupspeed", "misystem/sys_log"):
    assert admin.api_refusal(ep), ep  # not a known read: refused without the override
for ep in ("xqsystem/login", "xqsystem/shutdown", "xqnetwork/set_lan_ip", "misystem/qos_mode", "xqnetwork/dmz_off",
           "misystem/web_access_opt", "misystem/bandwidth_test", "misystem/c_backup", "xqnetwork/mac_bind"):
    assert admin.api_refusal(ep, (), True), ep  # a write verb: refused even with the override
assert admin.api_refusal("xqsystem/usbmode", (), True) is None  # the override is for a person who knows
assert "without parameters only" in admin.api_refusal("xqsystem/usbmode", ["mode"], True)
n = len(F.log)
for bad in (["api", "xqsystem/reboot"], ["api", "misystem/led", "on=0"], ["api", "xqsystem/set_mac_filter"],
            ["api", "../etc/passwd"], ["api", "misystem"], ["api", "a/b/c"], ["api", "misystem/x?y=1"],
            ["api", "misystem/status", "no-equals"], ["api", "misystem/status", "a b=1"],
            ["api", "misystem/status", "k=\x1b[31m"], ["api", "xqsystem/login", "username=admin"],
            ["api", "misystem/qos_mode"], ["api", "xqsystem/usbmode"], ["api", "misystem/status", "x=1"],
            ["api", "xqsystem/usbmode", "mode=1", "--i-know-this-is-read-only"],
            ["api", "xqsystem/reboot", "--i-know-this-is-read-only"]):
    rc, out, err = run(R + bad)
    assert rc == 2 and out == "", (bad, rc, out, err)
assert len(F.log) == n  # refused before anything was sent
rc, out, err = run(R + ["api", "misystem/nonexistent"])
assert rc == 2 and "not on the list of known read endpoints" in err and len(F.log) == n
rc, d, out, err = jj(R + ["api", "misystem/nonexistent", "--i-know-this-is-read-only"])
assert rc == 1 and "code 404" in err and F.log[-1][1] == "misystem/nonexistent" and F.log[-1][2] == {}
rc, d, out, err = jj(R + ["api", "misystem/newstatus"])
assert d["known_read"] is True

# --- diag export --------------------------------------------------------------------------------------------------------
F.rom_update = "2.0.90"
F.override["misystem/qos_info"] = '{"code": 1523, "msg": "no qos"}'
path = os.path.join(_env.TMP, "diag.json")
rc, d, out, err = jj(R + ["diag", "export", path, "--dry-run"])
assert rc == 0 and d["dry_run"] and d["applied"] is False and not os.path.exists(path) and F.writes() == []
assert any("misystem/newstatus" in x for x in d["plan"]["requests"])
rc, out, err = run(R + ["diag", "export", path])
assert rc == 0 and "wrote %s" % path in out and "1 answered with an error (misystem/qos_info)" in out, out
assert os.stat(path).st_mode & 0o777 == 0o600
text = open(path).read()
clean(text, out, err)
doc = json.loads(text)
rep = doc["replies"]
assert rep["xqnetwork/wifi_detail_all"]["info"][0]["password"] == "***" and rep["xqsystem/init_info"]["id"] == "***"
assert rep["misystem/newstatus"]["2g"]["passwd"] == "***" and rep["xqnetwork/pppoe_status"]["password"] == "***"
assert rep["xqsystem/check_rom_update"]["token"] == "***" and rep["misystem/qos_info"]["error"].endswith("no qos")
assert rep["misystem/devicelist?mlo=1"]["list"][0]["mac"] == "02:00:00:00:00:20" and "1 answered" not in doc["masked"]
assert len(rep) == 17 and F.writes() == []
n = len(F.log)
rc, out, err = run(R + ["diag", "export", path])  # never overwritten
assert rc == 2 and "already exists" in err and len(F.log) == n and open(path).read() == text
assert run(R + ["diag", "export", os.path.join(_env.TMP, "no-such-dir", "x.json")])[0] == 2
del F.override["misystem/qos_info"]

# --- firmware check ------------------------------------------------------------------------------------------------------
rc, d, out, err = jj(R + ["firmware", "check"])
assert rc == 0 and d["update_available"] is True and d["version"] == "2.0.90" and d["installed"] == "2.0.83", d
assert d["reply"]["token"] == "***"
clean(out)
rc, out, err = run(R + ["firmware"])
assert rc == 0 and "AVAILABLE: 2.0.90 (40.1M)" in out and "does not upgrade" in out
F.rom_update = None
rc, d, out, err = jj(R + ["firmware"])
assert d["update_available"] is False and d["version"] is None
assert "none (latest 2.0.83)" in run(R + ["firmware"])[1]

# --- led ----------------------------------------------------------------------------------------------------------------
rc, d, out, err = jj(R + ["led"])
assert rc == 0 and d["led"] is True and "partly inferred" in d["source"]
assert run(R + ["led", "on"])[1].startswith("the LED is already on; nothing sent")
rc, d, out, err = jj(R + ["led", "off", "--dry-run"])
assert rc == 0 and d["dry_run"] and F.writes() == [] and F.led == 1 and d["plan"]["requests"] == ["GET misystem/led on=0"]
assert d["plan"]["unit"].startswith("%s = routerId %s" % (F.url, F.router_id))  # 0.4.2: every write names its unit
TARGET = "  TARGET UNIT: %s = routerId %s" % (F.url, F.router_id)
assert run(R + ["led", "off", "--dry-run"])[1].splitlines()[1].startswith(TARGET)
assert run(R + ["--no-input", "led", "off"])[0] == 3 and F.writes() == []
assert run(R + ["led", "off"], tty=True, answer="n")[0] == 1 and F.writes() == []
rc, d, out, err = jj(R + ["led", "off", "--yes"])
assert rc == 0 and d["verified"] is True and F.led == 0 and F.writes()[-1][0] == "GET", d
assert F.writes()[-1][2] == {"on": "0"}
F.noop_writes = True
rc, d, out, err = jj(R + ["led", "on", "--yes"])
assert rc == 1 and d["applied"] and d["verified"] is False and "LED off" in d["check"]
F.noop_writes = False
assert jj(R + ["led", "on", "--yes"])[1]["verified"] and F.led == 1
assert run(R + ["led", "off", "--dry-run"])[1].splitlines()[1].startswith(TARGET)  # led on (it is on now): off
F.led = 0
assert run(R + ["led", "on", "--dry-run"])[1].splitlines()[1].startswith(TARGET)
F.led = 1
F.log.clear()

# --- block / unblock -------------------------------------------------------------------------------------------------------
rc, d, out, err = jj(R + ["block", "list"])
assert rc == 0 and d["blocked"] == [] and d["reported"] is True
rc, d, out, err = jj(R + ["block", "02-00-00-00-00-31", "--dry-run"])
assert rc == 0 and d["dry_run"] and F.writes() == [] and \
    d["plan"]["requests"] == ["GET xqsystem/set_mac_filter mac=02:00:00:00:00:31 wan=0"]
assert "TARGET UNIT: %s = routerId %s" % (F.url, F.router_id) in run(R + ["block", "02:00:00:00:00:31", "--dry-run"])[1]
rc, d, out, err = jj(R + ["block", "02:00:00:00:00:31", "--yes"])
assert rc == 0 and d["verified"] is True and F.blocked == {"02:00:00:00:00:31"} and F.writes()[-1][0] == "GET", d
rc, d, out, err = jj(R + ["block"])
assert [x["name"] for x in d["blocked"]] == ["tv"]
rc, out, err = run(R + ["block", "02:00:00:00:00:31", "--yes"])
assert rc == 0 and "already blocked; nothing sent" in out and len(F.writes()) == 1
for bad, text in ((["block", F.caller], "this host's own MAC"), (["block", "02:00:00:00:01:10"], "mesh node"),
                  (["block", "02:00:00:00:00:01"], "mesh node"), (["block", "zz"], "not a MAC"),
                  (["block", "a", "b"], "usage")):
    rc, out, err = run(R + bad + ["--yes"])
    assert rc == 2 and text in err, (bad, err)
assert len(F.writes()) == 1
rc, d, out, err = jj(R + ["unblock", "02:00:00:00:00:31", "--yes"])
assert rc == 0 and d["verified"] and F.blocked == set()
F.noop_writes = True
rc, d, out, err = jj(R + ["block", "02:00:00:00:00:20", "--yes"])
assert rc == 1 and d["verified"] is False and "still shows" in d["check"]
F.noop_writes = False
rc, d, out, err = jj(R + ["block", "02:00:00:00:00:99", "--yes"])  # not in the list (offline): applied, not read back
assert rc == 0 and d["applied"] and d["verified"] is None and "offline" in d["check"] and "02:00:00:00:00:99" in F.blocked
F.blocked.clear()
F.authority = False
rc, d, out, err = jj(R + ["block", "list"])
assert d["reported"] is False and "does not report" in run(R + ["block", "list"])[1]
rc, d, out, err = jj(R + ["block", "02:00:00:00:00:20", "--yes"])
assert rc == 0 and d["verified"] is None and "authority.wan" in d["check"]
F.authority, F.blocked = True, set()

# --- wifi set -------------------------------------------------------------------------------------------------------------
F.log.clear()
rc, d, out, err = jj(R + ["wifi", "set", "--ssid", "Office_Demo", "--dry-run"])
assert rc == 0 and d["dry_run"] and F.writes() == [] and F.wifi_forms == []
assert d["plan"]["unit"].startswith("%s = routerId %s" % (F.url, F.router_id))
assert run(R + ["wifi", "set", "--ssid", "Office_Demo", "--dry-run"])[1].splitlines()[1].startswith(TARGET)
req = d["plan"]["requests"][0]
assert req.startswith("POST xqnetwork/set_all_wifi bsd=1 on1=1 ssid1=Office_Demo encryption1=mixed-psk channel1=0 "
                      "bandwidth1=0 hidden1=0 txpwr1=max pwd1=<kept as the router reports it>"), req
assert "WARNING: every Wi-Fi client" in d["plan"]["note"] and "partly inferred" in d["plan"]["note"]
clean(out, err)
assert run(R + ["--no-input", "wifi", "set", "--ssid", "Office_Demo"])[0] == 3 and F.writes() == []
rc, d, out, err = jj(R + ["wifi", "set", "--ssid", "Office_Demo", "--yes"])
assert rc == 0 and d["verified"] is True and "other networks unchanged" in d["check"], d
clean(out, err)
form = F.wifi_forms[-1]
assert form == {"bsd": "1", "on1": "1", "ssid1": "Office_Demo", "encryption1": "mixed-psk", "channel1": "0",
                "bandwidth1": "0", "hidden1": "0", "txpwr1": "max", "pwd1": WIFI_SECRET}, form  # the password kept
assert [w["ssid"] for w in F.wifi[:2]] == ["Office_Demo"] * 2 and F.wifi[2]["ssid"] == "Xiaomi_TEST_Guest"
assert run(R + ["wifi", "set", "--band", "2g", "--ssid", "X_Demo", "--yes"])[0] == 2  # band steering: all only
# --radio / --band-steering: refusals first, nothing sent
n = len(F.writes())
rc, out, err = run(R + ["wifi", "set", "--band", "5g", "--radio", "off", "--yes"])
assert rc == 2 and "band steering is on" in err and "--band-steering off" in err, err
rc, out, err = run(R + ["wifi", "set", "--radio", "off", "--band-steering", "off", "--yes"])
assert rc == 2 and "--radio needs --band 2g or --band 5g" in err, err
rc, out, err = run(R + ["wifi", "set", "--band", "5g", "--radio", "on", "--band-steering", "on", "--yes"])
assert rc == 2 and "does not go with --band or --radio" in err, err
# a satellite on a wireless backhaul (the fake's mesh_node_0001): no radio goes off
rc, out, err = run(R + ["wifi", "set", "--band", "5g", "--radio", "off", "--band-steering", "off", "--yes"])
assert rc == 2 and "mesh_node_0001 (wireless)" in err and "wire its backhaul" in err, err
assert len(F.writes()) == n
F.leaves = False  # no satellites from here on
# 5 GHz with values of its own under band steering: sent back as band 2's own, never copied from band 1 (T1)
F.wifi[1].update(ssid="Five_Demo", channel="149", bandwidth="160", hidden="1", txpwr="mid", password="Five-Secret-9",
                 encryption="psk2")
rc, d, out, err = jj(R + ["wifi", "set", "--band", "5g", "--radio", "off", "--band-steering", "off", "--dry-run"])
assert rc == 0 and len(F.writes()) == n and len(d["plan"]["requests"]) == 2, d
split, change = d["plan"]["requests"]
assert "bsd=0" in split and "on1=1" in split and "on2=1" in split and "(1: split)" in split, split  # nothing else
for kv in ("bsd=0", "on1=1", "ssid1=Office_Demo", "on2=0", "ssid2=Five_Demo", "encryption2=psk2", "channel2=149",
           "bandwidth2=160", "hidden2=1", "txpwr2=mid", "pwd2=<kept as the router reports it>", "user_confirm=0"):
    assert kv in change, (kv, change)
assert "two requests" in d["plan"]["note"] and "_5G" in d["plan"]["note"] and "band steering off" in d["plan"]["summary"]
clean(out, err)
assert "Five-Secret-9" not in out + err
rc, d, out, err = jj(R + ["wifi", "set", "--band", "5g", "--radio", "off", "--band-steering", "off", "--yes"])
assert rc == 0 and d["verified"] and "radio off on 5G" in d["check"] and "band steering off" in d["check"], d
f1, f2 = F.wifi_forms[-2:]
assert f1["bsd"] == "0" and f1["on2"] == "1" and f1["ssid2"] == "Five_Demo", f1
assert f2["bsd"] == "0" and f2["on1"] == "1" and f2["on2"] == "0" and f2["user_confirm"] == "0", f2
assert f2["ssid2"] == "Five_Demo" and f2["pwd2"] == "Five-Secret-9" and f2["channel2"] == "149" and f2["txpwr2"] == "mid"
assert F.bsd == 0 and F.wifi[0]["status"] == "1" and F.wifi[1]["status"] == "0"
assert F.wifi[2]["ssid"] == "Xiaomi_TEST_Guest" and F.wifi[2]["status"] == "0"  # the guest network untouched (T2)
clean(out, err)
assert "Five-Secret-9" not in out + err
# the same again: nothing to change, nothing sent (every send drops every client)
n = len(F.writes())
rc, d, out, err = jj(R + ["wifi", "set", "--band", "5g", "--radio", "off", "--yes"])
assert rc == 0 and d["plan"] is None and d["applied"] is False and len(F.writes()) == n, d
rc, out, err = run(R + ["wifi", "set", "--band-steering", "off", "--yes"])
assert rc == 0 and "already reports band steering off" in out and "nothing sent" in out and len(F.writes()) == n, out
# every radio off: refused; with --allow-no-wifi only from a host the router lists as wired
rc, out, err = run(R + ["wifi", "set", "--band", "2g", "--radio", "off", "--yes"])
assert rc == 2 and "turns every Wi-Fi radio off" in err and "--allow-no-wifi" in err and len(F.writes()) == n, err
rc, out, err = run(R + ["wifi", "set", "--band", "2g", "--radio", "off", "--allow-no-wifi", "--from-wifi", "--yes"])
assert rc == 2 and "needs a host the router lists as wired" in err and len(F.writes()) == n, err  # caller not listed
F.caller = "02:00:00:00:00:20"  # nas, wired
rc, d, out, err = jj(R + ["wifi", "set", "--band", "2g", "--radio", "off", "--allow-no-wifi", "--dry-run"])
assert rc == 0 and "EVERY Wi-Fi radio goes off" in d["plan"]["note"] and "on1=0" in d["plan"]["requests"][0], d
F.caller = CALLER_MAC
# 2.4 GHz off and a merge: under band steering every radio follows band 1, so that is every radio off too
F.wifi[0]["status"], F.wifi[1]["status"] = "0", "1"
rc, out, err = run(R + ["wifi", "set", "--band-steering", "on", "--yes"])
assert rc == 2 and "turns every Wi-Fi radio off" in err and len(F.writes()) == n, err
F.wifi[0]["status"], F.wifi[1]["status"] = "1", "0"
# a write that does not take: the read-back names the radio and `applied` stays true (T3)
F.noop_writes = True
rc, d, out, err = jj(R + ["wifi", "set", "--band", "5g", "--radio", "on", "--yes"])
assert rc == 1 and d["applied"] and d["verified"] is False and "5G status is 0, not 1" in d["check"], d
F.noop_writes = False
rc, d, out, err = jj(R + ["wifi", "set", "--band", "5g", "--radio", "on", "--yes"])  # bands separate: one request
assert rc == 0 and d["verified"] and len(d["plan"]["requests"]) == 1 and F.wifi[1]["status"] == "1", d
# something else changed by the same request (the guest network): not verified (T2)
orig = F.ep_xqnetwork_set_all_wifi


def touch_guest(p):
    out = orig(p)
    F.wifi[2]["ssid"] = "Guest_Changed"
    return out


F.ep_xqnetwork_set_all_wifi = touch_guest
rc, d, out, err = jj(R + ["wifi", "set", "--band", "2g", "--hidden", "on", "--yes"])
assert rc == 1 and d["applied"] and d["verified"] is False and "wl14 changed too" in d["check"], d
del F.ep_xqnetwork_set_all_wifi
F.wifi[2]["ssid"] = "Xiaomi_TEST_Guest"
assert jj(R + ["wifi", "set", "--band", "2g", "--hidden", "off", "--yes"])[1]["verified"]
assert jj(R + ["wifi", "set", "--band", "5g", "--radio", "off", "--yes"])[1]["verified"]
# a merge with 5 GHz off: the plan says the 2.4 GHz network wins and 5 GHz comes back on with it (T4)
rc, d, out, err = jj(R + ["wifi", "set", "--band-steering", "on", "--dry-run"])
note = d["plan"]["note"]
assert "'Five_Demo' disappears" in note and "5G comes back on with it" in note and "on/off (on)" in note, note
rc, d, out, err = jj(R + ["wifi", "set", "--band-steering", "on", "--yes"])
assert rc == 0 and d["verified"] and F.bsd == 1 and F.wifi_forms[-1]["bsd"] == "1" and "on2" not in F.wifi_forms[-1]
assert F.wifi[1]["ssid"] == "Office_Demo" and F.wifi[1]["status"] == "1" and F.wifi[1]["password"] == WIFI_SECRET
clean(out, err)
# a split that never takes: the change is not sent, and the report says the split went out (applied)
saved_wait, admin.SPLIT_WAIT = admin.SPLIT_WAIT, 0.3
F.noop_writes = True
k = len(F.wifi_forms)
rc, d, out, err = jj(R + ["wifi", "set", "--band", "5g", "--radio", "off", "--band-steering", "off", "--yes"])
assert rc == 1 and d["applied"] and d["verified"] is False and "did not come back split" in d["error"], d
assert "the change was not sent" in d["error"] and len(F.wifi_forms) == k + 1, d
F.noop_writes, admin.SPLIT_WAIT = False, saved_wait
# firmware that renames 5 GHz <name>_5G on a split and ignores on2 there (seen live): the two-step path still turns it
# off, keeping the new name; a plain split reads back with the rename named, not as a failure
F.rename_on_split = True
F.bsd, F.wifi[1]["status"] = 1, "1"
rc, d, out, err = jj(R + ["wifi", "set", "--band", "5g", "--radio", "off", "--band-steering", "off", "--yes"])
assert rc == 0 and d["verified"] and F.wifi[1]["ssid"] == "Office_Demo_5G" and F.wifi[1]["status"] == "0", (d, err)
assert F.wifi_forms[-1]["ssid2"] == "Office_Demo_5G" and "renamed by the router" in d["check"], d
assert "waiting for the router to report it" in err, err
F.bsd, F.wifi[1]["status"], F.wifi[1]["ssid"] = 1, "1", "Office_Demo"
rc, d, out, err = jj(R + ["wifi", "set", "--band-steering", "off", "--yes"])
assert rc == 0 and d["verified"] and "renamed the 5G network Office_Demo_5G when it split" in d["check"], d
F.rename_on_split = False
F.wifi[1]["ssid"] = "Office_Demo"
# a name, password or hidden change on a radio that is or goes off cannot be read back: refused (M1)
n = len(F.writes())
rc, out, err = run(R + ["wifi", "set", "--band", "5g", "--radio", "off", "--ssid", "Renamed_Demo", "--yes"])
assert rc == 2 and "could not be read back" in err and len(F.writes()) == n, err
F.wifi[1]["status"] = "0"
rc, out, err = run(R + ["wifi", "set", "--band", "5g", "--hidden", "on", "--yes"])
assert rc == 2 and "5G radio is (or goes) off" in err and len(F.writes()) == n, err
F.wifi[1]["status"] = "1"
# request 2 is checked again after the split: here 5 GHz reports off afterwards, so 2.4 off would leave no radio (M2)
F.bsd = 1
orig = F.ep_xqnetwork_set_all_wifi


def five_off_after_split(p):
    out = orig(p)
    if p.get("bsd") == "0" and p.get("on1") == "1":
        F.wifi[1]["status"] = "0"
    return out


F.ep_xqnetwork_set_all_wifi = five_off_after_split
k = len(F.wifi_forms)
rc, d, out, err = jj(R + ["wifi", "set", "--band", "2g", "--radio", "off", "--band-steering", "off", "--yes"])
assert rc == 1 and d["applied"] and d["verified"] is False and "the change was not" in d["error"], d
assert "every Wi-Fi radio off" in d["error"] and "nothing sent" not in d["error"] and len(F.wifi_forms) == k + 1, d
del F.ep_xqnetwork_set_all_wifi
# request 2 cannot be built (a password the page would decode turns up after the split): reported, never "nothing sent"
F.bsd, F.wifi[0]["status"], F.wifi[1]["status"] = 1, "1", "1"


def bad_pw_after_split(p):
    out = orig(p)
    if p.get("bsd") == "0":
        F.wifi[1]["password"] = "a&b-demo-pw"
    return out


F.ep_xqnetwork_set_all_wifi = bad_pw_after_split
rc, d, out, err = jj(R + ["wifi", "set", "--band", "5g", "--radio", "off", "--band-steering", "off", "--yes"])
assert rc == 1 and d["applied"] and "the split was sent; the change was not" in d["error"], d
assert "nothing sent" not in d["error"] and "a&b" not in out + err, d
del F.ep_xqnetwork_set_all_wifi
F.wifi[1]["password"] = WIFI_SECRET
# Ctrl-C after the request went out: APPLIED PARTLY, applied true, exit 130 (never silence)
orig_post = admin._wifi_post


def post_then_interrupt(r, form):
    orig_post(r, form)
    raise KeyboardInterrupt


admin._wifi_post = post_then_interrupt
rc, d, out, err = jj(R + ["wifi", "set", "--band", "2g", "--hidden", "on", "--yes"])
admin._wifi_post = orig_post
assert rc == 130 and d["applied"] and d["verified"] is False and "interrupted after request(s) went out" in d["error"], d
assert jj(R + ["wifi", "set", "--band", "2g", "--hidden", "off", "--yes"])[1]["verified"]
# the read-back waits out HTTP 5xx too, and its hint fits the command
calls = []


def flaky():
    calls.append(1)
    if len(calls) == 1:
        raise client.NotReady("xqnetwork/wifi_detail_all: HTTP 502")
    return True, "ok"


assert commands._settled(flaky, True) == (True, "ok") and len(calls) == 2


def down():
    raise client.NotReady("xqnetwork/wifi_detail_all: HTTP 502")


ok, detail = commands._settled(down, True, hint="check with `xiaomi-router wifi`", wait=0.05)
assert ok is False and detail.endswith("check with `xiaomi-router wifi`") and "portfwd" not in detail, detail
# separate bands (bsd 0): only the 2.4 GHz network changes; 5 GHz is sent as the router reports it
F.bsd = 0
rc, d, out, err = jj(R + ["wifi", "set", "--band", "2g", "--ssid", "Office_24", "--hidden", "on", "--yes"])
assert rc == 0 and d["verified"], d
form = F.wifi_forms[-1]
assert form["bsd"] == "0" and form["ssid1"] == "Office_24" and form["hidden1"] == "1" and form["ssid2"] == "Office_Demo"
assert form["hidden2"] == "0" and form["user_confirm"] == "0" and form["pwd2"] == WIFI_SECRET and "pwd3" not in form
assert F.wifi[0]["ssid"] == "Office_24" and F.wifi[1]["ssid"] == "Office_Demo"
clean(out, err)
# a new password, from a file only; never printed
newpw = secret("wifi.pw", "Demo-Wifi-Pass-1\n")
rc, d, out, err = jj(R + ["wifi", "set", "--band", "5g", "--password-file", newpw, "--yes"])
assert rc == 0 and d["verified"] and "the new password (not shown)" in d["check"], d
assert F.wifi[1]["password"] == "Demo-Wifi-Pass-1" and F.wifi[0]["password"] == WIFI_SECRET
assert "Demo-Wifi-Pass-1" not in out + err and "<new, from %s>" % newpw in d["plan"]["requests"][0]
clean(out, err)
for bad in (secret("short.pw", "short"), secret("open.pw", "Demo-Wifi-Pass-2", 0o644), secret("sp.pw", "has a space1")):
    rc, out, err = run(R + ["wifi", "set", "--password-file", bad, "--yes"])
    assert rc == 2 and "Demo-Wifi" not in out + err, (bad, err)
# the router asks to confirm a DFS wait: sent again with user_confirm=1, as the page does
F.need_confirm, n = 1, len(F.wifi_forms)
rc, d, out, err = jj(R + ["wifi", "set", "--band", "2g", "--ssid", "Office_DFS", "--yes"])
assert rc == 0 and d["verified"] and d["result"]["need_confirm"] and \
    [f["user_confirm"] for f in F.wifi_forms[n:]] == ["0", "1"], d
# this host on the router's Wi-Fi: refused unless --from-wifi
F.caller = "02:00:00:00:00:30"  # Owner phone, 5 GHz
n = len(F.writes())
rc, out, err = run(R + ["wifi", "set", "--ssid", "Office_Demo", "--yes"])
assert rc == 2 and "this host is on this router's Wi-Fi (5G" in err and len(F.writes()) == n, err
rc, d, out, err = jj(R + ["wifi", "set", "--ssid", "Office_Demo", "--from-wifi", "--yes"])
assert rc == 0 and "expect to lose the connection" in d["plan"]["note"]
F.caller = "02:00:00:00:00:20"  # nas, wired
assert "This host's link: wired" in jj(R + ["wifi", "set", "--ssid", "Office_Wired", "--dry-run"])[1]["plan"]["note"]
# the router's page builds the request with a field this command does not fill: refused, nothing sent
saved = F.pages["setting/wifi"]
F.pages["setting/wifi"] = saved.replace("user_confirm: 0", "txbf1: txbf1,\n user_confirm: 0")
n = len(F.writes())
rc, out, err = run(R + ["wifi", "set", "--ssid", "Office_X", "--yes"])
assert rc == 1 and "txbf1" in err and "nothing was sent" in err and len(F.writes()) == n, err
F.pages["setting/wifi"] = "<script>$.get('/cgi-bin/luci/;stok=%(stok)s/api/xqnetwork/wifi_detail_all')</script>"
rc, out, err = run(R + ["wifi", "set", "--ssid", "Office_X", "--yes"])
assert rc == 1 and "does not use xqnetwork/set_all_wifi" in err and len(F.writes()) == n
F.pages["setting/wifi"] = saved
# the real Wi-Fi page embeds every network's password in its inline `wifiinfo` JSON: `endpoints --grep` masks it,
# keeps an endpoint path under a password-named key, and leaves unquoted page code (pwd1: pwd1) as it is
F.pages["setting/wifi"] = saved + (
    "\n<script>var wifiinfo = [{\"ifname\":\"wl1\",\"encryption\":\"psk2\",\"password\":\"%s\",\"pwd5g\":'%s',"
    "\"kickthreshold\":\"0\"}];\nvar urls = {setPassword: '/cgi-bin/luci/;stok=%%(stok)s/api/xqsystem/set_name_password',"
    " emptyPwd: \"\"};</script>" % (WIFI_SECRET, WIFI_SECRET))
rc, d, out, err = jj(R + ["endpoints", "--grep", "wifiinfo|setPassword|pwd1", "setting/wifi"])
text = json.dumps(d)
assert rc == 0 and WIFI_SECRET not in text and '"password\\":\\"***\\"' in text and "pwd5g\\\":'***'" in text, text
assert "api/xqsystem/set_name_password" in text and "pwd1: pwd1" in text and "emptyPwd: \\\"\\\"" in text, text
rc, out, err = run(R + ["endpoints", "--grep", "wifiinfo", "--chars", "2000", "setting/wifi"])
assert rc == 0 and WIFI_SECRET not in out + err and '"password":"***"' in out, out
rc, d, out, err = jj(R + ["endpoints", "setting/wifi"])
assert rc == 0 and WIFI_SECRET not in out + err and "xqsystem/set_name_password" in out, out
assert commands.mask('{"psk":"x\\"y","token":"t","pass":"","ssid":"Demo"}') == \
    '{"psk":"***","token":"***","pass":"","ssid":"Demo"}'
# every quote shape page code uses; endpoint paths stay (the listing needs them), a password with /api/ in it does not
for raw, want in (('"{\\"password\\":\\"x3\\"}"', '"{\\"password\\":\\"***\\"}"'),
                  ('&quot;password&quot;:&quot;x4&quot;', '&quot;password&quot;:&quot;***&quot;'),
                  ('pwd5g: `x5`', 'pwd5g: `***`'), ('{"wifi-password":"x6"}', '{"wifi-password":"***"}'),
                  ("wpa_key: 'x7'", "wpa_key: '***'"), ("wifiKey: 'x8'", "wifiKey: '***'"),
                  ('{"wpakey":"x9","wepkey1":"x10"}', '{"wpakey":"***","wepkey1":"***"}'),
                  ('"password":"ab/api/cd"', '"password":"***"'), ('"hotkey":"ctrl"', '"hotkey":"ctrl"'),
                  ("{monkey: 'banana'}", "{monkey: 'banana'}"),
                  ("getToken: '/api/xqsystem/token'", "getToken: '/api/xqsystem/token'"),
                  ('var pwdApi = "/api/xqsystem/set_name_password"', 'var pwdApi = "/api/xqsystem/set_name_password"'),
                  ("setPassword: '/cgi-bin/luci/;stok=abc/api/xqsystem/set_name_password'",
                   "setPassword: '/cgi-bin/luci/;stok=***/api/xqsystem/set_name_password'")):
    assert commands.mask(raw) == want, (raw, commands.mask(raw))

F.pages["setting/wifi"] = saved
# a current password the page would decode first, an open network, an unknown radio layout: refused
F.wifi[0]["password"] = "a&amp;b-demo-pw"
rc, out, err = run(R + ["wifi", "set", "--band", "5g", "--ssid", "Office_X", "--yes"])
assert rc == 2 and "pwddecode" in err and "a&amp;b" not in out + err and len(F.writes()) == n
rc, d, out, err = jj(R + ["wifi", "set", "--band", "all", "--password-file", newpw, "--yes"])
assert rc == 0 and d["verified"] and F.wifi[0]["password"] == "Demo-Wifi-Pass-1"
F.wifi[1]["encryption"] = "none"
rc, out, err = run(R + ["wifi", "set", "--band", "5g", "--password-file", newpw, "--yes"])
assert rc == 2 and "open" in err
F.wifi[1]["encryption"] = "mixed-psk"
F.wifi[0]["ifname"] = "ra0"
assert run(R + ["wifi", "set", "--ssid", "Office_X", "--yes"])[0] == 1
F.wifi[0]["ifname"] = "wl1"
# a field the router does not report is never sent as a blank: refused, nothing sent (also without bsd)
n = len(F.wifi_forms)
for key in ("encryption", "txpwr", "status", "hidden"):
    saved_v = F.wifi[0].pop(key)
    rc, out, err = run(R + ["wifi", "set", "--band", "5g", "--ssid", "Office_X", "--yes"])
    assert rc == 1 and "reports no %s" % key in err and "nothing sent" in err and len(F.wifi_forms) == n, (key, err)
    F.wifi[0][key] = saved_v
saved_ci = F.wifi[1].pop("channelInfo"), F.wifi[1].pop("channel")
assert "reports no channel" in run(R + ["wifi", "set", "--ssid", "Office_X", "--yes"])[2]
F.wifi[1]["channelInfo"], F.wifi[1]["channel"] = saved_ci
F.override["xqnetwork/wifi_detail_all"] = json.dumps({"code": 0, "info": F.wifi})
rc, out, err = run(R + ["wifi", "set", "--ssid", "Office_X", "--yes"])
assert rc == 1 and "(bsd)" in err and len(F.wifi_forms) == n
del F.override["xqnetwork/wifi_detail_all"]
assert run(R + ["wifi", "set", "--yes"])[0] == 2  # nothing to change
F.noop_writes = True
rc, d, out, err = jj(R + ["wifi", "set", "--band", "2g", "--ssid", "Office_Y", "--yes"])
assert rc == 1 and d["verified"] is False and "2.4G ssid is Office_Demo, not Office_Y" in d["check"], d
F.noop_writes = False
rc, d, out, err = jj(R + ["wifi"])  # the plain listing still works
assert rc == 0 and len(d["networks"]) == 3
clean(json.dumps(F.log[-1:]))

# --- admin-password: a plan only; never sent ----------------------------------------------------------------------------
F.log.clear()
apw = secret("admin.pw", "New-Admin-Pass-42\n")
rc, d, out, err = jj(R + ["admin-password", "set", "--new-password-file", apw, "--dry-run"])
assert rc == 0 and d["dry_run"] and d["applied"] is False and "[NOT SENT]" in d["plan"]["requests"][0]
assert "New-Admin-Pass-42" not in out + err and F.log == []
rc, d, out, err = jj(R + ["admin-password", "set", "--new-password-file", apw, "--yes"])
assert rc == 1 and d["applied"] is False and "refused" in d["error"] and F.log == [] and F.sent(
    "xqsystem/set_name_password") == []
assert "New-Admin-Pass-42" not in out + err
for bad in (secret("weak.pw", "alllowercase"), secret("open-admin.pw", "New-Admin-Pass-42", 0o644)):
    assert run(R + ["admin-password", "set", "--new-password-file", bad, "--dry-run"])[0] == 2
assert run(R + ["admin-password", "set", "--dry-run"])[0] == 2 and F.log == []

# --- config backup ------------------------------------------------------------------------------------------------------
bk = os.path.join(_env.TMP, "router.backup")
rc, d, out, err = jj(R + ["config", "backup", bk, "--dry-run"])
assert rc == 0 and d["dry_run"] and not os.path.exists(bk) and F.sent("misystem/c_backup") == []
assert d["plan"]["requests"][0] == "GET misystem/c_backup keys=mi_basic_info,mi_network_info,mi_wifi_info"
assert "TARGET UNIT: %s = routerId %s" % (F.url, F.router_id) in run(R + ["config", "backup", bk, "--dry-run"])[1]
# like every other write: --yes or a typed y; without, nothing is sent (the router writes nothing)
rc, d, out, err = jj(R + ["config", "backup", bk])
assert rc == 3 and d["applied"] is False and "--yes" in err and F.sent("misystem/c_backup") == [], (rc, d, err)
rc, out, err = run(R + ["config", "backup", bk], tty=True, answer="n")
assert rc == 1 and "not confirmed" in out and "Apply? [y/N]" in err and F.sent("misystem/c_backup") == []
assert not os.path.exists(bk)
rc, out, err = run(R + ["config", "backup", bk], tty=True, answer="y")
assert rc == 0 and open(bk, "rb").read() == F.backup, (rc, out, err)
os.remove(bk)
rc, d, out, err = jj(R + ["config", "backup", bk, "--yes"])
assert rc == 0 and d["bytes"] == len(F.backup) and open(bk, "rb").read() == F.backup, d
assert os.stat(bk).st_mode & 0o777 == 0o600 and F.sent("misystem/c_backup")[-1][0] == "GET"
clean(out, err)
assert run(R + ["config", "backup", bk, "--yes"])[0] == 2  # never overwritten
bk2 = os.path.join(_env.TMP, "router2.backup")
rc, d, out, err = jj(R + ["config", "backup", bk2, "--keys", "mi_wifi_info", "--yes"])
assert rc == 0 and F.backups[-1]["keys"] == ["mi_wifi_info"]
n = len(F.sent("misystem/c_backup"))
assert run(R + ["config", "backup", os.path.join(_env.TMP, "b3"), "--keys", "mi_other"])[0] == 2
F.override["misystem/c_backup"] = json.dumps({"code": 0, "file": "../../etc/passwd"})
rc, out, err = run(R + ["config", "backup", os.path.join(_env.TMP, "b4"), "--yes"])
assert rc == 1 and "not a plain name" in err and not os.path.exists(os.path.join(_env.TMP, "b4"))
F.override["misystem/c_backup"] = json.dumps({"code": 0, "file": "gone.tar.gz"})  # the download answers an error
rc, out, err = run(R + ["config", "backup", os.path.join(_env.TMP, "b5"), "--yes"])
assert rc == 1 and "code 1523" in err and not os.path.exists(os.path.join(_env.TMP, "b5"))
del F.override["misystem/c_backup"]
F.pages["setting/upgrade"] = "<script>var u = '/cgi-bin/luci/;stok=%(stok)s/api/misystem/c_backup';</script>"
assert run(R + ["config", "backup", os.path.join(_env.TMP, "b6"), "--yes"])[0] == 1
F.pages["setting/upgrade"] = F.pages["setting/upgrade"] + "'/api/misystem/c_download'"
rc, out, err = run(R + ["config", "backup", os.path.join(_env.TMP, "b6"), "--yes"])
assert rc == 1 and "no backup items" in err
assert F.writes() == [x for x in F.writes() if x[1] == "misystem/c_backup"]

# --- bandwidth, qos -------------------------------------------------------------------------------------------------------
rc, d, out, err = jj(R + ["bandwidth"])
assert rc == 0 and d["down_bytes_s"] == 1200 and d["up_bytes_s"] == 300
assert "down 10 kbit/s, up 2 kbit/s" in run(R + ["bandwidth"])[1]
F.log.clear()
rc, d, out, err = jj(R + ["bandwidth", "test", "--dry-run"])
assert rc == 0 and d["dry_run"] and F.bw_tests == 0 and F.writes() == [] and "saturates" in d["plan"]["note"]
assert d["plan"]["unit"].startswith("%s = routerId %s" % (F.url, F.router_id))
assert run(R + ["bandwidth", "test", "--dry-run"])[1].splitlines()[1].startswith(TARGET)
assert run(R + ["--no-input", "bandwidth", "test"])[0] == 3 and F.bw_tests == 0
rc, d, out, err = jj(R + ["bandwidth", "test", "--yes"])
assert rc == 0 and d["verified"] and d["result"]["download_test"]["bandwidth"] == "92.5" and F.bw_tests == 1
assert d["result"]["upload_test"] == {"upload": "4100", "bandwidth": "33.1"}
assert [x[0] for x in F.writes()] == ["POST", "POST"]
rc, d, out, err = jj(R + ["qos"])
assert rc == 0 and d["enabled"] is False and d["mode"] == 3 and d["devices"] == 1 and d["band"]["download"] == "500"
assert F.sent("misystem/qos_mode") == []  # the page's own automatic qos_mode call is not copied
assert "QoS:      off, mode 3" in run(R + ["qos", "status"])[1]

# --- the main router's own Wi-Fi clients (empty parent), wired clients ------------------------------------------------------
F.extra_devices = [{"mac": "02:00:00:00:00:33", "oname": "tablet", "name": "", "isap": 0, "parent": "", "online": 1,
                    "type": 3, "ip": [{"ip": "192.168.31.33", "active": 1, "online": "60"}]},
                   {"mac": "02:00:00:00:00:34", "oname": "printer", "name": "", "isap": 0, "parent": "", "online": 1,
                    "type": 1, "ip": [{"ip": "192.168.31.34", "active": 1, "online": "60"}]}]
rc, d, out, err = jj(R + ["devices"])
dv = {x["name"]: x for x in d["devices"]}
assert dv["tablet"]["node"] == "Xiaomi_TEST" and dv["tablet"]["node_match"] == "main" and dv["tablet"]["connection"] == "5G"
assert dv["printer"]["node"] is None and dv["printer"]["connection"] == "wired" and dv["nas"]["node"] is None
rc, out, err = run(R + ["devices", "--node", "Xiaomi_TEST"])
assert "tablet" in out and "laptop" in out and "printer" not in out, out
rc, d, out, err = jj(R + ["mesh", "--clients"])
nd = {n["name"]: n for n in d["nodes"]}
assert sorted(x["name"] for x in nd["Xiaomi_TEST"]["devices"]) == ["laptop", "tablet"]
assert sorted(x["name"] for x in d["wired"]) == ["nas", "printer"]
rc, out, err = run(R + ["whois", "tablet"])
assert "connection:  5G via Xiaomi_TEST" in out, out
# with only the old published type mapping (no typeDict on the page), an empty parent is not trusted to mean Wi-Fi
saved_home, saved_cache = F.pages["home"], os.path.join(_env.CONFIG, "typedict.json")
F.pages["home"] = "<script>$.get('/cgi-bin/luci/;stok=%(stok)s/api/misystem/devicelist')</script>"
os.remove(saved_cache)
rc, d, out, err = jj(R + ["devices"])
dv = {x["name"]: x for x in d["devices"]}
assert d["connection_source"] == "published" and dv["tablet"]["node"] is None and dv["printer"]["node"] is None, dv
F.pages["home"] = saved_home
F.extra_devices = []

# --- the WAN port: wan, status health, units ------------------------------------------------------------------------------
rc, d, out, err = jj(R + ["wan"])
assert rc == 0 and d["port"] == {"link": True, "speed_mbps": 1000, "errors": []}, d["port"]
assert "port:     link up, 1000 Mbit/s" in run(R + ["wan"])[1]
rc, d, out, err = jj(R + ["status"])
assert d["summary"]["wan_link"] is True and d["summary"]["wan_speed_mbps"] == 1000
assert "WAN up (1000 Mbit/s link)" in run(R + ["status"])[1]
rc, d, out, err = jj(R + ["units"])
assert d["units"][0]["wan_link"] is True and d["units"][0]["wan_speed_mbps"] == 1000
assert "WAN port link up, 1000 Mbit/s" in run(R + ["units"])[1]
F.wan_link, F.wan_speed = 0, "0"
assert "port:     no link" in run(R + ["wan"])[1]
assert "(no link on the WAN port)" in run(R + ["status"])[1]
F.override["xqnetwork/wan_link"] = '{"code": 1, "msg": "no"}'
rc, d, out, err = jj(R + ["wan"])
assert rc == 0 and d["port"]["link"] is None and d["port"]["errors"], d["port"]
del F.override["xqnetwork/wan_link"]
F.wan_link, F.wan_speed = 1, "1000"

F.stop()
print("feature checks ok (python %s)" % sys.version.split()[0])
