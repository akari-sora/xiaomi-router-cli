"""Offline checks of the multi-router config (registry, per-router sessions and passwords), `lan`, `mode`, static WAN,
LAN change, DHCP --auto, `mesh scan|add|status`, and the first-run wizard (`init`) against the fake router."""
import json
import os
import shutil
import sys
import time
import urllib.error
import urllib.parse

import _env
from _env import CONFIG, run
from fakerouter import PASSWORD, FakeRouter

from xiaomi_router import client, commands, discover, setup

commands.SETTLE = 0.3
setup.LAN_RESTART_WAIT = 0.3
setup.INITED_WAIT = 0.3
setup.NONCE_POLL = 0.001
_real_open = client._OPENER.open


def _local_only(req, *a, **kw):
    """Safety net: these checks talk to the fake router on 127.0.0.1 only, never to a real address."""
    host = urllib.parse.urlsplit(req.full_url).hostname
    if host != "127.0.0.1":
        raise urllib.error.URLError("the tests never contact %s" % host)
    return _real_open(req, *a, **kw)


client._OPENER.open = _local_only


def pw_for(fake, text=PASSWORD):
    path = client.password_path(fake.url)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, 0o600)
    return path


def secret(name, text, mode=0o600):
    path = os.path.join(_env.TMP, name)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)
    return path


def jj(argv, **kw):
    rc, out, err = run(["--json"] + argv, **kw)
    assert "Traceback" not in err, err
    return rc, (json.loads(out) if out.strip() else None), out, err


# --- registry and per-router sessions -------------------------------------------------------------------------------
_env.reset_config()
A, B = FakeRouter().start(), FakeRouter().start()
assert run(["routers", "add", "main", A.url, "--note", "the mesh"])[0] == 0
assert run(["routers", "add", "annex", B.url])[0] == 0
assert run(["routers", "add", "main", B.url])[0] == 1  # exists
assert run(["routers", "add", "192.168.1.1", B.url])[0] == 2 and run(["routers", "add", "bad name", B.url])[0] == 2
reg = json.load(open(client.registry_path()))
assert reg["main"] == {"url": A.url, "note": "the mesh"} and os.stat(client.registry_path()).st_mode & 0o777 == 0o600
pw_for(A)
assert not os.path.exists(client.unit_path(A.url))
assert run(["--router", "main", "devices"])[0] == 0 and A.login_attempts == 1  # a name resolves
# a stored password without a unit binding (files from before 0.4.1) is accepted once and recorded with the session's
assert client.load_unit(A.url) == {"password": {"routerId": A.router_id, "hardware": "RN06"},
                                   "session": {"routerId": A.router_id, "hardware": "RN06"}}, client.load_unit(A.url)
assert os.stat(client.unit_path(A.url)).st_mode & 0o777 == 0o600
assert os.path.exists(client.stok_path(A.url)) and not os.path.exists(client.stok_path(B.url))
assert client.load_session(B.url) is None
# B has no password: A's session is never sent to B
rc, out, err = run(["--router", "annex", "devices"])
assert rc == 4 and B.login_attempts == 0 and B.sent("misystem/devicelist") == [], (rc, err)
pw_for(B, "other password")
B.password = "other password"
assert run(["--router", B.url, "devices"])[0] == 0 and B.login_attempts == 1
assert client.load_session(A.url) != client.load_session(B.url)
assert run(["--router", "main", "devices"])[0] == 0 and A.login_attempts == 1  # A's session kept
rc, d, out, err = jj(["--router", "main", "credentials"])
known = {e["url"] or e["key"]: e for e in d["known_routers"]}
assert rc == 0 and known[A.url]["name"] == "main" and known[A.url]["session"] and known[B.url]["password_file"], known
assert PASSWORD not in out
rc, d, out, err = jj(["routers", "list"])
assert rc == 0 and {e["name"] for e in d["routers"]} == {"main", "annex"}
# the single-router files are written for the default router only
assert not os.path.exists(client.stok_path())
client.save_session(client.DEFAULT_ROUTER, "abcdef0123456789")
assert open(client.stok_path()).read() == "abcdef0123456789\n" and client.load_session(client.DEFAULT_ROUTER)
assert client.load_session(A.url) is not None and client.load_session("http://192.168.50.1") is None
assert client.drop_session(client.DEFAULT_ROUTER) and not os.path.exists(client.stok_path())
assert run(["routers", "rm", "annex"])[0] == 0 and run(["routers", "rm", "annex"])[0] == 1
assert "annex" not in json.load(open(client.registry_path()))
assert client.router_key("http://192.168.50.1:8080") == "192.168.50.1_8080"

# --- lan, mode, mesh standalone, wan --------------------------------------------------------------------------------
R = ["--router", A.url]
rc, d, out, err = jj(R + ["lan"])
assert rc == 0 and d["ip"] == "192.168.31.1" and d["prefix"] == 24 and d["network"] == "192.168.31.0/24", d
assert d["dhcp"] == {"enabled": True, "start": "192.168.31.110", "end": "192.168.31.199", "lease": "12h"}, d
rc, out, err = run(R + ["lan"])
assert "192.168.31.1/24" in out and "192.168.31.110 - 192.168.31.199" in out
rc, d, out, err = jj(R + ["mode"])
assert d["mode"] == 0 and d["mode_name"] == "router" and d["standalone"] is False and "satellite" in d["role"], d
A.leaves = False
rc, d, out, err = jj(R + ["mode"])
assert d["standalone"] and "not part of a mesh" in d["role"]
rc, out, err = run(R + ["mesh"])
assert rc == 0 and "not part of a mesh" in out
A.leaves = True
rc, d, out, err = jj(R + ["wan"])
assert d["mode"] == "PPPoE" and d["link_state"] == "up"

# --- wan static ----------------------------------------------------------------------------------------------------
assert run(R + ["wan", "static", "203.0.113.10/29", "203.0.113.9", "203.0.113.53", "--dry-run"])[0] == 0
assert A.writes() == []
for bad in (["203.0.113.10/29", "198.51.100.1", "203.0.113.53"], ["203.0.113.8/29", "203.0.113.9", "203.0.113.53"],
            ["203.0.113.10/29", "203.0.113.10", "203.0.113.53"], ["x", "203.0.113.1", "203.0.113.53"],
            ["203.0.113.10/29", "203.0.113.9", "203.0.113.53", "203.0.113.54", "203.0.113.55"]):
    assert run(R + ["wan", "static"] + bad + ["--yes"])[0] == 2 and A.writes() == [], bad
assert run(R + ["--no-input", "wan", "static", "203.0.113.10/29", "203.0.113.9", "203.0.113.53"])[0] == 3
rc, d, out, err = jj(R + ["wan", "static", "203.0.113.10/255.255.255.248", "203.0.113.9", "203.0.113.53", "--yes"])
assert rc == 0 and d["verified"] and "web/setting/wan" in d["plan"]["note"] and "session may end" in d["plan"]["note"], d
sent = A.sent("xqnetwork/set_wan")[0][2]
assert sent == {"wanType": "static", "staticIp": "203.0.113.10", "staticMask": "255.255.255.248",
                "staticGateway": "203.0.113.9", "dns1": "203.0.113.53", "dns2": ""}, sent
rc, d, out, err = jj(R + ["wan"])
assert d["mode"] == "static address" and d["ipv4"][0]["ip"] == "203.0.113.10"
A.noop_writes = True
rc, d, out, err = jj(R + ["wan", "static", "203.0.113.11/29", "203.0.113.9", "203.0.113.53", "--yes"])
assert rc == 1 and d["applied"] is True and d["verified"] is False
A.noop_writes = False

# --- lan set -------------------------------------------------------------------------------------------------------
A.log.clear()
for bad in (["233.252.0.8/24"], ["192.168.50.0/24"], ["192.168.50.255/24"], ["192.168.50.1/31"], ["192.168.50.1/8"],
            ["192.168.50.1/24", "--dhcp-start", "10"], ["192.168.50.1/24", "--dhcp-start", "50", "--dhcp-end", "10"],
            ["192.168.50.1/24", "--dhcp-start", "1", "--dhcp-end", "300"]):
    assert run(R + ["lan", "set"] + bad + ["--yes"])[0] == 2 and A.writes() == [], bad
rc, d, out, err = jj(R + ["lan", "set", "192.168.50.1/24", "--dhcp-start", "100", "--dhcp-end", "200", "--dry-run"])
reqs = d["plan"]["requests"]
assert rc == 0 and d["dry_run"] and reqs == [
    "GET xqnetwork/set_lan_dhcp leasetime=720m start=100 end=200 limit=101 ignore=0 dns1= dns2= router=",
    "GET xqnetwork/set_lan_ip ip=192.168.50.1 mask=255.255.255.0"], reqs
assert "moves the admin address to 192.168.50.1" in d["plan"]["note"] and "restarts" in d["plan"]["note"]
assert "web/setting/lannetset" in d["plan"]["note"] and A.writes() == []
# the router's own LAN page is read first and must use the calls (S10)
assert "LAN page (web/setting/lannetset) uses these calls: yes" in d["plan"]["note"] and A.sent("web/setting/lannetset")
real_page = A.pages["setting/lannetset"]
A.pages["setting/lannetset"] = "<script>$.getJSON('/cgi-bin/luci/;stok=%(stok)s/api/xqnetwork/set_lan_ip')</script>"
rc, out, err = run(R + ["lan", "set", "192.168.50.1/24", "--dhcp-start", "100", "--dhcp-end", "200", "--yes"])
assert rc == 1 and "does not use xqnetwork/set_lan_dhcp" in err and A.writes() == [], (rc, err)
assert run(R + ["lan", "set", "192.168.50.1/24", "--dry-run"])[0] == 0  # without --dhcp-* set_lan_ip is enough
A.pages["setting/lannetset"] = "<script>$.getJSON('/cgi-bin/luci/;stok=%(stok)s/api/xqnetwork/set_lan_dhcp')</script>"
rc, out, err = run(R + ["lan", "set", "192.168.50.1/24", "--yes"])
assert rc == 1 and "does not use xqnetwork/set_lan_ip" in err and A.writes() == [], (rc, err)
A.pages["setting/lannetset"] = real_page
assert "also with --dry-run" in " ".join(run(["lan", "set", "--help"])[1].split())
# a range needs a /24 (the page sends host numbers only then)
assert run(R + ["lan", "set", "10.20.0.1/16", "--dhcp-start", "100", "--dhcp-end", "200", "--yes"])[0] == 2
assert A.writes() == []
NEW = "http://192.168.50.1"


def restore_a():
    """The checks below keep the fake at A.url: undo the move of A's password and session to the new address."""
    for f in (client.password_path(NEW), client.stok_path(NEW), client.unit_path(NEW)):
        if os.path.exists(f):
            os.remove(f)
    pw_for(A)
    A.lan_ip, A.lan_mask = "192.168.31.1", "255.255.255.0"


# the router answers at the new address (here: the fake, via the test hook)
real_new = setup._new_router
setup._new_router = lambda url, timeout: real_new(A.url, timeout)
rc, d, out, err = jj(R + ["lan", "set", "192.168.50.1/24", "--dhcp-start", "100", "--dhcp-end", "200", "--yes"])
assert rc == 0 and d["verified"] and "192.168.50.1/24" in d["check"], d
sent = [(x[0], x[1]) for x in A.writes()]
assert sent[-2:] == [("GET", "xqnetwork/set_lan_dhcp"), ("GET", "xqnetwork/set_lan_ip")], sent  # the address moves last
# the stored password, session and unit binding now belong to the new address (S9)
assert not os.path.exists(client.password_path(A.url)) and open(client.password_path(NEW)).read() == PASSWORD
assert os.path.exists(client.stok_path(NEW)) and client.load_unit(NEW)["password"]["routerId"] == A.router_id
assert any("moved to" in x for x in d["credentials"]), d["credentials"]
restore_a()
A.lan_ip = "192.168.50.1"
rc, d, out, err = jj(R + ["lan"])
assert d["dhcp"]["start"] == "192.168.50.100" and d["dhcp"]["end"] == "192.168.50.200", d  # end from start + limit
# the range not taken (here: a router that answers 0 and changes nothing): NOT VERIFIED, with the range it reports
real_set = A.ep_xqnetwork_set_lan_dhcp
A.ep_xqnetwork_set_lan_dhcp = lambda p: {"code": 0}
rc, d, out, err = jj(R + ["lan", "set", "192.168.50.1/24", "--dhcp-start", "10", "--dhcp-end", "20", "--yes"])
assert rc == 1 and d["applied"] is True and d["verified"] is False and "DHCP range is" in d["check"], (rc, d)
A.ep_xqnetwork_set_lan_dhcp = real_set
restore_a()
# the router restarts: HTTP 503 for a while, then it answers (waited for, not "did not answer"); the session did not
# survive, so the new settings are not read back: applied, not checked (verified None), and the next step is said
real_ip = A.ep_xqnetwork_set_lan_ip


def restarting(p):
    reply = real_ip(p)
    A.tokens.clear()
    A.down = 3
    return reply


A.ep_xqnetwork_set_lan_ip = restarting
rc, d, out, err = jj(R + ["lan", "set", "192.168.50.1/24", "--dhcp-start", "100", "--dhcp-end", "200", "--yes"])
assert rc == 0 and d["applied"] is True and d["verified"] is None and A.down == 0, (rc, d)
assert "DHCP range 100-200 is not checked: log in there" in d["check"] and "`lan`" in d["check"], d["check"]
assert os.path.exists(client.password_path(NEW))  # it answered at the new address as the same unit: moved
restore_a()
rc, out, err = run(R + ["lan", "set", "192.168.50.1/24", "--yes"])
assert rc == 0 and "applied; the router answers at http://192.168.50.1; its LAN settings are not checked" in out, out
A.ep_xqnetwork_set_lan_ip = real_ip
restore_a()
# nothing answers at the new address: NOT VERIFIED, applied stays true, nothing moved
setup._new_router = lambda url, timeout: real_new("http://127.0.0.1:9", timeout)
rc, d, out, err = jj(R + ["lan", "set", "10.0.51.1/24", "--yes"])
assert rc == 1 and d["applied"] is True and d["verified"] is False and "did not answer" in d["check"], d
assert os.path.exists(client.password_path(A.url)) and "credentials" not in d
setup._new_router = real_new
restore_a()
# through a tunnel (--proxy-command): the new address is reached through a second tunnel to it, never directly (the
# relay here always connects to the fake and logs the target it was given)
relay = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_relay.py")
relay_log = os.path.join(_env.TMP, "relay-lan.log")
os.environ["XR_RELAY_LOG"] = relay_log
A_PORT = A.httpd.server_address[1]
rc, d, out, err = jj(R + ["--proxy-command", "%s %s 127.0.0.1 %d %%h %%p" % (sys.executable, relay, A_PORT), "lan",
                          "set", "192.168.50.1/24", "--yes"])
targets = set(open(relay_log).read().splitlines())
assert rc == 0 and d["verified"], (rc, d, err)
assert targets == {"127.0.0.1:%d 127.0.0.1 %d" % (A_PORT, A_PORT), "127.0.0.1:%d 192.168.50.1 80" % A_PORT}, targets
restore_a()
# the default router's admin.password is shared with other tools: copied with its own binding (admin.unit), and both
# stay for the old address; the address's own files move, and its single-router `stok` goes
U1 = {"routerId": "r-1", "hardware": "RN06"}
client._write_private(client.password_path(), "legacy")
client.save_unit(None, "password", U1)
client.save_unit(client.DEFAULT_ROUTER, "session", U1)
client.save_session(client.DEFAULT_ROUTER, "abcdef0123456789")
done = setup._move_credentials(client.DEFAULT_ROUTER, NEW)
assert open(client.password_path(NEW)).read() == "legacy" and open(client.password_path()).read() == "legacy", done
assert client.load_unit(NEW) == {"password": U1, "session": U1} and client.load_unit(None) == {"password": U1}, done
assert not os.path.exists(client.unit_path(client.DEFAULT_ROUTER)) and client.load_session(client.DEFAULT_ROUTER) is None
assert client.load_session(NEW) == "abcdef0123456789" and not os.path.exists(client.stok_path()), done
client._write_private(client.password_path(NEW), "keep")
assert "exists" in setup._move_credentials(client.DEFAULT_ROUTER, NEW)[0]  # never over an existing file
assert open(client.password_path(NEW)).read() == "keep"
for f in (client.password_path(), client.password_path(NEW), client.unit_path(NEW), client.unit_path(None),
          client.stok_path(NEW)):
    os.remove(f)
A.lan_ip, A.lan_mask = "192.168.31.1", "255.255.255.0"

# --- dhcp add --auto -------------------------------------------------------------------------------------------------
rc, d, out, err = jj(R + ["dhcp", "add", "02:00:00:00:00:a1", "--auto", "--name", "mac-one", "--yes"])
ip1 = d["plan"]["reservation"]["ip"]
assert rc == 0 and d["verified"] and ip1 == "192.168.31.4", d  # .1 router, .2 .3 nodes, .20 .30 .31 devices
rc, d, out, err = jj(R + ["dhcp", "add", "02:00:00:00:00:a2", "--auto", "--yes"])
assert d["plan"]["reservation"]["ip"] == "192.168.31.5"
assert run(R + ["dhcp", "add", "02:00:00:00:00:a3"])[0] == 2 and run(R + ["dhcp", "add", "02:00:00:00:00:a3",
                                                                       "192.168.31.9", "--auto"])[0] == 2

# --- mesh scan / add / status / remove --------------------------------------------------------------------------------
rc, d, out, err = jj(R + ["mesh", "scan"])
assert rc == 0 and d["candidates"][0]["mac"] == "02:00:00:00:05:10"
rc, d, out, err = jj(R + ["mesh", "status"])
assert rc == 0 and d["status"]["msg"] == "added"
before = A.mesh_extra
rc, d, out, err = jj(R + ["mesh", "add", "02:00:00:00:05:10", "--locate", "hall", "--dry-run"])
assert rc == 0 and d["dry_run"] and A.mesh_extra == before
assert run(R + ["mesh", "add", "zz", "--yes"])[0] == 2 and run(R + ["mesh", "add", "--yes"])[0] == 2
rc, d, out, err = jj(R + ["mesh", "add", "02:00:00:00:05:10", "--locate", "hall", "--wait", "2", "--yes"])
assert rc == 0 and d["verified"] and A.mesh_extra == before + 1, d
assert A.sent("xqnetwork/add_mesh_node")[-1][2] == {"mac": "02:00:00:00:05:10", "locate": "hall"}
assert run(R + ["mesh", "remove", "x"])[0] == 2
A.mesh_extra = 0
for st in (A, B):
    st.stop()

# --- init: status, refusal, every mode ---------------------------------------------------------------------------------
import hashlib  # noqa: E402

from fakerouter import DEVICE_ID, KEY, WIZARD_IV, WIZARD_KEY  # noqa: E402
from xiaomi_router import crypt  # noqa: E402

_env.reset_config()
F = FakeRouter().start()
F.inited = 0
F.key, F.iv = WIZARD_KEY, WIZARD_IV  # a factory unit's login page carries the wizard's own key / iv
F.router_id = "11111111-1111-1111-1111-111111111111"
FR = ["--router", F.url]
wifi = secret("wifi.pw", "WIFI-PASSWORD-SECRET")
admin = secret("admin.pw", "Adm1n-PASSWORD-SECRET")
pppoe = secret("pppoe.pw", "PPPOE-PASSWORD-SECRET")
up = secret("up.pw", "UPSTREAM-PASSWORD-SECRET")
SECRETS = ("WIFI-PASSWORD-SECRET", "Adm1n-PASSWORD-SECRET", "PPPOE-PASSWORD-SECRET", "UPSTREAM-PASSWORD-SECRET")
ADMIN = "Adm1n-PASSWORD-SECRET"
ADVICE = "do not run init again; the admin password is probably the new one"


def noleak(*texts):
    for t in texts:
        for sct in SECRETS:
            assert sct not in t, "a secret leaked"


def factory(fake=None):
    """The unit back in factory state, as after a factory reset: its init marker (one factory login per unit) goes."""
    (fake or F).inited = 0
    shutil.rmtree(setup._markers_dir(), ignore_errors=True)


def markers():
    d = setup._markers_dir()
    return [json.load(open(os.path.join(d, n))) for n in sorted(os.listdir(d)) if n.endswith(".json")] \
        if os.path.isdir(d) else []


real_new = setup._new_router
rc, d, out, err = jj(FR + ["init", "status"])
assert rc == 0 and d["state"] == "factory" and d["mesh_supported"] is True and {m["mode"] for m in d["wizard_modes"]
                                                                              if m["available"]} == set(setup.MODES)
rc, out, err = run(FR + ["endpoints", "--init"])  # the factory pages need no login
assert rc == 0 and F.login_attempts == 0
common = ["--ssid", "Xiaomi_Demo", "--wifi-password-file", wifi, "--admin-password-file", admin]
# the wizard's input rules, and every input checked before anything is sent
weak = secret("weak.pw", "alllowercase1")
cjk = secret("cjk.pw", "Ab1!密码xyz")
nine = secret("nine.pw", "Ab1!Ab1!A")  # 3 classes, 9 characters: chunk 22 wants 10
spaced = secret("spaced.pw", "Adm1n PASSWORD")
wifi_spaced = secret("wifi-spaced.pw", "wifi pass word")
bad_files = [secret("short.pw", "short"), secret("open.pw", "x" * 12, 0o644)]
for argv in (["init", "router", "--ssid", "x", "--admin-password-file", admin],
             ["init", "router", "--ssid", "x", "--wifi-password-file", bad_files[0], "--admin-password-file", admin],
             ["init", "router", "--ssid", "x", "--wifi-password-file", bad_files[1], "--admin-password-file", admin],
             ["init", "router", "--ssid", "x", "--wifi-password-file", wifi],
             ["init", "router", "--ssid", "x", "--wifi-password-file", wifi, "--admin-password-file", weak],
             ["init", "router", "--ssid", "x", "--wifi-password-file", wifi, "--admin-password-file", cjk],
             ["init", "router", "--ssid", "x", "--wifi-password-file", wifi, "--admin-password-file", nine],
             ["init", "router", "--ssid", "x", "--wifi-password-file", wifi, "--admin-password-file", spaced],
             ["init", "router", "--ssid", "x", "--wifi-password-file", wifi_spaced, "--admin-password-file", admin],
             ["init", "router", "--ssid", "x" * 29, "--wifi-password-file", wifi, "--admin-password-file", admin],
             ["init", "router", "--ssid", "小米" * 5, "--wifi-password-file", wifi, "--admin-password-file",
              admin],  # 10 CJK characters: 30 bytes
             ["init", "router", "--ssid", "   ", "--wifi-password-file", wifi, "--admin-password-file", admin],
             ["init", "router", "--router-name", "y" * 29] + common,
             ["init", "router", "--no-merge-bands", "--ssid-5g", "z" * 29] + common,
             ["init", "router", "--ssid", "x", "--wifi-password-file", wifi, "--admin-password-same-as-wifi"],
             ["init", "router", "--wan", "static", "203.0.113.10/29", "--ssid", "x", "--wifi-password-file", wifi,
              "--admin-password-file", admin],
             ["init", "router", "--wan", "static", "203.0.113.8/29", "--gateway", "203.0.113.9", "--dns",
              "203.0.113.53"] + common,  # the network address
             ["init", "router", "--wan", "static", "203.0.113.15/29", "--gateway", "203.0.113.9", "--dns",
              "203.0.113.53"] + common,  # the broadcast address
             ["init", "router", "--wan", "pppoe", "--ssid", "x", "--wifi-password-file", wifi, "--admin-password-file", admin],
             ["init", "router", "--wan", "bogus"] + common, ["init", "router", "--no-mesh-autojoin"] + common,
             ["init", "router", "--lan", "192.168.50.1/24"] + common, ["init", "wired-ap", "--lan", "192.168.50.1/24"] + common,
             ["init", "router", "--wifi-password-file", "/nonexistent"] + common[2:]):
    rc, out, err = run(FR + argv + ["--yes"])
    assert rc == 2 and F.writes() == [] and F.inited == 0 and F.factory_logins == [], (argv, rc, err)
    noleak(out, err)
assert "lan set 192.168.50.1/24" in run(FR + ["init", "router", "--lan", "192.168.50.1/24"] + common)[2]
assert setup._ssid_len("小米" * 4 + "abcd") == 28 and setup._ssid_len("\U0001f600") == 5  # as init.js counts
# a unit that asks for a complex Wi-Fi password (init_info wifi_complexPwd 1): 10+ characters, 3 classes
F.wifi_complex = 1
simple = secret("simple.pw", "abcdefgh12")
rc, out, err = run(FR + ["init", "router", "--ssid", "x", "--wifi-password-file", simple, "--admin-password-file",
                         admin, "--yes"])
assert rc == 2 and "complex Wi-Fi password" in err and F.factory_logins == [], err
assert run(FR + ["init", "router"] + common + ["--dry-run"])[0] == 2  # WIFI-PASSWORD-SECRET: 2 classes only
assert run(FR + ["init", "router", "--ssid", "x", "--wifi-password-file", secret("complex.pw", "Wifi-Complex-1"),
                 "--admin-password-file", admin, "--dry-run"])[0] == 0
F.wifi_complex = None
# the login page's key / iv must be the wizard's own (init.js Encrypt), or nothing is sent
F.key = KEY
rc, out, err = run(FR + ["init", "router"] + common + ["--yes"])
assert rc == 1 and "not the wizard's own" in err and F.writes() == [] and F.factory_logins == [], (rc, err)
F.key, F.iv = WIZARD_KEY, "00000000000000000000000000000000"
assert run(FR + ["init", "router"] + common + ["--yes"])[0] == 1 and F.factory_logins == []
F.iv = WIZARD_IV
# the country must be one the unit offers (xqsystem/country_code, the wizard's country page)
F.countries = ["US", "DE"]
rc, out, err = run(FR + ["init", "router"] + common + ["--yes"])
assert rc == 2 and "does not offer the country TW" in err and F.factory_logins == [], (rc, err)
assert F.sent("xqsystem/country_code")[-1][:2] == ("POST", "xqsystem/country_code")
assert F.sent("xqsystem/country_code")[-1][2] == {"language": "en"}
assert run(FR + ["init", "router", "--country", "DE"] + common + ["--dry-run"])[0] == 0
F.countries = None  # no list: not checked, said so
rc, d, out, err = jj(FR + ["init", "router"] + common + ["--dry-run"])
assert rc == 0 and "could not be read" in d["plan"]["note"], d["plan"]["note"]
F.countries = ["TW", "US", "DE"]
# --force-reinit: refused for every wizard mode (the final call would encrypt with "admin" as the old password)
for mode, extra in (("router", common), ("wired-ap", common),
                    ("wireless-relay", ["--upstream-ssid", "u", "--upstream-password-file", up] + common)):
    for state in (0, 1):
        F.inited = state
        rc, out, err = run(FR + ["init", mode, "--force-reinit"] + extra + ["--yes"])
        assert rc == 2 and "--force-reinit is refused" in err and F.writes() == [] and F.login_attempts == 0, (mode, err)
F.inited = 0
# plan contents (dry run): every call in the wizard's order, secrets masked, nothing sent
setup.PPPOE_POLL = 0.01
rc, d, out, err = jj(FR + ["init", "router", "--wan", "static", "203.0.113.10/29", "--gateway", "203.0.113.9", "--dns",
                           "203.0.113.53,203.0.113.54", "--timezone", "CST-8"] + common + ["--dry-run"])
reqs = d["plan"]["requests"]
assert rc == 0 and d["dry_run"] and F.writes() == [] and F.factory_logins == [] and markers() == [], (rc, d)
assert [x.replace("[UNVERIFIED] ", "").split()[1] for x in reqs] == [
    "xqsystem/login", "misystem/set_location", "misystem/set_language", "xqnetwork/check_wan_type",
    "misystem/set_ps_service", "xqnetwork/set_wan_new", "xqsystem/set_timezone", "misystem/vas_switch",
    "misystem/set_router_normal", "xqsystem/init_info"], reqs
assert [x.startswith("[UNVERIFIED]") for x in reqs] == [False] * 6 + [True] + [False] * 3, reqs
assert reqs[0].startswith("GET xqsystem/login username=admin logtype=2 nonce=<made when sent>") and \
    reqs[0].endswith("password=<hash of the factory password admin> init=1 privacy=1"), reqs[0]
assert reqs[1] == "POST misystem/set_location location=TW" and reqs[2] == "POST misystem/set_language language=en"
assert reqs[3] == "GET xqnetwork/check_wan_type (read only: its support160Mhz decides bw160)", reqs[3]
assert reqs[4] == "POST misystem/set_ps_service service=wantag interface=wan vid=0 opt=clean priority=0 profile=0"
assert reqs[5] == ("POST xqnetwork/set_wan_new wanType=static staticIp=203.0.113.10 staticMask=255.255.255.248 "
                   "staticGateway=203.0.113.9 dns1=203.0.113.53 dns2=203.0.113.54"), reqs[5]
assert reqs[7] == "POST misystem/vas_switch info=auto_upgrade=0 (the wizard ignores its answer)", reqs[7]
assert "password=<from %s>" % wifi in reqs[8] and "routerPwd=<the admin password>" in reqs[8] and "newPwd=<encrypted" in reqs[8]
assert "update=false" in reqs[8] and "bw160=<1 unless check_wan_type reports 160 MHz unsupported" in reqs[8]
assert "nonce=<made when sent>" in reqs[8] and reqs[9].startswith("GET xqsystem/init_info (until inited 1")
note = d["plan"]["note"]
assert "Wi-Fi name and password" in note and "jump host" in note and "lan set" in note and "privacy=1" in note
assert "not yet run on a unit" in note and "[UNVERIFIED]" in note and "xqsystem/set_timezone" in note
assert "key/iv: the wizard's own, read from /static/js/init.0c0ffee0.js (Encrypt)" in note, note  # F1
assert "Country TW: in the unit's list" in note and "timeout of at least 600 s" in note, note
assert "a second `init` on this unit is refused" in note
noleak(out, err)
assert F.sent("xqnetwork/set_wan_new") == [] and F.inited == 0
assert "bw160=0" in jj(FR + ["init", "router", "--no-bw160"] + common + ["--dry-run"])[1]["plan"]["requests"][7]
# no --yes, no terminal: exit 3 with the plan, nothing sent
rc, out, err = run(FR + ["--no-input", "init", "router", "--wan", "dhcp"] + common)
assert rc == 3 and F.inited == 0 and F.writes() == [] and F.factory_logins == [] and markers() == []
noleak(out, err)
# --save-password never replaces (or shadows) a stored password of this address unless asked (S7)
stored = pw_for(F, "the-household-password")
rc, out, err = run(FR + ["init", "router", "--save-password"] + common + ["--yes"])
assert rc == 2 and "--replace-password-file" in err and F.factory_logins == [] and F.writes() == [], (rc, err)
assert open(stored).read() == "the-household-password"
# ... and init never loads or sends a stored session or password of this address: only its own wizard token
client.save_session(F.url, "abcdef0123456789abcdef")
factory()
F.log.clear()
F.tokens_seen.clear()
rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp"] + common + ["--yes"])
assert rc == 0 and d["verified"] and "abcdef0123456789abcdef" not in F.tokens_seen and F.login_attempts == 0, (rc, d)
assert len(set(F.tokens_seen)) == 1  # the wizard's own token, nothing else
assert open(stored).read() == "the-household-password" and "password_file" not in d
os.remove(stored)
client.drop_session(F.url)
# the fake takes only the final call's own field names (init.js): a renamed, missing or extra field fails
real_step = setup._wizard_step
for change in (lambda st: [st[k].update(routerPassword=st[k].pop("routerPwd")) for k in ("form", "secrets")],
               lambda st: st["form"].pop("txpwr"), lambda st: st["form"].update(wanType="dhcp"),
               lambda st: st["form"].update(update="1")):
    def bad_step(*a, change=change):
        st, pw = real_step(*a)
        change(st)
        return st, pw
    setup._wizard_step = bad_step
    factory()
    n_final = len(F.wizard_forms)
    rc, out, err = run(FR + ["init", "router", "--wan", "dhcp"] + common + ["--yes"])
    assert rc != 0 and F.inited == 0 and len(F.wizard_forms) == n_final, (rc, err)
    # refused, and the unit still reports inited 0: nothing changed, never "run it again" (S1)
    assert "refused (code 1523), nothing changed" in out + err and "--init-was-interrupted" in out + err, out + err
    assert [m["stage"] for m in markers()] == ["final-refused"] and ADVICE not in out + err
    noleak(out, err)
setup._wizard_step = real_step
# ... and only the WAN page's call: the old guess xqnetwork/set_wan, or a wrong field, fails before the final call
real_wan = setup._wan_step
for change in (lambda st: st.update(ep="xqnetwork/set_wan"), lambda st: st["form"].pop("dns2"),
               lambda st: st["form"].update(staticip=st["form"].pop("staticIp")), lambda st: st["form"].update(autoset=0)):
    def bad_wan(*a, change=change):
        st = real_wan(*a)
        change(st)
        return st
    setup._wan_step = bad_wan
    factory()
    F.log.clear()
    rc, d, out, err = jj(FR + ["init", "router", "--wan", "static", "203.0.113.10/29", "--gateway", "203.0.113.9",
                               "--dns", "203.0.113.53"] + common + ["--yes"])
    assert rc == 1 and d["applied"] is True and d["verified"] is False and F.inited == 0, (rc, d, err)
    assert F.sent("misystem/vas_switch") == [] and "--init-was-interrupted" in d["error"] and ADVICE not in d["error"]
setup._wan_step = real_wan
# the WAN call refused by the router: stop there, the unit stays in factory state
factory()
F.wan_new_code = 1523
n_final = len(F.wizard_forms)
rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp"] + common + ["--yes"])
assert rc == 1 and "xqnetwork/set_wan_new" in d["error"] and F.inited == 0 and len(F.wizard_forms) == n_final, (rc, d)
F.wan_new_code = 0
# without set_ps_service first (the WAN-type page's nextStep), the WAN pages are never reached (S5)
factory()
F.log.clear()
real_ps = F.ep_misystem_set_ps_service
F.ep_misystem_set_ps_service = lambda p: {"code": 1523, "msg": "busy"}
rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp"] + common + ["--yes"])
assert rc == 1 and "misystem/set_ps_service" in d["error"] and F.sent("xqnetwork/set_wan_new") == [], (rc, d)
F.ep_misystem_set_ps_service = real_ps
# a later refusal after the factory login still says "applied partly" (the login counts as sent) and the router's
# msg is shown as data (control characters replaced)
factory()
F.override["misystem/set_location"] = json.dumps({"code": 1502, "msg": "bad\x1b[2Jcountry"})
rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp"] + common + ["--yes"])
assert rc == 1 and d["applied"] is True and "code 1502: bad?[2Jcountry" in d["error"] and "\x1b" not in out, (rc, d)
del F.override["misystem/set_location"]
# the wizard's own login refused: nothing else is sent, it is tried once, and it is recorded: the next init on this
# unit refuses (a factory login is sent once per unit) unless the run is known to have been interrupted (S2)
factory()
F.log.clear()
n_logins = len(F.factory_logins)
F.factory_password = "not-the-factory-password"
rc, out, err = run(FR + ["init", "router", "--wan", "dhcp"] + common + ["--yes"])
assert rc == 1 and "factory login" in err and len(F.factory_logins) == n_logins + 1 and F.writes() == [], (rc, err)
F.factory_password = "admin"
assert [m["stage"] for m in markers()] == ["login"] and markers()[0]["routerId"] == F.router_id
mfile = os.path.join(setup._markers_dir(), [n for n in os.listdir(setup._markers_dir()) if n.endswith(".json")][0])
assert os.stat(mfile).st_mode & 0o777 == 0o600 and os.stat(setup._markers_dir()).st_mode & 0o777 == 0o700
assert os.path.basename(mfile) == F.router_id + ".json"  # named by the unit, not the address (B2)
for argv in (["init", "router"], ["init", "router", "--dry-run"]):
    rc, out, err = run(FR + argv + common + ["--yes"])
    assert rc == 1 and "--init-was-interrupted" in err and mfile in err and len(F.factory_logins) == n_logins + 1, err
# another unit at the same address (another routerId) is not blocked by this unit's record
F.router_id = "22222222-2222-2222-2222-222222222222"
assert run(FR + ["init", "router"] + common + ["--dry-run"])[0] == 0
F.router_id = "11111111-1111-1111-1111-111111111111"
# PPPoE refused by the ISP (691, 678), or not connected in time: stop before the final call, say why, applied
pp = ["init", "router", "--wan", "pppoe", "--pppoe-user", "user@isp.example", "--pppoe-password-file", pppoe,
      "--no-merge-bands", "--ssid-5g", "Xiaomi_Demo_5G"] + common
for statuses, errcode, words in (([1, 3], "691", "account name or password (error 691)"),
                                 ([3], "678", "already logged in (error 678)"), ([3], "720", "error 720"),
                                 ([1], "", "did not connect within")):
    F.inited, F.pppoe_statuses, F.pppoe_errcode = 0, statuses, errcode
    setup.PPPOE_WAIT = 0.05
    n_final = len(F.wizard_forms)
    rc, d, out, err = jj(FR + pp + ["--init-was-interrupted", "--yes"])
    assert rc == 1 and d["applied"] is True and d["verified"] is False and words in d["error"], (rc, d)
    assert "final call was not sent" in d["error"] and "--init-was-interrupted" in d["error"], d["error"]
    assert "run `init router` again" not in d["error"] and F.inited == 0 and len(F.wizard_forms) == n_final
    noleak(out, err)
setup.PPPOE_WAIT = 60.0
F.pppoe_statuses = [1, 2]
# router mode, DHCP: applied and verified; the calls and forms are exactly what the router's own wizard sends. The
# clock stands still between the login and the final call: the final nonce waits for the next second (S6)
factory()
F.log.clear()
F.raw.clear()
timeouts = []
real_call = client.Router.call


def timed_call(self, endpoint, *a, **kw):
    timeouts.append((endpoint, kw.get("timeout")))
    return real_call(self, endpoint, *a, **kw)


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        self.t += 0.001
        return self.t


clock, real_time = Clock(1800000000.0), time.time
client.Router.call, client.CLOCK, time.time = timed_call, clock, clock
try:
    rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp", "--save-password", "--ssid", "Xiaomi Demo",
                               "--wifi-password-file", wifi, "--admin-password-file", admin, "--yes"])
finally:
    client.Router.call, client.CLOCK, time.time = real_call, real_time, real_time
assert rc == 0 and d["verified"] and F.inited == 1 and d["admin_url"] == F.url, (rc, d)
noleak(out, err)
assert [x[1] for x in F.log if x[1] in F.WIZARD or x[1] == "xqsystem/login"] == [
    "xqsystem/login", "misystem/set_location", "misystem/set_language", "xqnetwork/check_wan_type",
    "misystem/set_ps_service", "xqnetwork/set_wan_new", "misystem/vas_switch", "misystem/set_router_normal"], F.log
login = F.factory_logins[-1]
assert (login["username"], login["logtype"], login["init"], login["privacy"]) == ("admin", "2", "1", "1")
assert F.sent("xqsystem/login")[-1][0] == "GET" and F.sent("xqnetwork/check_wan_type")[-1][:2] == (
    "GET", "xqnetwork/check_wan_type")
assert F.sent("xqnetwork/set_wan_new")[-1][2] == {"wanType": "dhcp", "autoset": "0"}
assert F.sent("misystem/set_ps_service")[-1][2] == F.PS_CLEAN and F.sent("misystem/set_location")[-1][2] == {"location": "TW"}
form = F.wizard_forms[-1]
nonce = form["nonce"]
# the device field of both wizard nonces is empty, as the wizard sends it (init.js Encrypt.getCookie reads window.name,
# not its argument "mac"); a normal login keeps the login page's deviceId (S10)
assert nonce.startswith("0__") and login["nonce"].startswith("0__") and DEVICE_ID not in nonce + login["nonce"]
assert form["locale"] == "Home" and form["encryption"] == "mixed-psk"
assert (form["bsd"], form["ssid"], form["password"], form["name"], form["txpwr"], form["update"], form["bw160"]) == (
    "1", "Xiaomi Demo", "WIFI-PASSWORD-SECRET", "Xiaomi Demo", "1", "false", "1") and "ssid5g" not in form
assert int(nonce.split("_")[-2]) == int(login["nonce"].split("_")[-2]) + 1  # the next second, not the same one
assert form["oldPwd"] == hashlib.sha256((nonce + hashlib.sha256(("admin" + WIZARD_KEY).encode()).hexdigest()).encode()).hexdigest()
assert form["newPwd"] == crypt.new_pwd("admin", ADMIN, WIZARD_KEY, WIZARD_IV, False)
assert form["newPwd256"] == crypt.new_pwd("admin", ADMIN, WIZARD_KEY, WIZARD_IV, True) and form["routerPwd"] == ADMIN
assert "initialize" not in form and F.sent("misystem/vas_switch")[0][2] == {"info": "auto_upgrade=0"}
assert ADMIN not in json.dumps([x for x in F.log if x[1] != "misystem/set_router_normal"])  # clear only in the final call
# url-encoded as the wizard's qs.stringify does: a space is %20, not + (S8)
final_body = [b for ep, b in F.raw if ep == "misystem/set_router_normal"][-1]
assert "ssid=Xiaomi%20Demo" in final_body and "+" not in final_body.replace("%2B", ""), final_body
# 50 s per wizard call, 90 s for the final one, as the wizard's axios calls (S1)
tmo = dict(timeouts)
assert tmo["misystem/set_router_normal"] == 90.0 and tmo["xqnetwork/set_wan_new"] == 50.0, timeouts
assert {t for ep, t in timeouts if ep in F.WIZARD and ep != "misystem/set_router_normal"} == {50.0}, timeouts
saved = client.password_path(F.url)
assert d["password_file"] == saved and open(saved).read() == ADMIN and os.stat(saved).st_mode & 0o777 == 0o600
assert markers() == []  # finished: the record is gone
# the saved password is bound to this unit (its routerId after the wizard)
assert client.load_unit(F.url)["password"] == {"routerId": F.router_id, "hardware": "RN06"}, client.load_unit(F.url)
# another unit answers at this address later (another routerId): the stored password is not sent, no login (S7)
F.router_id = "33333333-3333-3333-3333-333333333333"
n_login = F.login_attempts
rc, out, err = run(FR + ["devices"])
assert rc == 4 and "belongs to the unit with routerId 1111" in err and F.login_attempts == n_login, (rc, err)
assert client.unit_path(F.url) in err
F.router_id = "11111111-1111-1111-1111-111111111111"
F.password = ADMIN
assert run(FR + ["devices"])[0] == 0 and F.login_attempts == n_login + 1  # the unit it belongs to: logs in
assert client.load_unit(F.url)["session"]["routerId"] == F.router_id
F.router_id = "33333333-3333-3333-3333-333333333333"
F.tokens_seen.clear()
rc, out, err = run(FR + ["devices"])  # nor is its saved session: it counts as none, and the password is checked too
assert rc == 4 and "not using the stored password" in err and F.tokens_seen == [], (rc, err)
assert F.login_attempts == n_login + 1
rc, d, out, err = jj(FR + ["status"])  # without a login (status extras): the session is not sent either
assert rc == 0 and d["session"] == "expired" and F.tokens_seen == [], (rc, d)
F.router_id = "11111111-1111-1111-1111-111111111111"
# --save-password again for this address: refused unless --replace-password-file
factory()
rc, out, err = run(FR + ["init", "router", "--wan", "dhcp", "--save-password"] + common + ["--yes"])
assert rc == 2 and saved in err and F.inited == 0
rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp", "--save-password", "--replace-password-file"] + common +
                     ["--yes"])
assert rc == 0 and d["verified"] and d["password_file"] == saved, (rc, d)
# check_wan_type is a read: whatever goes wrong with it is a warning, and bw160 is "1" as in the browser
factory()
F.override["xqnetwork/check_wan_type"] = "<html>busy</html>"
rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp"] + common + ["--yes"])
assert rc == 0 and d["verified"] and F.wizard_forms[-1]["bw160"] == "1", (rc, d)
assert any("xqnetwork/check_wan_type" in w for w in d["warnings"]), d["warnings"]
del F.override["xqnetwork/check_wan_type"]
# the location is sent as the unit's own list spells it
factory()
F.countries = ["tw", "us"]
rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp"] + common + ["--yes"])
assert rc == 0 and F.sent("misystem/set_location")[-1][2] == {"location": "tw"}, (rc, d)
F.countries = ["TW", "US", "DE"]
# bw160 as the wizard sends it: "1" unless check_wan_type reports 160 MHz unsupported, or --no-bw160 (S3)
for support, extra, want in ((0, [], "0"), (None, [], "1"), (1, ["--no-bw160"], "0")):
    factory()
    F.support160 = support
    rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp"] + extra + common + ["--yes"])
    assert rc == 0 and F.wizard_forms[-1]["bw160"] == want and d["result"]["bw160"] in (0, "1"), (support, rc, d)
F.support160 = 1
# vas_switch refused: a warning, the wizard goes on to the final call (it ignores that answer) (S4)
factory()
F.vas_code = 1
rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp"] + common + ["--yes"])
assert rc == 0 and d["verified"] and any("misystem/vas_switch" in w for w in d["warnings"]), (rc, d)
F.vas_code = 0
# after the final call the unit restarts: 503, a page that is not JSON and inited 0 are "not yet" (S1)
factory()
F.after_final = [503, "junk", 0, 503, 1]
rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp"] + common + ["--yes"])
assert rc == 0 and d["verified"] and F._after == [], (rc, d)
# the final call answered code 0 but inited never turns 1: the password is saved anyway (it was set), the record says
# the final call went out, and every message says not to run init again (S1, S2)
factory()
os.remove(saved)
F.after_final, F.cac_time = [0] * 1000, 0
rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp", "--save-password"] + common + ["--yes"])
assert rc == 1 and d["applied"] and d["verified"] is False and ADVICE in d["check"], (rc, d)
assert d["password_file"] == saved and open(saved).read() == ADMIN and "inited=0" in d["check"]
assert [m["stage"] for m in markers()] == ["final"]
F.after_final, F.cac_time, F._after = [], 69, []
for extra in ([], ["--init-was-interrupted"], ["--dry-run"]):  # never a second factory login after the final call
    n = len(F.factory_logins)
    F.inited = 0
    rc, out, err = run(FR + ["init", "router", "--wan", "dhcp"] + extra + common + ["--yes"])
    assert rc == 1 and ADVICE in err and "login" in err and len(F.factory_logins) == n, (extra, rc, err)
# the final call refused with a code and the unit still reports inited 0: refused, nothing changed, the factory
# password stands, the factory login is used up; recorded as final-refused, and the password saved when the call went
# out is removed again (it is not the unit's) (S1, S2)
factory()
os.remove(saved)
F.final_code = 1523
n_init_info = len(F.sent("xqsystem/init_info"))
rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp", "--save-password"] + common + ["--yes"])
assert rc == 1 and d["applied"] and "misystem/set_router_normal" in d["error"] and d["final_refused"] == 1523, (rc, d)
assert ("refused (code 1523), nothing changed, the admin password is still the factory one; the factory login for "
        "this unit is used up: a factory reset, or an owner-approved `--init-was-interrupted`") in d["error"], d["error"]
assert ADVICE not in d["error"] and "read it before trying again" not in d["error"]
assert [m["stage"] for m in markers()] == ["final-refused"] and markers()[0]["code"] == 1523
assert not os.path.exists(saved) and "password_file" not in d and "removed again" in d["error"]
assert len(F.sent("xqsystem/init_info")) == n_init_info + 2  # the plan's read, and one read after the refusal
n = len(F.factory_logins)
rc, out, err = run(FR + ["init", "router", "--wan", "dhcp"] + common + ["--yes"])  # no second factory login
assert rc == 1 and "refused (code 1523)" in err and len(F.factory_logins) == n, err
rc, out, err = run(FR + ["init", "router", "--wan", "dhcp", "--resume"] + common + ["--yes"])
assert rc == 1 and "refused (code 1523)" in err and len(F.factory_logins) == n, err
F.final_code = 0
rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp", "--init-was-interrupted"] + common + ["--yes"])
assert rc == 0 and d["verified"] and len(F.factory_logins) == n + 1 and markers() == [], (rc, d)  # owner-approved
# ... but refused with a code while the unit did turn inited 1: it may have been taken, the usual advice stands
factory()
F.final_code, F.final_code_applies = 1523, True
rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp"] + common + ["--yes"])
assert rc == 1 and d["applied"] and ADVICE in d["error"] and "final_refused" not in d, (rc, d)
assert [m["stage"] for m in markers()] == ["final"]
F.final_code, F.final_code_applies = 0, False
# typed `login` to a unit in factory state: refused, nothing sent (N4)
factory()
n = F.login_attempts
rc, out, err = run(FR + ["login"], tty=True, password="anything")
assert rc == 4 and "factory state" in err and "init router" in err and F.login_attempts == n, (rc, err)
assert run.prompts == [], run.prompts
# the final call taken without a reply: the read-back decides; the password was saved when the call went out
factory()
F.final_drop = True
rc, d, out, err = jj(FR + ["init", "router", "--wan", "dhcp", "--save-password"] + common + ["--yes"])
assert rc == 0 and d["verified"] and d["result"]["final_answered"] is False and open(saved).read() == ADMIN, (rc, d)
F.final_drop = False
os.remove(saved)
# static WAN: the static page's form, mask as an address, an empty second DNS
factory()
rc, d, out, err = jj(FR + ["init", "router", "--wan", "static", "203.0.113.10/29", "--gateway", "203.0.113.9", "--dns",
                           "203.0.113.53"] + common + ["--yes"])
assert rc == 0 and d["verified"] and F.inited == 1, (rc, d)
assert F.sent("xqnetwork/set_wan_new")[-1][2] == {"wanType": "static", "staticIp": "203.0.113.10",
                                                  "staticMask": "255.255.255.248", "staticGateway": "203.0.113.9",
                                                  "dns1": "203.0.113.53", "dns2": ""}
assert F.sent("xqnetwork/set_wan") == []
# an initialised router is refused, before anything is sent
F.log.clear()
for mode in ("router", "wired-ap", "wireless-relay", "mesh-node"):
    extra = {"router": common, "wired-ap": common, "mesh-node": ["--main", "x"],
             "wireless-relay": ["--upstream-ssid", "u", "--upstream-password-file", up] + common}
    rc, out, err = run(FR + ["init", mode] + extra[mode] + ["--yes"])
    assert rc == 1 and "already initialised" in err and F.writes() == [] and F.inited == 1, (mode, rc, err)
    noleak(out, err)
rc, out, err = run(FR + ["init", "mesh-node", "--force-reinit", "--main", "x", "--yes"])
assert rc == 1 and "even with --force-reinit" in err
rc, d, out, err = jj(FR + ["init", "status"])
assert d["state"] == "initialised" and not any(m["available"] for m in d["wizard_modes"])
# separate bands, PPPoE (HiNet style): set_wan_new, then misystem/pppoe_status until connected, then the final call
factory()
rc, d, out, err = jj(FR + pp + ["--dry-run"])
reqs = d["plan"]["requests"]
assert rc == 0 and reqs[5] == "POST xqnetwork/set_wan_new wanType=pppoe pppoeName=user@isp.example pppoePwd=<from %s>" % pppoe
assert reqs[6].startswith("GET misystem/pppoe_status") and "bsd=0" in reqs[8] and "ssid5g=Xiaomi_Demo_5G" in reqs[8]
noleak(out, err)
F.log.clear()
F.pppoe_statuses = [0, 1, 2]
rc, d, out, err = jj(FR + pp + ["--router-name", "annex", "--auto-upgrade", "--yes"])
assert rc == 0 and d["verified"] and len(F.sent("misystem/pppoe_status")) == 3, (rc, d)
assert F.sent("xqnetwork/set_wan_new")[-1][2] == {"wanType": "pppoe", "pppoeName": "user@isp.example",
                                                  "pppoePwd": "PPPOE-PASSWORD-SECRET"}
assert [x[1] for x in F.log if x[1] in ("xqnetwork/set_wan_new", "misystem/pppoe_status", "misystem/vas_switch")][-2:] \
    == ["misystem/pppoe_status", "misystem/vas_switch"]
f2 = F.wizard_forms[-1]
assert f2["bsd"] == "0" and f2["ssid5g"] == "Xiaomi_Demo_5G" and f2["password5g"] == "WIFI-PASSWORD-SECRET"
assert f2["name"] == "annex" and f2["update"] == "true" and F.sent("misystem/vas_switch")[-1][2] == {"info": "auto_upgrade=1"}
noleak(out, err)
assert d["next"][0] == "admin address: " + F.url and "login" in d["next"][1]
# --no-wait-pppoe: no status polls
factory()
F.pppoe_statuses = [1]
F.log.clear()
rc, d, out, err = jj(FR + pp + ["--no-wait-pppoe", "--yes"])
assert rc == 0 and d["verified"] and F.sent("misystem/pppoe_status") == [] and "pppoe_status" not in " ".join(
    d["plan"]["requests"]), (rc, d)
F.pppoe_statuses = [1, 2]
factory()
F.log.clear()
rc, d, out, err = jj(FR + ["init", "wired-ap"] + common + ["--yes"])
assert rc == 0 and d["verified"] and F.wizard_forms[-1]["initialize"] == "1", d
assert F.sent("misystem/set_router_lanap_init") and F.sent("xqnetwork/check_wan_type")
assert F.sent("misystem/set_ps_service") == []  # only the router mode's WAN-type page sends it
factory()
rc, d, out, err = jj(FR + ["init", "wireless-relay", "--upstream-ssid", "Upstream", "--upstream-password-file", up] + common
                     + ["--yes"])
assert rc == 0 and d["verified"] and F.sent("xqnetwork/set_wifi_ap")[-1][2]["ssid"] == "Upstream", d
assert F.sent("misystem/set_router_wifiap_init")
assert [x.split()[0] for x in d["plan"]["requests"][-4:-1]] == ["[UNVERIFIED]", "POST", "[UNVERIFIED]"], d["plan"]
noleak(out, err)
factory()
assert run(FR + ["init", "wireless-relay"] + common + ["--yes"])[0] == 2
# _write_private reaches the disk before the rename (fsync)
syncs, real_fsync = [], os.fsync
os.fsync = lambda fd: syncs.append(fd) or real_fsync(fd)
try:
    client._write_private(os.path.join(_env.TMP, "synced"), "x")
finally:
    os.fsync = real_fsync
assert len(syncs) == 1
F.stop()

# --- 192.168.31.1: the household router, then a factory unit at the same address, then the household router again --
# (reached through a relay to two fakes, so the address is really the default router's; the relay ignores %h %p)
_env.reset_config()
H, N = FakeRouter().start(), FakeRouter().start()
H.router_id, H.password = "aaaaaaaa-0000-0000-0000-000000000001", "household-Pw-1"
N.inited, N.key, N.iv, N.router_id = 0, WIZARD_KEY, WIZARD_IV, "bbbbbbbb-0000-0000-0000-000000000002"
relay_log = os.path.join(_env.TMP, "relay-default.log")
os.environ["XR_RELAY_LOG"] = relay_log


def at(fake):
    return ["--router", client.DEFAULT_ROUTER, "--proxy-command", "%s %s 127.0.0.1 %d %%h %%p" % (
        sys.executable, relay, fake.httpd.server_address[1])]


client._write_private(client.password_path(), "household-Pw-1")  # the shared admin.password, no binding yet
# every Xiaomi unit answers at 192.168.31.1: an unbound stored password is never sent there by itself; the error names
# the unit and the exact command that binds it (S4)
rc, out, err = run(at(H) + ["devices"])
assert rc == 4 and H.login_attempts == 0 and "not bound to a unit" in err and H.router_id in err, (rc, err)
assert "`xiaomi-router --router http://192.168.31.1 login`" in err and not os.path.exists(client.unit_path(None))
rc, out, err = run(at(H) + ["login"])  # the explicit login binds it, once the router took it
assert rc == 0 and H.login_attempts == 1 and "now bound to this unit (routerId %s" % H.router_id in out, (rc, out)
assert client.load_unit(None) == {"password": {"routerId": H.router_id, "hardware": "RN06"}}
assert run(at(H) + ["devices"])[0] == 0 and H.login_attempts == 1
h_tokens = set(H.tokens)
# the factory unit answers there now: neither H's session nor H's password is sent to it
rc, out, err = run(at(N) + ["devices"])
assert rc == 4 and "factory state" in err and N.login_attempts == 0 and not h_tokens & set(N.tokens_seen), (rc, err)
rc, out, err = run(at(N) + ["init", "router", "--wan", "dhcp", "--save-password"] + common + ["--yes"])
assert rc == 2 and client.password_path() in err and N.factory_logins == [], (rc, err)  # it would shadow admin.password
rc, d, out, err = jj(at(N) + ["init", "router", "--wan", "dhcp", "--save-password", "--replace-password-file"] + common
                     + ["--yes"])
assert rc == 0 and d["verified"] and d["password_file"] == client.password_path(client.DEFAULT_ROUTER), (rc, d, err)
assert not h_tokens & set(N.tokens_seen) and open(client.password_path()).read() == "household-Pw-1"
N.password = ADMIN
# lan set on the new unit: H's session counts as none, N's own saved password logs in; the files move to the new address
rc, d, out, err = jj(at(N) + ["lan", "set", "192.168.50.1/24", "--yes"])
assert rc == 0 and d["verified"] and N.login_attempts == 1 and not h_tokens & set(N.tokens_seen), (rc, d, err)
assert open(client.password_path(NEW)).read() == ADMIN and client.load_unit(NEW)["password"]["routerId"] == N.router_id
assert not os.path.exists(client.password_path(client.DEFAULT_ROUTER)) and client.load_session(client.DEFAULT_ROUTER) is None
assert client.load_unit(None)["password"]["routerId"] == H.router_id  # admin.password's binding stays H's
# H answers at 192.168.31.1 again: its own admin.password, still bound to it, logs in
rc, out, err = run(at(H) + ["devices"])
assert rc == 0 and H.login_attempts == 2, (rc, err)
# init without --save-password where admin.password (bound to H) is stored: the advice is to write the new password to
# routers/<host>.password, never `login` with what is stored (it would send H's) or "remove" H's file
N2 = FakeRouter().start()
N2.inited, N2.key, N2.iv, N2.router_id, N2.password = 0, WIZARD_KEY, WIZARD_IV, "cccccccc-0000-0000-0000-000000000003", ADMIN
rc, d, out, err = jj(at(N2) + ["init", "router", "--wan", "dhcp"] + common + ["--yes"])
own = client.password_path(client.DEFAULT_ROUTER)
assert rc == 0 and d["verified"] and "`login` would send it, not the new one" in d["plan"]["note"], (rc, d, err)
assert d["next"][1].startswith("next: write the new admin password to %s (mode 600)" % own), d["next"]
rc, out, err = run(at(N2) + ["login"])
assert rc == 4 and "write the admin password of the unit there to %s" % own in err and N2.login_attempts == 0, (rc, err)
assert "remove it" not in err and open(client.password_path()).read() == "household-Pw-1"
client._write_private(own, ADMIN)
assert run(at(N2) + ["login"])[0] == 0 and N2.login_attempts == 1  # its own file, accepted once and bound
assert client.load_unit(client.DEFAULT_ROUTER)["password"]["routerId"] == N2.router_id
assert client.refusals() == {}  # H's password was never refused anywhere
# the final call answered, the read-back did not: the advice is the same
os.remove(own)
N2.inited, N2.after_final, N2.cac_time = 0, [0] * 1000, 0
shutil.rmtree(setup._markers_dir(), ignore_errors=True)
rc, d, out, err = jj(at(N2) + ["init", "router", "--wan", "dhcp"] + common + ["--yes"])
assert rc == 1 and "write it to %s (mode 600)" % own in d["check"] and ADVICE in d["check"], (rc, d)
rc, out, err = run(at(N2) + ["init", "router", "--wan", "dhcp", "--init-was-interrupted"] + common + ["--yes"])
assert rc == 1 and "write it to %s (mode 600)" % own in err, err
N2.stop()
# a factory unit never gets a stored password that has no binding yet either
_env.reset_config()
client._write_private(client.password_path(), "household-Pw-1")
N.inited = 0
rc, out, err = run(at(N) + ["devices"])
assert rc == 4 and "factory state" in err and N.login_attempts == 1 and not os.path.exists(client.unit_path(None))
# a saved session without a binding (from before 0.4.1) is not sent to 192.168.31.1 either; `login` makes a bound one
_env.reset_config()
H.tokens.add("0123456789abcdef0123")
client.save_session(client.DEFAULT_ROUTER, "0123456789abcdef0123")
H.tokens_seen.clear()
rc, out, err = run(at(H) + ["devices"])
assert rc == 4 and H.tokens_seen == [] and H.login_attempts == 2 and "not bound to a unit" in err, (rc, err)
assert not os.path.exists(client.unit_path(client.DEFAULT_ROUTER))
H.stop()
N.stop()

# a factory unit redirects every request whose Host is not its own name: router.miwifi.com is used from then on
_env.reset_config()
H = FakeRouter().start()
H.inited = 0
H.host_redirect = True
rc, d, out, err = jj(["--router", H.url, "init", "status"])
assert rc == 0 and d["state"] == "factory" and H.hosts[0] == "127.0.0.1:%d" % H.httpd.server_address[1], (rc, err)
assert set(H.hosts[1:]) == {"router.miwifi.com"}, H.hosts
H.host_redirect = False
H.hosts.clear()
assert run(["--router", H.url, "--host-header", "router.example", "init", "status"])[0] == 0
assert set(H.hosts) == {"router.example"}
# endpoints --init --fetch: /init.html, the scripts it loads and every chunk the webpack manifest lists, saved as
# bytes into a new directory (never run), through the factory unit's redirect; --grep then searches them
H.host_redirect = True
H.hosts.clear()
H.files = {
    "/init.html": "<!DOCTYPE html><html><body><div id=app></div>"
                  "<script type=text/javascript src=/static/js/manifest.0a1b2c3d.js></script>"
                  "<script type=text/javascript src=/static/js/vendor.4e5f6a7b.js></script>"
                  "<script src=/static/js/../../outside.js></script>"
                  "<script type=text/javascript src=/static/js/init.8c9d0e1f.js></script></body></html>",
    "/static/js/manifest.0a1b2c3d.js": '!function(e){r.e=function(e){t.src=r.p+"static/js/"+e+"."+{0:"aaaa1111",'
                                       '1:"bbbb2222"}[e]+".js"}}([]);',
    "/static/js/vendor.4e5f6a7b.js": "var vendor = 1;\n",
    "/static/js/init.8c9d0e1f.js": "x" * 900 + 'setWanNew:function(e){return p("/api/xqnetwork/set_wan_new",e)}' +
                                   "y" * 900 + "setWanNew(t.form)" + "z" * 900,
    "/static/js/0.aaaa1111.js": 'webpackJsonp([0],{Ab12:function(t,e,s){var m={form:{wanType:"static",staticIp:null}};'
                                't.axios.setWanNew(m.form)}});',
    "/static/js/1.bbbb2222.js": "webpackJsonp([1],{});\n"}
got = os.path.join(_env.TMP, "wizard-files")
rc, d, out, err = jj(["--router", H.url, "endpoints", "--init", "--fetch", got])
assert rc == 0 and d["manifest"] is True and [x["name"] for x in d["files"]] == [
    "init.html", "manifest.0a1b2c3d.js", "vendor.4e5f6a7b.js", "init.8c9d0e1f.js", "0.aaaa1111.js", "1.bbbb2222.js"], d
assert os.stat(got).st_mode & 0o777 == 0o700 and sorted(os.listdir(got)) == sorted(x["name"] for x in d["files"])
for x in d["files"]:
    path = "/init.html" if x["name"] == "init.html" else "/static/js/" + x["name"]
    with open(os.path.join(got, x["name"]), "rb") as f:
        assert f.read() == H.files[path].encode() and os.stat(f.name).st_mode & 0o777 == 0o600
assert set(H.hosts[1:]) == {"router.miwifi.com"} and not any("outside" in x[1] for x in H.log)
assert run(["--router", H.url, "endpoints", "--init", "--fetch", got])[0] == 2  # an existing directory is refused
rc, out, err = run(["--router", H.url, "endpoints", "--init", "--fetch", got + "-2", "--grep", "setWanNew",
                    "--chars", "20"])
assert rc == 0 and "init.8c9d0e1f.js: 2 match(es)" in out and "0.aaaa1111.js: 1 match(es)" in out, out
assert "    1:901: ...%ssetWanNew:function(e){return ...\n" % ("x" * 20) in out, out
assert "x" * 21 not in out and "vendor.4e5f6a7b.js:" not in out
for argv in (["endpoints", "--fetch", got + "-3"], ["endpoints", "--init", "home", "--fetch", got + "-3"],
             ["endpoints", "--init", "--fetch", got + "-3", "--grep", "x", "--chars", "5"]):
    assert run(["--router", H.url] + argv)[0] == 2 and not os.path.exists(got + "-3"), argv
H.files.pop("/static/js/1.bbbb2222.js")  # a chunk that does not answer: nothing saved
rc, out, err = run(["--router", H.url, "endpoints", "--init", "--fetch", got + "-3"])
assert rc == 1 and "HTTP 404" in err and not os.path.exists(got + "-3"), (rc, err)
real_total, commands.FETCH_MAX_TOTAL = commands.FETCH_MAX_TOTAL, 1000
rc, out, err = run(["--router", H.url, "endpoints", "--init", "--fetch", got + "-3"])
assert rc == 1 and "in all" in err and not os.path.exists(got + "-3"), (rc, err)
commands.FETCH_MAX_TOTAL = real_total
H.host_redirect = False
# --proxy-command: the run goes through a command that connects stdin/stdout to the router
relay_log = os.path.join(_env.TMP, "relay.log")
os.environ["XR_RELAY_LOG"] = relay_log
H.hosts.clear()
rc, out, err = run(["--router", H.url, "--proxy-command", "%s %s %%h %%p" % (sys.executable, os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "_relay.py")), "status"])
assert rc == 0 and "RN06" in out, (rc, out, err)
assert open(relay_log).read().split() == ["127.0.0.1:%d" % H.httpd.server_address[1]] * len(open(relay_log).read().split()) \
    and open(relay_log).read().strip()
assert run(["--router", H.url, "--proxy-command", "x", "--via", "y", "status"])[0] == 2
from xiaomi_router import tunnel  # noqa: E402
cmd = tunnel.ssh_command("user@jump", 4000, "192.0.2.7", 80)
assert cmd[-3:] == ["-L", "127.0.0.1:4000:192.0.2.7:80", "user@jump"] and cmd[0] == "ssh" and "BatchMode=yes" in cmd
try:
    tunnel.ssh_command("-oProxyCommand=evil", 1, "h", 1)
    raise AssertionError("an option accepted as the ssh destination")
except Exception as e:
    assert e.exit_code == 2
H.stop()

# the API module (xqsystem / xqnetwork) is read from the router's own page
_env.reset_config()
M = FakeRouter().start()
pw_for(M)
mr = client.Router(M.url)
M.pages["prosetting/nat"] = "<script>$.get('/cgi-bin/luci/;stok=%(stok)s/api/xqnetwork/portforward')</script>"
n = len(M.sent("web/prosetting/nat"))
assert commands._pf_mod(mr) == "xqnetwork" and commands._pf_mod(mr) == "xqnetwork"
assert len(M.sent("web/prosetting/nat")) == n + 1  # read once per run
del M.pages["prosetting/nat"]
mr2 = client.Router(M.url)
assert commands._pf_mod(mr2) == "xqsystem"  # no such page: the default
assert commands._module(client.Router(M.url), "home", "devicelist", "xqnetwork") == "misystem"
M.stop()

# mesh-node: the unit is added from the main router
_env.reset_config()
U, M = FakeRouter().start(), FakeRouter().start()
U.inited = 0
pw_for(M)
assert run(["routers", "add", "main", M.url])[0] == 0
rc, out, err = run(["--router", U.url, "init", "mesh-node", "--yes"])
assert rc == 2 and "--main" in err
before = M.mesh_extra
rc, d, out, err = jj(["--router", U.url, "init", "mesh-node", "--main", "main", "--wait", "2", "--yes"])
assert rc == 0 and d["verified"] and M.mesh_extra == before + 1 and M.sent("xqnetwork/add_mesh_node")[-1][2]["mac"] == \
    "02:00:00:00:05:10", (rc, d, err)
U.stop()
M.stop()
# --- discovery: candidates, nearby, whois, ports, topology ------------------------------------------------------------
_env.reset_config()
D = FakeRouter().start()
pw_for(D)
DR = ["--router", D.url]
rc, out, err = run(DR + ["candidates"])
assert rc == 0 and "no unconfigured Xiaomi unit nearby" in out and D.login_attempts == 0
D.candidates = [{"mac": "02:00:00:00:05:10", "ssid": "xx99_minet_0001", "hardware": "RN06", "rssi": -41, "inited": 0}]
rc, d, out, err = jj(DR + ["candidates"])
assert rc == 0 and d["candidates"][0]["factory"] is True and d["candidates"][0]["rssi"] == -41 and D.login_attempts == 0
rc, out, err = run(DR + ["candidates"])
assert "xx99_minet_0001" in out and "factory (inited 0)" in out
D.override["xqsystem/init_info"] = json.dumps({"code": 0, "mesh_nodes": "oops"})
assert run(DR + ["candidates"])[0] == 1
del D.override["xqsystem/init_info"]
rc, d, out, err = jj(DR + ["nearby"])
nets = {n["ssid"]: n for n in d["networks"]}
assert rc == 0 and d["total"] == 5 and [n["rssi"] for n in d["networks"]] == sorted((n["rssi"] for n in d["networks"]),
                                                                                    reverse=True)
assert nets["xx99_minet_0001"]["xiaomi"] and nets["xx99_minet_0001"]["factory"] and nets["xx99_minet_0001"]["open"]
assert nets["Xiaomi_TEST"]["mesh_member"] and not nets["Neighbour"]["mesh_member"] and nets["OtherMi"]["xiaomi"]
assert not nets["OtherMi"]["factory"] and nets["Cafe"]["open"] and not nets["Cafe"]["factory"]
assert "pass" not in json.dumps(d).lower()
assert [n["ssid"] for n in jj(DR + ["nearby", "--xiaomi"])[1]["networks"]] == ["xx99_minet_0001", "OtherMi"]
assert [n["ssid"] for n in jj(DR + ["nearby", "--open"])[1]["networks"]] == ["xx99_minet_0001", "Cafe"]
rc, out, err = run(DR + ["nearby", "--xiaomi", "--open"])
assert "xiaomi,factory,open" in out
assert discover.vendor("00:11:32:00:00:0c")["vendor"] == "Synology" and discover.vendor("44:F7:70:00:00:01")["vendor"] == "Xiaomi"
assert discover.vendor("3c:07:54:00:00:01")["vendor"] == "Apple"
assert discover.vendor("02:00:00:00:0a:01")["vendor"] is None and discover.is_private_mac("02:00:00:00:0a:01")
assert not discover.is_private_mac("00:11:32:00:00:0c") and "unknown" in discover.vendor("00:00:5e:00:00:01")["guess"]
discover._resolve_name = lambda ip: "nas.local" if ip == "192.168.31.20" else None
rc, d, out, err = jj(DR + ["whois", "192.168.31.20"])
assert rc == 0 and d["device"]["name"] == "nas" and d["device"]["connection"] == "wired" and d["private_mac"] is True
assert d["dhcp_reservation"]["ip"] == "192.168.31.20" and [x["name"] for x in d["port_forwards"]] == ["nas-https"]
assert d["name_lookup"] == "nas.local"
rc, out, err = run(DR + ["whois", "phone"])
assert rc == 0 and "mesh_node_0001" in out and "5G" in out and "no reservation" in out and "forwards:    none" in out
assert run(DR + ["whois", "02:00:00:00:00:31"])[0] == 0
rc, out, err = run(DR + ["whois", "node"])
assert rc == 1 and "2 devices match" in err
assert run(DR + ["whois", "nothing-here"])[0] == 1
rc, d, out, err = jj(DR + ["ports"])
assert rc == 0 and d["wan"] == {"speed_mbps": 1000, "link": True, "mode": 2, "mode_name": "WAN/LAN auto-sensing",
                                "port": None, "label": None}, d
assert [(p["label"], p["service"]) for p in d["port_roles"]] == [("1", "LAN"), ("2", "LAN"), ("3", "LAN"),
                                                                  ("4(2.5G)", "WAN")], d["port_roles"]
assert [p["link"] for p in d["lan_ports"]] == [True, True, False]
assert [n["name"] for n in d["wired_backhaul"]] == ["mesh_node_0002"] and [n["name"] for n in d["wireless_backhaul"]] == ["mesh_node_0001"]
rc, out, err = run(DR + ["ports"])
assert "WAN:  no port chosen, WAN/LAN auto-sensing; link up, 1000 Mbit/s" in out and "port 3 down" in out, out
assert "roles: 1 LAN  2 LAN  3 LAN  4(2.5G) WAN" in out, out
# the physical link is xqnetwork/wan_link's: a failing get_wan_status loses only the speed
D.override["xqnetwork/get_wan_status"] = '{"code": 1, "msg": "no"}'
rc, d, out, err = jj(DR + ["ports"])
assert rc == 0 and d["wan"]["link"] is True and d["wan"]["speed_mbps"] is None and d["errors"]
del D.override["xqnetwork/get_wan_status"]
D.wan_link = 0
assert "no link" in run(DR + ["ports"])[1]
D.wan_link = 1
D.ps_mode, D.ps_port = 1, 4
assert "WAN:  port 4 (4(2.5G)), fixed WAN port; link up" in run(DR + ["ports"])[1]
D.ps_mode, D.ps_port = 2, -1
D.override["misystem/get_ps_service"] = '{"code": 1523, "msg": "no"}'
D.override["misystem/get_ps_map"] = '{"code": 1523, "msg": "no"}'
rc, out, err = run(DR + ["ports"])
assert rc == 0 and "WAN:  port role not reported; link up" in out and "error: misystem/get_ps_service" in out, out
del D.override["misystem/get_ps_service"], D.override["misystem/get_ps_map"]
rc, d, out, err = jj(DR + ["topology"])
assert rc == 0 and d["wan"]["mode"] == "PPPoE" and d["wan"]["speed_mbps"] == 1000 and d["wan"]["up"] is True
assert d["wan"]["link"] is True and d["ports"]["port_roles"][3]["service"] == "WAN"
assert [n["name"] for n in d["nodes"]] == ["Xiaomi_TEST", "mesh_node_0001", "mesh_node_0002"]
assert [x["name"] for x in d["nodes"][1]["devices"]] == ["Owner phone"] and d["candidates"][0]["ssid"] == "xx99_minet_0001"
assert [x["name"] for x in d["wired"]] == ["nas"] and d["ports"]["lan_ports"][0]["link"] is True
rc, out, err = run(DR + ["topology"])
assert rc == 0 and "WAN       PPPoE" in out and "mesh_node_0001" in out and "nearby unconfigured units: xx99_minet_0001" in out, out
assert "203.0.113.7 via 203.0.113.1, connected, link up, 1000 Mbit/s" in out, out
assert "PORTS     roles: 1 LAN  2 LAN  3 LAN  4(2.5G) WAN" in out, out

# --- wan: `status` 0 means no address, not no link; the physical link is xqnetwork/wan_link's -----------------------
D.wan_status = 0
rc, d, out, err = jj(DR + ["wan"])
assert rc == 0 and d["connected"] is False and d["link_state"] == "up" and d["port"]["link"] is True, d
rc, out, err = run(DR + ["wan"])
assert "status:   0 (not connected: no address yet)" in out and "port:     link up, 1000 Mbit/s" in out, out
assert "link down" not in out, out
D.wan_status = 2

# --- wan port: misystem/get_ps_service service=wan, get_ps_map; set_ps_service (web/setting/wan setLag) --------------
setup.PS_WAIT = 0.5
rc, d, out, err = jj(DR + ["wan", "port"])
assert rc == 0 and d["wan_port"] == {"mode": 2, "mode_name": "WAN/LAN auto-sensing", "port": None, "label": None}, d
assert d["ports"][3] == {"port": 4, "label": "4(2.5G)", "speed": "2.5G", "service": "WAN"} and len(d["ports"]) == 4
assert D.sent("misystem/get_ps_service")[-1][2] == {"service": "wan"}  # without it the router answers code 1523
rc, out, err = run(DR + ["wan", "port", "show"])
assert "WAN port: none chosen, WAN/LAN auto-sensing (mode 2)" in out and "static-IP line" in out, out
D.log.clear()
rc, d, out, err = jj(DR + ["wan", "port", "fixed", "4", "--dry-run"])
assert rc == 0 and d["dry_run"] and d["plan"]["requests"] == ["POST misystem/set_ps_service service=wan mode=1 "
                                                              "wan_port=4"], d["plan"]
note = d["plan"]["note"]
assert "restarts its network" in note and "this session is cut off" in note and "verified live on RN06 2.0.61" in note
assert run(DR + ["wan", "port", "fixed", "4", "--dry-run"])[1].splitlines()[1].startswith(
    "  TARGET UNIT: %s = routerId %s" % (D.url, D.router_id))
assert run(DR + ["--no-input", "wan", "port", "fixed", "4"])[0] == 3
assert run(DR + ["wan", "port", "fixed", "4"], tty=True, answer="n")[0] == 1
for argv, text in ((["fixed", "5"], "not one the router lists (misystem/get_ps_map: 1 (1), 2 (2), 3 (3), 4 (4(2.5G)))"),
                   (["fixed", "x"], "not one the router lists"), (["fixed"], "show | auto | fixed N | all-lan"),
                   (["auto", "4"], "show | auto"), (["sometimes"], "show | auto")):
    rc, out, err = run(DR + ["wan", "port"] + argv + ["--yes"])
    assert rc == 2 and text in err, (argv, rc, err)
real_page = D.pages["setting/wan"]
D.pages["setting/wan"] = "<script>$.get('/cgi-bin/luci/;stok=%(stok)s/api/misystem/get_ps_map')</script>"
rc, out, err = run(DR + ["wan", "port", "fixed", "4", "--yes"])
assert rc == 1 and "does not use misystem/set_ps_service" in err, err
D.pages["setting/wan"] = real_page
assert D.sent("misystem/set_ps_service") == [] and (D.ps_mode, D.ps_port) == (2, -1)
assert "all ports LAN" in jj(DR + ["wan", "port", "all-lan", "--dry-run"])[1]["plan"]["summary"]
assert "no WAN port" in jj(DR + ["wan", "port", "all-lan", "--dry-run"])[1]["plan"]["note"]
# applied: the network restarts (nothing answers for a few requests); the read-back waits and reads both calls; a
# code or an odd reply while it restarts is "not yet" too
D.ps_restart = 3
D.ps_reads_after_set = [{"code": 1523, "msg": "busy"}, {"code": 0, "wan": "starting"}]
rc, d, out, err = jj(DR + ["wan", "port", "fixed", "4", "--yes"])
assert rc == 0 and d["verified"] is True and "port 4 (4(2.5G)), fixed WAN port" in d["check"], (rc, d, err)
assert D.ps_reads == []
D.ps_reads_after_set = []
assert list(D.sent("misystem/set_ps_service")[-1][2].items()) == [("service", "wan"), ("mode", "1"), ("wan_port", "4")]
assert D.sent("misystem/set_ps_service")[-1][0] == "POST" and (D.ps_mode, D.ps_port) == (1, 4)
rc, out, err = run(DR + ["wan", "port", "fixed", "4", "--yes"])
assert rc == 0 and "already port 4 (4(2.5G)), fixed WAN port (mode 1); nothing sent" in out, out
D.ps_restart = 0
rc, d, out, err = jj(DR + ["wan", "port", "all-lan", "--yes"])
assert rc == 0 and d["verified"] and D.ps_mode == 3 and D.sent("misystem/set_ps_service")[-1][2] == {
    "service": "wan", "mode": "3"}, d
assert all(p["service"] == "LAN" for p in jj(DR + ["wan", "port"])[1]["ports"])
rc, d, out, err = jj(DR + ["wan", "port", "auto", "--yes"])
assert rc == 0 and d["verified"] and D.ps_mode == 2, d
# a router that answers code 0 and changes nothing: NOT VERIFIED (applied)
D.noop_writes = True
rc, d, out, err = jj(DR + ["wan", "port", "fixed", "3", "--yes"])
assert rc == 1 and d["applied"] is True and d["verified"] is False and "mode 2" in d["check"], d
assert "plug it into another LAN port or join the Wi-Fi, then read it with `xiaomi-router wan port`" in d["check"]
D.noop_writes = False
setup.PS_SETTLE = 0.3
rc, d, out, err = jj(DR + ["wan", "port", "fixed", "4", "--yes"])
t_set = [t for e, t in D.stamps if e == "misystem/set_ps_service"][-1]
t_read = next(t for e, t in D.stamps if e == "misystem/get_ps_service" and t > t_set)
assert rc == 0 and d["verified"] and t_read - t_set >= 0.3, (rc, t_read - t_set)
setup.PS_SETTLE = 0.0
D.stop()

print("setup checks ok (python %s)" % sys.version.split()[0])
