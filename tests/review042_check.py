"""Offline checks of the 0.4.2 fixes against the fake router, one function per finding: the second review of `init` /
`lan set` (B1, B2, S1-S12, N1, N2, N4) and what a factory RN06 on firmware 2.0.61 answered read-only (F1, F2); since
0.5.0 also a set-up unit behind a loopback port forward, which answers only to its LAN address as the Host header, and
the Host header after the LAN moved (H1-H4), and init --wan-port (W1).
`python3 review042_check.py [NAME ...]` runs the named checks only."""
import json
import os
import shutil
import signal
import sys
import time
import urllib.error
import urllib.parse

import _env
from _env import run
from fakerouter import KEY, PASSWORD, WIZARD_IV, WIZARD_JS, WIZARD_KEY, FakeRouter

from xiaomi_router import client, mcp, setup, tunnel

try:
    import fcntl
except ImportError:  # no flock on this system: S6 is not checked
    fcntl = None

setup.LAN_RESTART_WAIT = 0.6
setup.INITED_WAIT = 0.3
setup.NONCE_POLL = 0.001
setup.PPPOE_POLL = 0.01
_real_open = client._OPENER.open


def _local_only(req, *a, **kw):
    """Safety net: these checks talk to the fake router on 127.0.0.1 only, never to a real address."""
    host = urllib.parse.urlsplit(req.full_url).hostname
    if host != "127.0.0.1":
        raise urllib.error.URLError("the tests never contact %s" % host)
    return _real_open(req, *a, **kw)


client._OPENER.open = _local_only
RELAY = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_relay.py")
RELAY_LOG = os.path.join(_env.TMP, "relay-042.log")
os.environ["XR_RELAY_LOG"] = RELAY_LOG
STATE = os.path.join(_env.HOME, ".local", "state", "xiaomi-router", "init-started")  # where 0.4.2 keeps init records
NEW = "http://192.168.50.1"
ADMIN = "Adm1n-PASSWORD-SECRET"
ADVICE = "do not run init again; the admin password is probably the new one"
R1, R2 = "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"


def secret(name, text):
    path = os.path.join(_env.TMP, name)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, 0o600)
    return path


WIFI = secret("wifi.pw", "Wifi-Pass-1234")
ADMIN_FILE = secret("admin.pw", ADMIN)
COMMON = ["--ssid", "Xiaomi_Demo", "--wifi-password-file", WIFI, "--admin-password-file", ADMIN_FILE, "--country", "TW"]
INIT = ["init", "router", "--wan", "dhcp"]


def pw_for(url, text=PASSWORD):
    client._write_private(client.password_path(url), text)
    return client.password_path(url)


def jj(argv, **kw):
    rc, out, err = run(["--json"] + argv, **kw)
    assert "Traceback" not in err, err
    return rc, (json.loads(out) if out.strip() else None), out, err


def fresh():
    """An empty config, no init records, the fake keychain, no XIAOMI_ROUTER_CONFIG_DIR."""
    os.environ.pop("XIAOMI_ROUTER_CONFIG_DIR", None)
    _env.reset_config()
    shutil.rmtree(os.path.join(_env.HOME, ".local"), ignore_errors=True)
    setup._new_router = REAL_NEW
    return _env.fresh_keychain()


def unit(router_id=R1):
    """A factory unit as RN06 2.0.61 serves it: the wizard's page and script, no login page."""
    f = FakeRouter().start()
    f.inited, f.key, f.iv, f.router_id, f.cac_time = 0, WIZARD_KEY, WIZARD_IV, router_id, 0
    return f


def at(fake, url=client.DEFAULT_ROUTER):
    """--router URL reached through a relay to `fake` (it ignores %h %p): the address is really URL's."""
    return ["--router", url, "--proxy-command", "%s %s 127.0.0.1 %d %%h %%p" % (
        sys.executable, RELAY, fake.httpd.server_address[1])]


def records():
    return sorted(n for n in os.listdir(STATE) if n.endswith(".json")) if os.path.isdir(STATE) else []


REAL_NEW = setup._new_router


# --- B1: the plan names the unit; --expect-router-id ---------------------------------------------------------------

def b1_target_and_expect():
    fresh()
    a = FakeRouter().start()
    pw_for(a.url)
    r = ["--router", a.url]
    rc, out, err = run(r + ["lan", "set", "192.168.50.1/24", "--dry-run"])
    lines = out.splitlines()
    assert rc == 0 and lines[1].startswith("  TARGET UNIT: %s = routerId %s, RN06" % (a.url, a.router_id)), out
    assert "name 'Xiaomi_TEST'" in lines[1] and "check this is the unit you mean" in lines[1], lines[1]
    for argv in (["portfwd", "add", "web", "8080", "192.168.31.20", "--dry-run"], ["reboot", "--dry-run"],
                 ["upnp", "on", "--dry-run"]):
        assert "TARGET UNIT: %s = routerId %s" % (a.url, a.router_id) in run(r + argv)[1], argv  # every write
    n = a.login_attempts
    a.tokens_seen.clear()
    a.log.clear()
    rc, out, err = run(["--expect-router-id", R2] + r + ["lan", "set", "192.168.50.1/24", "--yes"])
    assert rc == 1 and "Not that unit" in err and a.router_id in err, (rc, err)
    assert a.login_attempts == n and a.writes() == [] and a.tokens_seen == [] and a.sent("web/setting/lannetset") == []
    rc, out, err = run(r + ["lan", "set", "192.168.50.1/24", "--dry-run", "--expect-router-id", a.router_id])
    assert rc == 0 and "(matches --expect-router-id)" in out, (rc, out, err)
    assert jj(r + ["init", "status"])[1]["router_id"] == a.router_id  # where the ID comes from
    assert "routerId: %s" % a.router_id in run(r + ["init", "status"])[1]
    assert run(["--expect-router-id", "-x"] + r + ["lan"])[0] == 2
    assert run(["--expect-router-id", R1, "routers", "list"])[0] == 2  # no one router to check
    # the MCP tool takes it too
    schema = mcp.TOOLS["lan_set"][1]
    assert mcp._check_args(schema, {"cidr": "192.168.50.1/24", "expect_router_id": R2}, ("cidr",)) is None
    res = mcp.Server(a.url).call_tool("lan_set", {"cidr": "192.168.50.1/24", "expect_router_id": R2, "confirm": True})
    assert res["isError"] and res["_meta"]["exit_code"] == 1 and a.writes() == [], res
    a.stop()


# --- B2: one record per unit, wherever it was reached from, whatever the config dir ----------------------------------

def b2_records_by_unit():
    fresh()
    f = unit()
    f.wan_new_code = 1523  # stops after the factory login, before the final call
    rc, out, err = run(at(f) + INIT + COMMON + ["--yes"])
    assert rc == 1 and len(f.factory_logins) == 1, (rc, err)
    f.wan_new_code = 0
    os.environ["XIAOMI_ROUTER_CONFIG_DIR"] = os.path.join(_env.TMP, "another-config")
    try:  # another config dir does not forget it
        rc, out, err = run(at(f) + INIT + COMMON + ["--yes"])
        assert rc == 1 and "--init-was-interrupted" in err and len(f.factory_logins) == 1, (rc, err)
    finally:
        del os.environ["XIAOMI_ROUTER_CONFIG_DIR"]
    for url in ("http://router.miwifi.com", "http://192.168.31.1:80"):  # nor another spelling of its address
        rc, out, err = run(at(f, url) + INIT + COMMON + ["--yes"])
        assert rc == 1 and "--init-was-interrupted" in err and len(f.factory_logins) == 1, (url, rc, err)
    assert records() == [R1 + ".json"], records()  # one record, named by the unit, outside the config dir
    assert os.stat(STATE).st_mode & 0o777 == 0o700 and os.stat(os.path.join(STATE, R1 + ".json")).st_mode & 0o777 == 0o600
    # 0.4.1's place (init-started in the config dir) is still read
    fresh()
    legacy = os.path.join(client.config_dir(), "init-started")
    os.makedirs(legacy, mode=0o700)
    with open(os.path.join(legacy, "192.168.31.1__%s.json" % R1), "w") as fh:
        json.dump({"router": "http://192.168.31.1", "routerId": R1, "hardware": "RN06", "stage": "login"}, fh)
    rc, out, err = run(["--router", f.url] + INIT + COMMON + ["--yes"])
    assert rc == 1 and "--init-was-interrupted" in err and len(f.factory_logins) == 1, (rc, err)
    rc, d, out, err = jj(["--router", f.url] + INIT + ["--init-was-interrupted"] + COMMON + ["--yes"])
    assert rc == 0 and d["verified"] and len(f.factory_logins) == 2 and os.listdir(legacy) == [], (rc, d, err)
    # a unit that reports no routerId: found by its hardware, also from another unit without one (fail closed)
    fresh()
    g = unit(None)
    g.wan_new_code = 1523
    assert run(["--router", g.url] + INIT + COMMON + ["--yes"])[0] == 1 and records() == ["hardware-RN06.json"]
    h = unit(None)
    rc, out, err = run(["--router", h.url] + INIT + COMMON + ["--dry-run"])
    assert rc == 1 and "--init-was-interrupted" in err and h.factory_logins == [], (rc, err)
    # records are created with O_EXCL
    path = os.path.join(_env.TMP, "excl")
    client._write_private(path, "one", exclusive=True)
    try:
        client._write_private(path, "two", exclusive=True)
        raise AssertionError("an existing record was overwritten")
    except FileExistsError:
        pass
    assert open(path).read() == "one" and os.stat(path).st_mode & 0o777 == 0o600
    for x in (f, g, h):
        x.stop()


# --- S1 / N4: the final call refused with a code -----------------------------------------------------------------

def s1_final_refused():
    fresh()
    f = unit()
    f.final_code = 1523
    rc, d, out, err = jj(["--router", f.url] + INIT + COMMON + ["--yes"])
    assert rc == 1 and d["applied"] and f.inited == 0, (rc, d)
    assert ("refused (code 1523), nothing changed, the admin password is still the factory one; the factory login for "
            "this unit is used up: a factory reset, or an owner-approved `--init-was-interrupted`") in d["error"], d
    assert ADVICE not in d["error"]
    rec = json.load(open(os.path.join(STATE, R1 + ".json")))
    assert rec["stage"] == "final-refused" and rec["code"] == 1523, rec
    n = len(f.factory_logins)
    rc, out, err = run(["--router", f.url] + INIT + COMMON + ["--yes"])
    assert rc == 1 and "refused (code 1523)" in err and len(f.factory_logins) == n, err
    assert "After a factory reset of the unit, delete %s" % os.path.join(STATE, R1 + ".json") in err, err
    # the final call's token refused (401): not taken either
    shutil.rmtree(STATE)
    f.final_code, f.override["misystem/set_router_normal"] = 0, '{"code": 401, "msg": "Invalid token"}'
    rc, d, out, err = jj(["--router", f.url] + INIT + COMMON + ["--yes"])
    assert rc == 4 and d["final_refused"] == 401 and "refused (code 401), nothing changed" in d["error"], (rc, d)
    assert json.load(open(os.path.join(STATE, R1 + ".json")))["stage"] == "final-refused"
    del f.override["misystem/set_router_normal"]
    f.stop()


def n4_typed_login_to_factory_unit():
    fresh()
    f = unit()
    rc, out, err = run(["--router", f.url, "login"], tty=True, password="anything")
    assert rc == 4 and "factory state" in err and f.login_attempts == 0 and run.prompts == [], (rc, err)
    f.stop()


# --- S2 / S3: the password saved when the final call goes out, bound to the unit ------------------------------------

def s2_saved_when_sent():
    fresh()
    f = unit()
    f.final_drop, f.after_final = True, [0] * 10000  # the reply is lost and inited never turns 1 in time
    rc, d, out, err = jj(["--router", f.url] + INIT + ["--save-password"] + COMMON + ["--yes"])
    path = client.password_path(f.url)
    assert rc == 1 and d["applied"] and d["verified"] is False and ADVICE in d["check"], (rc, d)
    assert d.get("password_file") == path and open(path).read() == ADMIN, d
    f.stop()


def s3_saved_password_bound():
    fresh()
    f = unit()
    f.after_final = [0] * 10000  # the final call answered code 0, but inited never turns 1 in time
    rc, d, out, err = jj(["--router", f.url] + INIT + ["--save-password"] + COMMON + ["--yes"])
    assert rc == 1 and d["applied"] and d.get("password_file") == client.password_path(f.url), (rc, d)
    assert client.load_unit(f.url)["password"] == {"routerId": R1, "hardware": "RN06"}, client.load_unit(f.url)
    # another set-up unit at that address later: the saved password is not sent to it
    f._after, f.after_final, f.inited, f.router_id, f.password = [], [], 1, R2, "Other-Unit-Pw-1"
    rc, out, err = run(["--router", f.url, "lan"])
    assert rc == 4 and f.login_attempts == 0 and "belongs to the unit with routerId %s" % R1 in err, (rc, err)
    f.stop()
    # a unit that reports no routerId: bound to its MAC (misystem/router_info), refused on another MAC
    fresh()
    g = unit(None)
    g.router_mac = "02:00:00:00:0a:01"
    rc, d, out, err = jj(["--router", g.url] + INIT + ["--save-password"] + COMMON + ["--yes"])
    assert rc == 0 and d["verified"], (rc, d)
    assert client.load_unit(g.url)["password"] == {"routerId": None, "hardware": "RN06", "mac": "02:00:00:00:0A:01"}
    g.password, g.router_mac = ADMIN, "02:00:00:00:0b:02"
    rc, out, err = run(["--router", g.url, "lan"])
    assert rc == 4 and g.login_attempts == 0 and "LAN MAC 02:00:00:00:0A:01" in err, (rc, err)
    g.router_mac = "02:00:00:00:0a:01"
    assert run(["--router", g.url, "lan"])[0] == 0 and g.login_attempts == 1
    g.stop()
    # ... and with neither, at the default address: saved, but used only after an explicit `login`
    fresh()
    h = unit(None)
    h.router_mac = None
    rc, d, out, err = jj(at(h) + INIT + ["--save-password"] + COMMON + ["--yes"])
    assert rc == 0 and d["verified"] and "bound to its hardware only" in d["plan"]["note"], (rc, d)
    h.password = ADMIN
    rc, out, err = run(at(h) + ["lan"])
    assert rc == 4 and h.login_attempts == 0 and "`xiaomi-router --router http://192.168.31.1 login`" in err, err
    h.stop()


# --- S4: an unbound credential is bound only after it worked; never auto-accepted at 192.168.31.1 ------------------

def s4_binding():
    fresh()
    h = FakeRouter().start()
    h.router_id = R1
    client._write_private(client.password_path(), PASSWORD)  # admin.password, no binding (before 0.4.1)
    rc, out, err = run(at(h) + ["devices"])
    assert rc == 4 and h.login_attempts == 0 and "`xiaomi-router --router http://192.168.31.1 login`" in err, err
    assert run(at(h) + ["login"])[0] == 0 and h.login_attempts == 1
    assert client.load_unit(None)["password"]["routerId"] == R1
    assert run(at(h) + ["devices"])[0] == 0 and h.login_attempts == 1
    # elsewhere: an unbound password file is not used when the session of the address is bound to another unit
    fresh()
    a = FakeRouter().start()
    a.router_id = R2
    pw_for(a.url)
    client.save_session(a.url, "0123456789abcdef0123")
    client.save_unit(a.url, "session", {"routerId": R1, "hardware": "RN06"})
    rc, out, err = run(["--router", a.url, "devices"])
    assert rc == 4 and a.login_attempts == 0 and "saved session of this address belongs to the unit with routerId " \
        "%s" % R1 in err, (rc, err)
    # an unbound session that the unit does not take is not bound; one that works is bound after it worked
    fresh()
    client.save_session(a.url, "0123456789abcdef0123")
    rc, out, err = run(["--router", a.url, "devices"])
    assert rc == 4 and "0123456789abcdef0123" in a.tokens_seen and client.load_unit(a.url) == {}, (rc, err)
    a.tokens.add("0123456789abcdef0123")
    assert run(["--router", a.url, "devices"])[0] == 0
    assert client.load_unit(a.url) == {"session": {"routerId": R2, "hardware": "RN06"}}, client.load_unit(a.url)
    # while a new unit's saved password waits at 192.168.31.1 (before its lan set), the existing router's commands that
    # need a login stop, and the advice is to leave that file alone
    fresh()
    client._write_private(client.password_path(), PASSWORD)
    client.save_unit(None, "password", {"routerId": R1, "hardware": "RN06"})
    pw_for(client.DEFAULT_ROUTER, ADMIN)
    client.save_unit(client.DEFAULT_ROUTER, "password", {"routerId": R2, "hardware": "RN06"})
    rc, out, err = run(at(h) + ["devices"])
    assert rc == 4 and "leave it: `lan set` on that unit moves it away" in err and h.login_attempts == 1, (rc, err)
    for x in (h, a):
        x.stop()


# --- S5: the keychain ----------------------------------------------------------------------------------------------

def s5_keychain():
    kc = fresh()
    a = FakeRouter().start()
    kc.items[client.router_account(a.url)] = PASSWORD
    os.environ["XIAOMI_ROUTER_CONFIG_DIR"] = os.path.join(_env.TMP, "own-config")
    try:
        rc, out, err = run(["--router", a.url, "devices"])
        assert rc == 4 and kc.reads == 0 and a.login_attempts == 0, (rc, err)
        rc, d, out, err = jj(["--router", a.url, "credentials"])
        assert d["keychain"]["ignored"] is True and d["keychain"]["item"] is False, d
        assert "not used: XIAOMI_ROUTER_CONFIG_DIR is set" in run(["--router", a.url, "credentials"])[1]
        assert run(["--router", a.url, "login", "--forget"])[0] == 2 and kc.items
        assert run(["--router", a.url, "login", "--save-to-keychain"], tty=True, password=PASSWORD)[0] == 2
        assert a.login_attempts == 0
    finally:
        shutil.rmtree(os.environ.pop("XIAOMI_ROUTER_CONFIG_DIR"), ignore_errors=True)
    a.stop()
    # at the default address a keychain item needs a binding of its own (made by an explicit login)
    kc = fresh()
    h = FakeRouter().start()
    h.router_id = R1
    kc.items["192.168.31.1"] = PASSWORD
    client.save_unit(client.DEFAULT_ROUTER, "password", {"routerId": R1, "hardware": "RN06"})  # a file's, not its own
    rc, out, err = run(at(h) + ["devices"])
    assert rc == 4 and h.login_attempts == 0 and "keychain" in err and "not bound to a unit" in err, (rc, err)
    assert run(at(h) + ["login"])[0] == 0 and h.login_attempts == 1
    assert client.load_unit(client.DEFAULT_ROUTER)["keychain"]["routerId"] == R1
    # `lan set` moves the address's files, but the keychain item (account 192.168.31.1) keeps its binding there
    done = setup._move_credentials(client.DEFAULT_ROUTER, NEW)
    assert "keychain" not in client.load_unit(NEW) and client.load_unit(NEW)["session"]["routerId"] == R1, done
    assert client.load_unit(client.DEFAULT_ROUTER) == {"keychain": {"routerId": R1, "hardware": "RN06"}}, done
    h.stop()


# --- S6: one init at a time ----------------------------------------------------------------------------------------

def s6_lock():
    if fcntl is None:
        return
    fresh()
    f = unit()
    os.makedirs(STATE, mode=0o700)
    fd = os.open(os.path.join(STATE, "init.lock"), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)  # another run holds it
        rc, out, err = run(["--router", f.url] + INIT + COMMON + ["--yes"])
        assert rc == 1 and "another `init` is running" in err and f.factory_logins == [] and f.writes() == [], err
    finally:
        os.close(fd)
    rc, d, out, err = jj(["--router", f.url] + INIT + COMMON + ["--yes"])
    assert rc == 0 and d["verified"], (rc, d)
    f.stop()


# --- S7: the address change is sent once, never after a new login ----------------------------------------------------

def s7_set_lan_ip_once():
    fresh()
    a = FakeRouter().start()
    pw_for(a.url)
    assert run(["--router", a.url, "login"])[0] == 0 and a.login_attempts == 1
    setup._new_router = lambda url, timeout: REAL_NEW(a.url, timeout)
    for reply in ("<html><script>xqsystem/login deviceId = 'x'</script></html>", "<html>restarting</html>"):
        a.override["xqnetwork/set_lan_ip"] = reply
        rc, d, out, err = jj(["--router", a.url, "lan", "set", "192.168.50.1/24", "--yes"])
        assert len(a.sent("xqnetwork/set_lan_ip")) == 1 and a.login_attempts == 1, (reply, a.log)
        assert d["applied"] is True and d["result"]["answered"] is False and "check" in d, (rc, d)
        a.log.clear()
    del a.override["xqnetwork/set_lan_ip"]
    a.stop()


# --- S8: whether the check can reach the new address --------------------------------------------------------------

def s8_reach():
    fresh()
    a = FakeRouter().start()
    pw_for(a.url)
    rc, d, out, err = jj(["--router", a.url, "lan", "set", "192.168.50.1/24", "--dry-run"])
    assert rc == 0 and "is a loopback address and this run has no --via" in d["plan"]["note"], d["plan"]["note"]
    pw_for(client.DEFAULT_ROUTER)
    client.save_unit(client.DEFAULT_ROUTER, "password", {"routerId": a.router_id, "hardware": "RN06"})
    real_open, real_jump = tunnel.open_tunnel, setup._jump_addresses
    tunnel.open_tunnel = lambda url, via, proxy: tunnel.Tunnel(a.url)  # no ssh in the tests
    try:
        for addrs, want in ((["192.168.31.50"], "the jump host has no address in 192.168.50.0/24 (it has "
                                                "192.168.31.50)"),
                            (["192.168.31.50", "192.168.50.50"], "the jump host has 192.168.50.50 in 192.168.50.0/24"),
                            (None, "the jump host's addresses could not be read")):
            setup._jump_addresses = lambda via, addrs=addrs: addrs
            rc, d, out, err = jj(["--router", client.DEFAULT_ROUTER, "--via", "user@jumphost", "lan", "set",
                                  "192.168.50.1/24", "--dry-run"])
            assert rc == 0 and want in d["plan"]["note"], (addrs, d["plan"]["note"])
    finally:
        tunnel.open_tunnel, setup._jump_addresses = real_open, real_jump
    rc, d, out, err = jj(at(a) + ["lan", "set", "192.168.50.1/24", "--dry-run"])
    assert "DHCP lease" in d["plan"]["note"] and "temporary alias" in d["plan"]["note"], d["plan"]["note"]
    setup._new_router = lambda url, timeout: REAL_NEW("http://127.0.0.1:9", timeout)  # nothing answers there
    rc, d, out, err = jj(["--router", a.url, "lan", "set", "10.0.51.1/24", "--yes"])
    assert rc == 1 and "DHCP lease" in d["check"] and "temporary alias" in d["check"], d["check"]
    a.stop()


# --- S9: the LAN and the WAN subnet ---------------------------------------------------------------------------------

def s9_wan_overlap_and_moved_lan():
    fresh()
    a = FakeRouter().start()
    pw_for(a.url)
    a.wan_cfg = {"proto": "dhcp", "ip": "192.168.50.23", "mask": "255.255.255.0", "gw": "192.168.50.1"}
    rc, out, err = run(["--router", a.url, "lan", "set", "192.168.50.1/24", "--yes"])
    assert rc == 2 and "overlaps the WAN subnet 192.168.50.0/24" in err and a.writes() == [], (rc, err)
    rc, d, out, err = jj(["--router", a.url, "lan", "set", "10.0.42.1/24", "--dry-run"])
    assert rc == 0 and "WAN subnet 192.168.50.0/24: no overlap" in d["plan"]["note"], d["plan"]["note"]
    a.stop()
    # init: the unit moves its LAN (its WAN is in 192.168.31.0/24 too): the check follows the final reply's ip
    fresh()
    f = unit()
    f.lan_ip = "10.0.32.1"
    open(RELAY_LOG, "w").close()
    rc, d, out, err = jj(at(f) + INIT + ["--save-password"] + COMMON + ["--yes"])
    assert rc == 0 and d["verified"] and d["moved_to"] == "http://10.0.32.1" == d["admin_url"], (rc, d, err)
    assert "10.0.32.1 80" in open(RELAY_LOG).read()  # a second tunnel, to the new address
    moved = client.password_path("http://10.0.32.1")
    assert d["password_file"] == moved and open(moved).read() == ADMIN, d
    assert client.load_unit("http://10.0.32.1")["password"]["routerId"] == R1
    assert not os.path.exists(client.password_path(client.DEFAULT_ROUTER))
    f.stop()


# --- S10: the wizard's nonce ---------------------------------------------------------------------------------------

def s10_nonce():
    fresh()
    f = unit()
    rc, d, out, err = jj(["--router", f.url] + INIT + COMMON + ["--yes"])
    assert rc == 0 and d["verified"], (rc, d)
    login, final = f.factory_logins[-1]["nonce"], f.wizard_forms[-1]["nonce"]
    assert login.startswith("0__") and final.startswith("0__"), (login, final)
    assert int(final.split("_")[2]) > int(login.split("_")[2])
    f.stop()


# --- S11: --resume ---------------------------------------------------------------------------------------------------

def s11_resume():
    fresh()
    f = unit()
    f.wan_new_code = 1523
    assert run(["--router", f.url] + INIT + COMMON + ["--yes"])[0] == 1
    tok = os.path.join(STATE, R1 + ".token")
    assert os.stat(tok).st_mode & 0o777 == 0o600 and open(tok).read().strip() in f.tokens
    rec = json.load(open(os.path.join(STATE, R1 + ".json")))
    assert rec["stage"] == "login" and rec["done"] == ["xqsystem/login", "misystem/set_location",
                                                       "misystem/set_language", "xqnetwork/check_wan_type",
                                                       "misystem/set_ps_service"], rec
    f.wan_new_code = 0
    f.log.clear()
    rc, d, out, err = jj(["--router", f.url] + INIT + ["--resume"] + COMMON + ["--yes"])
    assert rc == 0 and d["verified"] and len(f.factory_logins) == 1, (rc, d, err)
    assert [x[1] for x in f.writes()] == ["xqnetwork/set_wan_new", "misystem/vas_switch", "misystem/set_router_normal"]
    assert records() == [] and not os.path.exists(tok)
    # a token the unit no longer takes: stop, nothing sent
    fresh()
    g = unit()
    g.wan_new_code = 1523
    assert run(["--router", g.url] + INIT + COMMON + ["--yes"])[0] == 1
    g.tokens.clear()  # it restarted
    g.wan_new_code = 0
    n = len(g.writes())
    rc, out, err = run(["--router", g.url] + INIT + ["--resume"] + COMMON + ["--yes"])
    assert rc == 4 and "refused the wizard token" in err and len(g.writes()) == n and len(g.factory_logins) == 1, err
    assert run(["--router", g.url] + INIT + ["--resume", "--init-was-interrupted"] + COMMON + ["--yes"])[0] == 2
    fresh()
    rc, out, err = run(["--router", g.url] + INIT + ["--resume"] + COMMON + ["--yes"])
    assert rc == 2 and "nothing to resume" in err, err
    for x in (f, g):
        x.stop()


# --- S12 / N2: restart waits --------------------------------------------------------------------------------------

def s12_restart_waits():
    fresh()
    f = unit()
    f.after_final = [404, "code", "junk", 503, 0, 1]
    rc, d, out, err = jj(["--router", f.url] + INIT + COMMON + ["--yes"])
    assert rc == 0 and d["verified"] and f._after == [], (rc, d)
    f.stop()
    fresh()
    a, b = FakeRouter().start(), FakeRouter().start()
    pw_for(a.url)
    setup._new_router = lambda url, timeout: REAL_NEW(a.url, timeout)
    real_ip = a.ep_xqnetwork_set_lan_ip

    def restarting(p):
        reply = real_ip(p)
        a.down, a.down_reply = 3, 404
        return reply
    a.ep_xqnetwork_set_lan_ip = restarting
    rc, d, out, err = jj(["--router", a.url, "lan", "set", "192.168.50.1/24", "--yes"])
    assert rc == 0 and d["verified"] and a.down == 0, (rc, d)
    for x in (a, b):
        x.stop()


def n2_no_session_to_another_unit():
    fresh()
    a, b = FakeRouter().start(), FakeRouter().start()
    pw_for(a.url)
    # another unit (same hardware, another routerId) answers at the new address: stop at once, no session sent to it
    b.router_id = R2
    setup._new_router = lambda url, timeout: REAL_NEW(b.url, timeout)
    t0 = time.monotonic()
    rc, d, out, err = jj(["--router", a.url, "lan", "set", "192.168.50.1/24", "--yes"])
    assert rc == 1 and d["verified"] is False and "another unit answers" in d["check"], (rc, d)
    assert b.tokens_seen == [] and time.monotonic() - t0 < setup.LAN_RESTART_WAIT + 5 and "credentials" not in d
    for x in (a, b):
        x.stop()


# --- N1: stopped after the final call ------------------------------------------------------------------------------

def n1_interrupt():
    real_call = client.Router.call
    for how in ("interrupt", "sigterm"):
        fresh()
        f = unit()
        guard = []
        prev = signal.signal(signal.SIGTERM, lambda *a: guard.append(1))

        def stop_after(self, endpoint, *a, **kw):
            reply = real_call(self, endpoint, *a, **kw)
            if endpoint == "misystem/set_router_normal":
                if how == "sigterm":
                    os.kill(os.getpid(), signal.SIGTERM)
                    time.sleep(0.5)
                else:
                    raise KeyboardInterrupt
            return reply
        client.Router.call = stop_after
        try:
            rc, out, err = run(["--router", f.url] + INIT + ["--save-password"] + COMMON + ["--yes"])
            handler = signal.getsignal(signal.SIGTERM)
        finally:
            client.Router.call = real_call
            signal.signal(signal.SIGTERM, prev)
        assert rc == 130 and "interrupted after the final call went out" in err and ADVICE in err, (how, rc, err)
        assert guard == [] and handler is not None and handler.__name__ == "<lambda>", (how, guard)
        assert open(client.password_path(f.url)).read() == ADMIN  # saved when the final call went out
        f.stop()


# --- F1 / F2: what the factory unit serves -----------------------------------------------------------------------

def f1_keys_from_wizard_script():
    fresh()
    f = unit()
    rc, d, out, err = jj(["--router", f.url] + INIT + COMMON + ["--dry-run"])
    assert rc == 0 and "key/iv: the wizard's own, read from %s (Encrypt)" % WIZARD_JS in d["plan"]["note"], (rc, d, err)
    assert f.sent(WIZARD_JS) and f.factory_logins == [] and f.writes() == []
    f.key = KEY  # not the wizard's constants: refused before anything is sent
    rc, out, err = run(["--router", f.url] + INIT + COMMON + ["--yes"])
    assert rc == 1 and "not the wizard's own" in err and WIZARD_JS in err and f.factory_logins == [], err
    f.key = WIZARD_KEY
    f._spa = lambda: "<!DOCTYPE html><html><body><div id=app></div></body></html>"  # no wizard script
    rc, out, err = run(["--router", f.url] + INIT + COMMON + ["--yes"])
    assert rc == 1 and "loads no wizard script" in err and f.factory_logins == [], err
    f.stop()
    a = FakeRouter().start()  # a set-up unit: still the login page
    a.key, a.iv = WIZARD_KEY, WIZARD_IV
    assert setup._login_keys(client.Router(a.url), {"inited": 1, "newEncryptMode": 1})[3].startswith("the login page")
    a.stop()


def f2_complex_pwd():
    fresh()
    f = unit()
    f.complex_pwd = 1  # what RN06 2.0.61 reports (not wifi_complexPwd)
    simple = secret("simple.pw", "abcdefgh12")
    rc, out, err = run(["--router", f.url] + INIT + ["--ssid", "x", "--wifi-password-file", simple,
                                                     "--admin-password-file", ADMIN_FILE, "--dry-run"])
    assert rc == 2 and "complex Wi-Fi password" in err and "complexPwd" in err, (rc, err)
    assert run(["--router", f.url] + INIT + COMMON + ["--dry-run"])[0] == 0  # Wifi-Pass-1234: 4 classes, 14 long
    f.stop()


def s1b_no_routerid_after_final():
    """Second review of 0.4.2: after the final call a unit with the same hardware but NO routerId answers with
    inited 1 (e.g. another set-up unit reached through the forward). That is not this run's unit: never report it
    verified, and keep the record that guards against a second factory login."""
    fresh()
    f = unit()
    real = f.ep_misystem_set_router_normal

    def final_then_other(p):
        reply = real(p)
        f.router_id = None  # from now on init_info has no routerId
        return reply
    f.ep_misystem_set_router_normal = final_then_other
    f.after_final = [1] * 10000
    rc, d, out, err = jj(["--router", f.url] + INIT + COMMON + ["--yes"])
    assert rc == 1 and d["applied"] and d["verified"] is False and "no routerId" in d["check"], (rc, d)
    assert records(), "the init record was dropped"
    f.stop()


# --- H1-H3 (0.5.0): behind a loopback port forward the unit wants its LAN address as the Host header --------------

def h1_host_header_hint():
    """A set-up RN06 2.0.61 behind a loopback forward answers HTTP 502 (400 for router.miwifi.com). The error names
    --host-header; the LAN address only when this CLI learned it, never a guess."""
    fresh()
    a = FakeRouter().start()
    a.host_check = True
    rc, out, err = run(["--router", a.url, "mode"])
    assert rc != 0 and "HTTP 502" in err and "--host-header <LAN address>" in err and "192.168." not in err, (rc, err)
    rc, out, err = run(["--router", a.url, "--host-header", "router.miwifi.com", "mode"])
    assert rc != 0 and "HTTP 400" in err and "--host-header" not in err, err  # a header was given: no advice
    a.host_redirect = True  # a factory-style redirect sets router.miwifi.com by itself: that is not a given header
    rc, out, err = run(["--router", a.url, "mode"])
    assert rc != 0 and "HTTP 400" in err and "--host-header <LAN address>" in err, err
    a.host_redirect = False
    assert client.load_lan(a.url) is None  # nothing learned: no header worked yet
    # a request with an explicitly given --host-header works: that address is recorded, with the unit's routerId
    assert run(["--router", a.url, "--host-header", "192.168.31.1", "mode"])[0] == 0
    rec = client.load_lan(a.url)
    assert rec["ip"] == "192.168.31.1" and rec["verified"] is True and rec["routerId"] == a.router_id, rec
    rc, out, err = run(["--router", a.url, "mode"])
    assert "--host-header 192.168.31.1 (a request with --host-header 192.168.31.1 worked; recorded for routerId %s, " \
           "verified, " % a.router_id in err, err
    # a lan set record says what is known about it; a header that then works overwrites it
    client.save_lan(a.url, "192.168.50.99", "the address `lan set` sent", a.router_id, False, False)
    rc, out, err = run(["--router", a.url, "mode"])
    assert "--host-header 192.168.50.99 (the address `lan set` sent; recorded for routerId %s, not answered, not " \
           "verified, " % a.router_id in err, err
    for header in ("192.168.31.78", "router.miwifi.com"):  # did not work / not an address: nothing recorded
        assert run(["--router", a.url, "--host-header", header, "mode"])[0] != 0
        assert client.load_lan(a.url)["ip"] == "192.168.50.99"
    assert run(["--router", a.url, "--host-header", "192.168.31.1", "mode"])[0] == 0
    assert client.load_lan(a.url)["ip"] == "192.168.31.1" and client.load_lan(a.url)["verified"] is True
    rc, d, out, err = jj(at(a, "http://192.168.31.1") + ["mode"])  # through --proxy-command: the right Host, no advice
    assert rc == 0, (rc, err)
    a.stop()


def h2_init_through_forward():
    """init through a loopback forward: the final reply's LAN ip is recorded; when the set-up unit then wants it as
    the Host header, init's check and later commands name it."""
    fresh()
    f = unit()
    f.host_redirect = True  # factory: other Host headers are redirected, so the CLI sends router.miwifi.com by itself
    real = f.ep_misystem_set_router_normal

    def final_then_host_check(p):
        reply = real(p)
        f.host_redirect, f.host_check = False, True  # set up: from now on only its LAN address as the Host header
        return reply
    f.ep_misystem_set_router_normal = final_then_host_check
    rc, d, out, err = jj(["--router", f.url] + INIT + COMMON + ["--yes"])
    assert rc == 1 and d["applied"] and d["verified"] is False, (rc, d, err)
    assert "HTTP 400" in d["check"] and "--host-header 192.168.31.1 (the LAN address in `init`'s final reply; " \
        "recorded for routerId %s, answered, not verified" % R1 in d["check"], d["check"]
    rec = client.load_lan(f.url)
    assert rec["ip"] == "192.168.31.1" and rec["routerId"] == R1 and rec["answered"] and rec["verified"] is False
    rc, out, err = run(["--router", f.url, "--host-header", "192.168.31.1", "init", "status"])
    assert rc == 0 and "initialised (inited=1" in out, (rc, out, err)
    f.stop()


def h3_lan_set_through_forward():
    """lan set through a loopback forward: the new address is out of reach, so the check says to re-point the forward
    and how to read the LAN there; applied stays true and the address is recorded for the advice."""
    fresh()
    a = FakeRouter().start()
    a.host_check = True
    pw_for(a.url)
    setup._new_router = lambda url, timeout: REAL_NEW("http://127.0.0.1:9", timeout)  # nothing answers there
    rc, d, out, err = jj(["--router", a.url, "--host-header", "192.168.31.1", "lan", "set", "192.168.50.1/24", "--yes"])
    assert rc == 1 and d["applied"] is True and d["verified"] is False, (rc, d, err)
    assert "re-point the forward to 192.168.50.1:80" in d["check"], d["check"]
    assert "`xiaomi-router --router %s --host-header 192.168.50.1 lan`" % a.url in d["check"], d["check"]
    rec = client.load_lan(a.url)
    assert rec == dict(rec, ip="192.168.50.1", source="the address `lan set` sent", routerId=a.router_id, answered=True,
                       verified=False), rec
    rc, out, err = run(["--router", a.url, "lan"])
    assert rc != 0 and "--host-header 192.168.50.1 (the address `lan set` sent; recorded for routerId %s, answered, " \
                       "not verified" % a.router_id in err, err
    rc, d, out, err = jj(["--router", a.url, "--host-header", "192.168.50.1", "lan"])
    assert rc == 0 and d["ip"] == "192.168.50.1", (rc, d, err)
    assert client.load_lan(a.url)["verified"] is True  # it worked with that header: overwritten
    # set_lan_dhcp went out but set_lan_ip was refused: applied, the address did not move, the record stays
    a.override["xqnetwork/set_lan_ip"] = '{"code": 1523, "msg": "refused"}'
    rc, d, out, err = jj(["--router", a.url, "--host-header", "192.168.50.1", "lan", "set", "10.0.42.1/24",
                          "--dhcp-start", "100", "--dhcp-end", "200", "--yes"])
    del a.override["xqnetwork/set_lan_ip"]
    assert d["applied"] is True and a.sent("xqnetwork/set_lan_dhcp") and "result" not in d, (rc, d, err)
    assert client.load_lan(a.url)["ip"] == "192.168.50.1", client.load_lan(a.url)
    a.stop()


def h4_host_header_follows_move():
    """After lan set, and after init's final reply moved the LAN, the check at the new address sends the new IP as the
    Host header when a header was given (never the old one), and none when none was given."""
    fresh()
    a = FakeRouter().start()
    a.host_check = True
    pw_for(a.url)
    setup._new_router = lambda url, timeout: REAL_NEW(a.url, timeout)  # the new address reaches the fake (test hook)
    rc, d, out, err = jj(["--router", a.url, "--host-header", "192.168.31.1", "lan", "set", "192.168.50.1/24", "--yes"])
    assert rc == 0 and d["verified"] is True and a.hosts[-1] == "192.168.50.1", (rc, d, err, a.hosts[-3:])
    a.stop()
    fresh()
    b = FakeRouter().start()
    pw_for(b.url)
    setup._new_router = lambda url, timeout: REAL_NEW(b.url, timeout)
    rc, d, out, err = jj(["--router", b.url, "lan", "set", "192.168.50.1/24", "--yes"])
    assert rc == 0 and d["verified"] is True, (rc, d, err)
    assert set(b.hosts) == {"127.0.0.1:%d" % b.httpd.server_address[1]}, set(b.hosts)  # no Host header of its own
    b.stop()
    # init: the final reply moves the LAN; the given header follows it to the new address
    fresh()
    f = unit()
    f.lan_ip = "10.0.32.1"
    real = f.ep_misystem_set_router_normal

    def final_then_host_check(p):
        reply = real(p)
        f.host_check = True
        return reply
    f.ep_misystem_set_router_normal = final_then_host_check
    rc, d, out, err = jj(at(f) + ["--host-header", "192.168.31.1"] + INIT + COMMON + ["--yes"])
    assert rc == 0 and d["verified"] and d["moved_to"] == "http://10.0.32.1", (rc, d, err)
    assert f.hosts[-1] == "10.0.32.1", f.hosts[-3:]
    f.stop()


# --- W1 (0.5.0): init --wan-port: the fixed WAN port before the WAN step -------------------------------------------

STATIC = ["init", "router", "--wan", "static", "203.0.113.10/29", "--gateway", "203.0.113.9", "--dns", "203.0.113.53"]


def w1_init_wan_port():
    """init --wan-port N sends set_ps_service service=wan mode=1 wan_port=N before the WAN step, checks N against
    get_ps_map first, and waits out the network restart; --wan static without it gets a note in the plan."""
    fresh()
    f = unit()
    rc, d, out, err = jj(["--router", f.url] + STATIC + COMMON + ["--dry-run"])
    assert rc == 0 and "--wan static without --wan-port" in d["plan"]["note"] and "static-IP line" in d["plan"]["note"]
    rc, d, out, err = jj(["--router", f.url] + STATIC + ["--wan-port", "4"] + COMMON + ["--dry-run"])
    reqs = d["plan"]["requests"]
    i = next(n for n, x in enumerate(reqs) if "service=wan mode=1 wan_port=4" in x)
    assert reqs[i].startswith("POST misystem/set_ps_service service=wan mode=1 wan_port=4 (the fixed WAN port")
    assert "service=wantag" in reqs[i - 1] and reqs[i + 1].startswith("POST xqnetwork/set_wan_new wanType=static"), reqs
    assert "--wan-port 4: service=wan mode=1 wan_port=N is the router's own page web/setting/wan call" in \
        d["plan"]["note"], d["plan"]["note"]
    assert "--wan static without --wan-port" not in d["plan"]["note"]
    assert run(["--router", f.url] + STATIC + ["--wan-port", "0"] + COMMON + ["--dry-run"])[0] == 2
    # a port the unit does not list: stops before set_ps_service service=wan, --resume after fixing it
    rc, d, out, err = jj(["--router", f.url] + STATIC + ["--wan-port", "9"] + COMMON + ["--yes"])
    assert rc == 1 and d["applied"] and "--wan-port 9: the unit lists the ports 1, 2, 3, 4" in d["error"], (rc, d)
    assert "--resume" in d["error"], d["error"]
    assert [x[2].get("service") for x in f.sent("misystem/set_ps_service")] == ["wantag"] and f.ps_mode == 2
    assert f.sent("xqnetwork/set_wan_new") == [] and f.inited == 0
    # --resume: no second factory login; the network restart (nothing answers for a while) is waited out before the
    # WAN step, which would otherwise fail
    f.ps_restart = 3
    f.log.clear()
    rc, d, out, err = jj(["--router", f.url] + STATIC + ["--wan-port", "4", "--resume"] + COMMON + ["--yes"])
    assert rc == 0 and d["verified"] and len(f.factory_logins) == 1, (rc, d, err)
    assert [x[1] for x in f.writes()] == ["misystem/set_ps_service", "xqnetwork/set_wan_new", "misystem/vas_switch",
                                         "misystem/set_router_normal"], f.writes()
    assert f.sent("misystem/set_ps_service")[-1][2] == {"service": "wan", "mode": "1", "wan_port": "4"}
    assert (f.ps_mode, f.ps_port) == (1, 4) and f.wan_cfg["proto"] == "static"
    f.stop()
    # in one run: wantag, the WAN port, then the WAN step; a resume after a later stop does not send it twice
    fresh()
    g = unit()
    g.wan_new_code = 1523
    assert run(["--router", g.url] + STATIC + ["--wan-port", "4"] + COMMON + ["--yes"])[0] == 1
    rec = json.load(open(os.path.join(STATE, R1 + ".json")))
    assert rec["done"][-3:] == ["misystem/set_ps_service", "misystem/set_ps_service wan sent",
                                "misystem/set_ps_service wan"], rec["done"]
    g.wan_new_code = 0
    g.log.clear()
    rc, d, out, err = jj(["--router", g.url] + STATIC + ["--wan-port", "4", "--resume"] + COMMON + ["--yes"])
    assert rc == 0 and d["verified"] and g.sent("misystem/set_ps_service") == [], (rc, d, err)
    g.stop()


def w2_init_wan_port_resume():
    """M1/M2: init --wan-port never loops on the call. Already set: skipped. A reply the restart cuts counts as sent.
    The call recorded as sent: --resume goes straight to the wait (no second call). The first read waits PS_SETTLE,
    so the WAN step never goes out into the restart."""
    saved = (setup.PS_SETTLE, setup.PS_INIT_WAIT)
    setup.PS_INIT_WAIT = 0.5
    try:
        # already mode 1 on port 4: nothing sent for it, init goes on
        fresh()
        f = unit()
        f.ps_mode, f.ps_port = 1, 4
        rc, d, out, err = jj(["--router", f.url] + STATIC + ["--wan-port", "4"] + COMMON + ["--yes"])
        assert rc == 0 and d["verified"], (rc, d, err)
        assert [x[2].get("service") for x in f.sent("misystem/set_ps_service")] == ["wantag"], f.log
        f.stop()
        # the restart cuts the reply (no answer at all): sent, the wait tells; init goes on
        fresh()
        f = unit()
        f.ps_cut = True
        rc, d, out, err = jj(["--router", f.url] + STATIC + ["--wan-port", "4"] + COMMON + ["--yes"])
        assert rc == 0 and d["verified"] and (f.ps_mode, f.ps_port) == (1, 4), (rc, d, err)
        assert len([x for x in f.sent("misystem/set_ps_service") if x[2].get("service") == "wan"]) == 1
        f.stop()
        # sent, then the unit stays away longer than the wait: init stops before the WAN step; --resume does not send
        # the call again, it only waits
        fresh()
        f = unit()
        f.ps_restart = 10 ** 6
        rc, d, out, err = jj(["--router", f.url] + STATIC + ["--wan-port", "4"] + COMMON + ["--yes"])
        assert rc == 1 and d["applied"] and "did not report WAN port 4" in d["error"], (rc, d)
        assert "--resume` then waits again without sending it twice" in d["error"] and "another LAN port" in d["error"]
        assert f.sent("xqnetwork/set_wan_new") == [] and f.inited == 0
        rec = json.load(open(os.path.join(STATE, R1 + ".json")))
        assert "misystem/set_ps_service wan sent" in rec["done"] and "misystem/set_ps_service wan" not in rec["done"]
        f.restart_down = 0  # the jump host is back
        rc, d, out, err = jj(["--router", f.url] + STATIC + ["--wan-port", "4", "--resume"] + COMMON + ["--dry-run"])
        assert any(x.startswith("(sent in the earlier run, not sent again: only the wait")
                   for x in d["plan"]["requests"]), d["plan"]["requests"]
        f.log.clear()
        rc, d, out, err = jj(["--router", f.url] + STATIC + ["--wan-port", "4", "--resume"] + COMMON + ["--yes"])
        assert rc == 0 and d["verified"] and f.sent("misystem/set_ps_service") == [], (rc, d, err)
        assert f.sent("misystem/get_ps_map") == [] and f.sent("misystem/get_ps_service"), f.log
        f.stop()
        # M2: the restart starts a moment after the reply; the first read waits PS_SETTLE, so it lands after the
        # restart, and set_wan_new goes out only once the unit answers again
        fresh()
        f = unit()
        setup.PS_SETTLE = 0.4
        f.ps_restart, f.ps_restart_after = 3, 0.15
        rc, d, out, err = jj(["--router", f.url] + STATIC + ["--wan-port", "4"] + COMMON + ["--yes"])
        assert rc == 0 and d["verified"], (rc, d, err)
        ps_times = [t for e, t in f.stamps if e == "misystem/set_ps_service"]
        first_read = next(t for e, t in f.stamps if e == "misystem/get_ps_service" and t > ps_times[-1])
        assert first_read - ps_times[-1] >= 0.4, first_read - ps_times[-1]
        wan_new = next(t for e, t in f.stamps if e == "xqnetwork/set_wan_new")
        # the outage happened (and was waited out) before set_wan_new, which would have failed inside it
        assert f.restart_down == 0 and f.restart_pending == 0 and wan_new > first_read, (f.restart_down, f.log)
        f.stop()
    finally:
        setup.PS_SETTLE, setup.PS_INIT_WAIT = saved


CHECKS = [b1_target_and_expect, b2_records_by_unit, s1_final_refused, n4_typed_login_to_factory_unit,
          s2_saved_when_sent, s3_saved_password_bound, s4_binding, s5_keychain, s6_lock, s7_set_lan_ip_once, s8_reach,
          s9_wan_overlap_and_moved_lan, s10_nonce, s11_resume, s12_restart_waits, n2_no_session_to_another_unit,
          n1_interrupt, f1_keys_from_wizard_script, f2_complex_pwd, s1b_no_routerid_after_final,
          h1_host_header_hint, h2_init_through_forward, h3_lan_set_through_forward, h4_host_header_follows_move,
          w1_init_wan_port, w2_init_wan_port_resume]

if __name__ == "__main__":
    names = sys.argv[1:]
    for check in CHECKS:
        if not names or check.__name__ in names:
            check()
    print("review 0.4.2 checks ok (python %s)" % sys.version.split()[0])
