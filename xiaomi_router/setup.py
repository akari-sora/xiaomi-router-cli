"""Router setup: the first-run wizard (`init`), static WAN, LAN address, mesh node add (`mesh scan|add|status`).

Everything here that writes is planned, confirmed and read back through `commands._write`. `init router` /
`wired-ap` send what the router's own wizard sends (firmware 2.0.61: init.js and its page chunks; docs/API-NOTES.md,
"Setup endpoints"); `init router` with a DHCP WAN was run on a factory RN06 2.0.61, the other modes and WAN types not
yet. `lan set` sends what the router's own LAN page sends (web/setting/lannetset; run live on an RN06), `wan static`
what its WAN page sends (web/setting/wan, firmware 2.0.83; not yet run). The timezone and the wireless-relay
calls come from public sources and are UNVERIFIED on this firmware: run `--dry-run` first, compare with `endpoints
--init` / `endpoints PAGE --grep`, and check each step. Passwords come from files (mode 600) only, never from the command line,
and are never printed.
"""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import time
import urllib.parse

from . import client, commands as C, crypt
from .client import NotReady, Router, RouterCode
from .errors import AuthRequired, RouterError, Unreachable, UsageError

UNVERIFIED = ("UNVERIFIED on this firmware: the endpoints and parameters of this step come from public sources. "
              "First run: read the plan, compare it with `endpoints --init` / `endpoints PAGE --grep`, and check "
              "each step on the router afterwards.")
INIT_PAGES = ("init/hello", "init/guide", "init/wan", "init/wifi", "init/password")  # unverified names
WIZARD = ("from the router's own wizard (firmware 2.0.61: init.js and its pages, chunks 2, 3, 4, 7, 13, 14 and 22); "
          "router mode with a DHCP WAN verified live on a factory RN06 2.0.61, other modes and WAN types not yet run on "
          "a unit")
ADMIN_PAGES = ("from the router's own settings page (firmware 2.0.83: %s), not yet run on a unit; run --dry-run "
               "first and check the result")
LAN_PAGE = "the router's own LAN page's (web/setting/lannetset), verified live on an RN06"
LAN_RESTART_WAIT = 240.0  # seconds: set_lan_ip restarts the router (its page: "Restart is required"; replaced in tests)
PPPOE_WAIT = 60.0  # seconds to wait for the PPPoE dial-up (replaced in tests)
PS_WAIT = 60.0  # seconds: set_ps_service restarts the router's network (read back live after ~10 s; replaced in tests)
PS_SETTLE = 10.0  # seconds after set_ps_service before the first read-back: the restart takes ~10 s (seen live)
PS_INIT_WAIT = 180.0  # init --wan-port: longer, a jump host on the unit's Wi-Fi has to rejoin after the restart
PS_RECOVER = ("if this host (or the jump host) lost its link because the WAN moved onto its port, plug it into another "
              "LAN port or join the Wi-Fi, then read it with `xiaomi-router wan port`")
WAN_PORT_SOURCE = ("the router's own page web/setting/wan (setLag): service=wan mode=1 wan_port=N verified live on RN06 "
                   "2.0.61; mode 2 (auto-sensing) and 3 (all LAN) send the same call without wan_port: partly "
                   "inferred, not yet run")
STATIC_NO_WAN = ("WAN/LAN auto-sensing picks a WAN port only where a DHCP or PPPoE server answers: on a line without "
                 "one (a static-IP line) it never picks one, the uplink stays in the LAN bridge and the router's DHCP "
                 "server answers on the ISP's segment")
PPPOE_POLL = 1.0  # the wizard asks every second
WIZARD_KEY = "a2ffa5c9be07488bbb04a3a47d3c5f6a"  # init.js `Encrypt.key`: the wizard hashes and encrypts with these,
WIZARD_IV = "64175472480004614961023454661220"  # not the login page's (init.js `Encrypt.iv`)
WIZARD_TIMEOUT = 50.0  # seconds per wizard call: axios' default in init.js (5e4 ms)
FINAL_TIMEOUT = 90.0  # the final call's own timeout in init.js (9e4 ms)
INITED_WAIT = 90.0  # after the final call: wait this long plus its cac_time for init_info inited 1 (replaced in tests)
CAC_TIME = 69  # the wizard's cac_time when the final reply has none
NONCE_POLL = 0.2  # seconds between clock checks before the final call's nonce
FINAL_SENT = ("do not run init again; the admin password is probably the new one: log in with it (`xiaomi-router "
              "--router %s login`)")
FINAL_SENT_WRITE = ("do not run init again; the admin password is probably the new one: write it to %s (mode 600), "
                    "then log in (`xiaomi-router --router %s login`); the stored password of this address is another "
                    "unit's, and `login` would send that one")


def _final_advice(url: str, saved: bool) -> str:
    """What to do after the final call went out: log in, or first store the new password where `login` takes it."""
    return FINAL_SENT % url if saved or not _password_files(url) else FINAL_SENT_WRITE % (client.password_path(url),
                                                                                        url)
PPPOE_ERRORS = {"691": "the ISP refused the PPPoE account name or password (error 691)",
                "678": "the ISP's server did not answer, or the same account is already logged in (error 678); the "
                       "wizard's advice: reconnect the WAN cable, restart the modem, try again after 10 minutes"}
MODES = {"router": "router mode (WAN, Wi-Fi, admin password)",
         "wired-ap": "wired relay / access point behind another router",
         "wireless-relay": "wireless relay: join an upstream Wi-Fi",
         "mesh-node": "mesh satellite, added from the main router"}


def _new_router(url: str, timeout: float) -> Router:
    return Router(url, timeout)  # replaced in tests


# --- inputs ---------------------------------------------------------------------------------------------------------

def secret_file(path: str, what: str, lo: int = 1, hi: int = 128) -> str:
    """A password read from a file that only its owner can read. The value is never printed."""
    try:
        st = os.stat(path)
    except OSError as e:
        raise UsageError("%s: %s" % (what, e.strerror or "cannot be read"))
    if st.st_mode & 0o077:
        raise UsageError("%s %s can be read by other users (mode %o); run `chmod 600`" % (what, path, st.st_mode & 0o777))
    try:
        with open(path, encoding="utf-8") as f:
            value = f.read().rstrip("\r\n")
    except UnicodeDecodeError:
        raise UsageError("%s %s is not valid UTF-8" % (what, path))
    if not lo <= len(value) <= hi or any(not c.isprintable() for c in value):
        raise UsageError("%s %s must be %d-%d printable characters" % (what, path, lo, hi))
    return value


def _iface(text: str, what: str):
    """IP/PREFIX or IP/MASK -> IPv4Interface."""
    try:
        i = ipaddress.IPv4Interface(text)
    except ValueError:
        raise UsageError("%s must look like 203.0.113.10/29 (address/prefix or address/mask)" % what)
    return i


def _ip(text: str, what: str):
    try:
        return ipaddress.IPv4Address(text)
    except ValueError:
        raise UsageError("%s is not an IPv4 address: %r" % (what, text))


def _show(step: dict) -> str:
    form = dict(step["form"])
    for k, label in dict(step.get("secrets", {}), **step.get("later", {})).items():
        form[k] = "<%s>" % label
    return "%s%s %s%s%s" % ("[UNVERIFIED] " if step.get("unverified") else "", step.get("method", "POST"), step["ep"],
                            "".join(" %s=%s" % kv for kv in form.items()),
                            " (%s)" % step["why"] if step.get("why") else "")


class UnitMismatch(RouterError):
    """Another unit (other hardware, or another routerId) answers where a run waits for its own."""


def _other_unit(url: str, info: dict, hardware: str | None, router_id: str | None) -> str | None:
    """Why the unit `info` describes is not the one with this hardware / routerId (None: it may be): only values both
    sides report decide."""
    now = client.unit_of(info)
    if hardware and now["hardware"] and now["hardware"] != hardware or \
            router_id and now["routerId"] and now["routerId"] != router_id:
        return "another unit answers at %s: %s (this run's unit: %s)" % (
            url, client.describe_unit(info), ", ".join(x for x in ("routerId %s" % router_id if router_id else "",
                                                                     hardware or "") if x))
    return None


def _settled_url(url: str, timeout: float, hardware: str | None, wait: float, like: Router | None = None,
                 connect_url: str | None = None, host_header: str | None = None, router_id: str | None = None):
    """(router, info) once `url` answers init_info, retrying for `wait` seconds through anything else (no answer,
    any HTTP status but 200, a reply that is not JSON or not code 0, no hardware yet: the router is restarting).
    Stops early only when another unit answers (UnitMismatch: other hardware, or another routerId). When `url` is
    `like`'s own address, `like` is used (its Host header and tunnel); else a new Router, through `connect_url` (a
    tunnel) with `host_header`."""
    deadline = time.monotonic() + wait
    while True:
        try:
            if like is not None and like.url == url:
                rt = like
            else:
                rt = _new_router(url, timeout)
                rt.connect_url = connect_url or rt.connect_url
                rt.host_header = host_header or rt.host_header
            info = rt.public("xqsystem/init_info")
            if hardware and not client.unit_of(info)["hardware"]:
                raise NotReady("xqsystem/init_info: no hardware in the reply yet")
        except RouterError as e:
            if time.monotonic() >= deadline:
                raise e
            time.sleep(C.POLL)
            continue
        why = _other_unit(url, info, hardware, router_id)
        if why:
            raise UnitMismatch(why)
        return rt, info


# --- WAN static, LAN ------------------------------------------------------------------------------------------------

def wan_static(r: Router, args) -> tuple:
    iface = _iface(args.ip_mask, "IP/MASK")
    gw = _ip(args.gateway, "GATEWAY")
    dns = [_ip(x, "DNS") for x in args.dns]
    if len(dns) > 2:
        raise UsageError("at most two DNS servers")
    if iface.network.prefixlen > 30 or iface.ip in (iface.network.network_address, iface.network.broadcast_address):
        raise UsageError("%s is not a usable host address with that mask" % iface.ip)
    if gw not in iface.network or gw == iface.ip:
        raise UsageError("the gateway %s must be another address inside %s" % (gw, iface.network))
    form = {"wanType": "static", "staticIp": str(iface.ip), "staticMask": str(iface.netmask),
            "staticGateway": str(gw), "dns1": str(dns[0]), "dns2": str(dns[1]) if len(dns) > 1 else ""}
    before = C._wan_pppoe_status(r)
    plan = {"unit": C._target(r),
            "summary": "set the WAN to a static address %s (gateway %s, DNS %s)" % (
                iface, gw, ", ".join(str(x) for x in dns)),
            "requests": ["POST xqnetwork/set_wan " + " ".join("%s=%s" % kv for kv in form.items())],
            "note": "WARNING: changing the WAN reconnects the router: the internet drops, and the session may end. "
                    "A wrong gateway or mask means no internet until it is fixed on the router. Currently: %s %s. "
                    "The call is %s." % (before["type"] or "?", ", ".join(x["ip"] for x in before["ipv4"]) or
                                         "no address", ADMIN_PAGES % "web/setting/wan, form #static")}

    def apply():
        try:
            r.call("xqnetwork/set_wan", form=form)
        except Unreachable:
            return {"answered": False}  # the connection restarts; the check below tells
        return {"answered": True}

    def read():
        now = C._wan_pppoe_status(r)
        ok = any(x["ip"] == str(iface.ip) for x in now["ipv4"]) and now["gateway"] == str(gw)
        return ok, ("the router reports %s via %s" % (", ".join(x["ip"] for x in now["ipv4"]), now["gateway"])
                    if ok else "the router reports %s via %s, not %s via %s" % (
                        ", ".join(x["ip"] for x in now["ipv4"]) or "no address", now["gateway"] or "-", iface.ip, gw))
    return C._write(args, plan, apply, lambda: C._settled(read, True, hint="check with `xiaomi-router wan`"))


def _ps_settled(r: Router, check, wait: float) -> tuple:
    """After PS_SETTLE seconds, poll misystem/get_ps_service and get_ps_map until `check(ps, ports)` -> (ok, detail)
    says ok, for up to `wait` seconds: set_ps_service restarts the router's network, so any failed read but a refused
    session means "not yet"."""
    time.sleep(PS_SETTLE)  # the restart starts only after the reply: a read right away can see the old state
    deadline, detail = time.monotonic() + wait, "no answer"
    while True:
        try:
            ok, detail = check(C._ps_wan(r), C._ps_map(r))
            if ok:
                return True, detail
        except AuthRequired:
            raise
        except RouterError as e:  # no answer, HTTP 5xx, not JSON, a code, an odd shape: not yet
            detail = "no usable answer yet (%s)" % e
        if time.monotonic() >= deadline:
            return False, detail
        time.sleep(C.POLL)


def wan_port(r: Router, args) -> tuple:
    """wan port [show | auto | fixed N | all-lan]: the WAN port role (misystem/get_ps_service service=wan,
    get_ps_map); a change is misystem/set_ps_service service=wan mode=1|2|3 [wan_port=N], the router's own
    web/setting/wan call (setLag)."""
    words = list(getattr(args, "setting", None) or [])
    ps, ports = C._ps_wan(r), C._ps_map(r)
    if words in ([], ["show"]):
        lines = C._ps_text(ps, ports)
        if ps["mode"] == 2 and not ps["port"]:
            lines.append("note: " + STATIC_NO_WAN + "; `wan port fixed N` there")
        return lines, {"router": r.url, "wan_port": ps, "ports": ports}, 0
    listed = [p["port"] for p in ports]
    if words == ["auto"]:
        mode, port = 2, None
    elif words == ["all-lan"]:
        mode, port = 3, None
    elif len(words) == 2 and words[0] == "fixed":
        port = C._int(words[1]) if re.fullmatch(r"[0-9]{1,2}", words[1]) else None
        if port not in listed:
            raise UsageError("port %s is not one the router lists (misystem/get_ps_map: %s); nothing sent" % (
                words[1], ", ".join("%s (%s)" % (p["port"], p["label"]) for p in ports) or "none"))
        mode = 1
    else:
        raise UsageError("wan port: show | auto | fixed N | all-lan")
    if ps["mode"] == mode and (mode != 1 or ps["port"] == port):
        return (["the WAN port is already %s; nothing sent" % C._ps_text(ps, None)[0].split(": ", 1)[1]],
                {"router": r.url, "plan": None, "applied": False, "verified": True, "wan_port": ps, "ports": ports}, 0)
    _page_calls(r, "setting/wan", ["misystem/set_ps_service"])
    form = {"service": "wan", "mode": mode}
    if mode == 1:
        form["wan_port"] = port
    label = next((p["label"] for p in ports if p["port"] == port), None)
    before = {p["port"]: p["service"] for p in ports}
    plan = {"unit": C._target(r),
            "summary": "set the WAN port: %s" % {1: "fixed, port %s (%s)" % (port, label), 2: "WAN/LAN auto-sensing",
                                                 3: "all ports LAN (no WAN port)"}[mode],
            "requests": ["POST misystem/set_ps_service " + " ".join("%s=%s" % kv for kv in form.items())],
            "note": "WARNING: the router restarts its network (the page: \"Set successfully, restarting\"): every "
                    "connection through it drops for a while. %s Now: %s. The call is %s." % (
                        {1: "Port %s stops being a LAN port: if this host's connection to the router uses that port, "
                            "this session is cut off and the read-back fails." % label,
                         2: STATIC_NO_WAN + ": use `wan port fixed N` there.",
                         3: "The router then has no WAN port: no internet through it until a WAN port is set "
                            "again."}[mode],
                        " ".join(C._ps_text(ps, ports)), WAN_PORT_SOURCE)}

    def apply():
        try:
            r.call("misystem/set_ps_service", form=form)
        except (Unreachable, NotReady):
            return {"answered": False}  # the network restarts; the read-back tells
        return {"answered": True}

    def check(now, nports):
        got = C._ps_text(now, nports)
        if now["mode"] != mode or (mode == 1 and now["port"] != port):
            return False, "the router reports " + " ".join(got)
        roles = {p["port"]: p["service"] for p in nports}
        if mode == 2:  # the port auto-sensing picks cannot be predicted: the mode decides
            return True, "the router reports " + " ".join(got)
        want = {n: ("WAN" if n == port else "LAN" if svc == "WAN" else svc) for n, svc in before.items()}
        if roles != want:
            return False, "the mode is set, but the port roles are %s, not %s" % (
                ", ".join("%s %s" % kv for kv in sorted(roles.items())),
                ", ".join("%s %s" % kv for kv in sorted(want.items())))
        return True, "the router reports " + " ".join(got)
    def verify():
        ok, detail = _ps_settled(r, check, PS_WAIT)
        return (True, detail) if ok else (False, "%s; %s" % (detail, PS_RECOVER))
    return C._write(args, plan, apply, verify)


def _lan_dhcp_form(r: Router, start: int, end: int) -> tuple:
    """The DHCP page's call (web/setting/lannetset, firmware 2.0.83): GET xqnetwork/set_lan_dhcp with the page's
    fields, every one but the range as the router reports it now (xqnetwork/lan_dhcp). With a 255.255.255.0 mask the
    page sends the range as host numbers (start, end), which stay valid when the address moves to another /24.
    Returns (query, note)."""
    d = r.call("xqnetwork/lan_dhcp")
    info = d.get("info") if isinstance(d.get("info"), dict) else {}
    lan = info.get("lanIp")[0] if isinstance(info.get("lanIp"), list) and info.get("lanIp") and \
        isinstance(info.get("lanIp")[0], dict) else {}
    if C._str(lan.get("mask")) != "255.255.255.0":
        raise UsageError("--dhcp-start / --dhcp-end: the router's LAN mask is %s; its page sends a range as host "
                         "numbers only with 255.255.255.0. Move the address without them" % (
                             C._str(lan.get("mask")) or "unknown"))
    num, unit = C._int(info.get("leasetimeNum")), C._str(info.get("leasetimeUnit"))
    m = re.fullmatch(r"(\d+)([mh])", C._str(info.get("leasetime")))
    if num is None and m:
        num, unit = int(m.group(1)), m.group(2)
    if num is None or unit not in ("m", "h"):
        raise RouterError("xqnetwork/lan_dhcp: no lease time in the reply; nothing was sent")
    query = {"leasetime": "%dm" % (num * (60 if unit == "h" else 1)), "start": start, "end": end,
             "limit": end - start + 1, "ignore": 0, "dns1": C._str(info.get("dns1")), "dns2": C._str(info.get("dns2")),
             "router": C._str(info.get("router"))}
    return query, " The DHCP server is off now; this turns it on." if C._str(info.get("ignore")) == "1" else ""


def _page_calls(r: Router, page: str, need: list) -> None:
    """Refuse (nothing sent) unless the router's own settings page references every endpoint in `need`: the calls
    were read from that page on firmware 2.0.83, and another firmware's page may use other ones."""
    found = set(C._API_REF.findall(r.page(page)))
    missing = [ep for ep in need if ep not in found]
    if missing:
        raise RouterError("the router's own page web/%s does not use %s (this firmware's page differs from the one "
                          "these calls were read from); nothing was sent" % (page, ", ".join(missing)))


def _move_credentials(old: str, new: str) -> list:
    """After `lan set`: the stored password, session and unit binding of the old address belong to the new one.
    routers/<old>.{password,unit,stok} move (never over an existing file) and the single-router `stok` of the old
    address goes. The default router's admin.password is shared with other tools: it is copied, with its binding
    (admin.unit), and both stay for the old address. Returns what was done."""
    done, old_kc = [], client.load_unit(old).get("keychain")
    legacy = old == client.DEFAULT_ROUTER and not os.path.exists(client.password_path(old)) and \
        os.path.exists(client.password_path())
    moves = [(client.password_path(), client.password_path(new), "copied") if legacy else
             (client.password_path(old), client.password_path(new), "moved"),
             (client.unit_path(old), client.unit_path(new), "moved"),
             (client.stok_path(old), client.stok_path(new), "moved")]
    for src, dst, how in moves:
        if not os.path.exists(src):
            continue
        if os.path.exists(dst):
            done.append("%s not %s: %s exists" % (src, how, dst))
            continue
        with open(src, encoding="utf-8") as f:
            client._write_private(dst, f.read())
        if how == "moved":
            os.remove(src)
        done.append("%s %s to %s" % (src, how, dst))
    if legacy and client.load_unit(None).get("password") and not client.load_unit(new).get("password"):
        client.save_unit(new, "password", client.load_unit(None)["password"])
        done.append("the binding of %s copied to %s" % (client.password_path(), client.unit_path(new)))
    if old_kc is not None and "%s moved to %s" % (client.unit_path(old), client.unit_path(new)) in done:
        client.save_unit(new, "keychain", None)  # the keychain item stays under the old address's account
        client.save_unit(old, "keychain", old_kc)
        done.append("the keychain item's binding stays with %s (its account is that address)" % old)
    if client.drop_session(old):
        done.append("the session of %s removed" % old)
    return done


def _wan_overlap(r: Router, net) -> str:
    """Refuse (UsageError, nothing sent) a new LAN subnet that overlaps the WAN subnet the router reports
    (xqnetwork/pppoe_status: address and mask). Returns the plan's note."""
    try:
        wan = C._wan_pppoe_status(r)
    except RouterError as e:
        if isinstance(e, (Unreachable, AuthRequired)):
            raise
        return " The WAN subnet could not be read (%s): %s is not checked against it." % (e, net)
    nets = []
    for x in wan["ipv4"]:
        with contextlib.suppress(ValueError):
            nets.append(ipaddress.IPv4Interface("%s/%s" % (x["ip"], x["mask"] or "255.255.255.255")).network)
    clash = [w for w in nets if w.overlaps(net)]
    if clash:
        raise UsageError("%s overlaps the WAN subnet %s (the router's WAN address is %s): its LAN and WAN would share "
                         "addresses (Xiaomi firmware then moves the LAN by itself). Choose a subnet outside %s; nothing "
                         "was sent" % (net, clash[0], ", ".join(x["ip"] for x in wan["ipv4"]), clash[0]))
    return (" WAN subnet %s: no overlap with %s." % (", ".join(str(w) for w in nets), net) if nets else
            " The router reports no WAN address now: %s is not checked against the WAN." % net)


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _jump_addresses(via: str):
    """The IPv4 addresses of the --via jump host (`ifconfig`, else `ip -4 addr`, over ssh: read only), loopback left
    out; None when they cannot be read. Replaced in tests."""
    try:
        p = subprocess.run(["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", via,
                            "ifconfig 2>/dev/null || ip -4 addr 2>/dev/null"], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    return [a for a in re.findall(r"\binet (?:addr:)?(\d{1,3}(?:\.\d{1,3}){3})\b", p.stdout or "")
            if not a.startswith("127.")]


ALIAS_DOC = "a temporary alias, docs/RUNBOOK-NEW-UNIT.md"


def _reach_note(r: Router, args, net, ip) -> str:
    """The plan's word on whether this run can reach the new address to check it."""
    via, proxy = getattr(args, "via", None), getattr(args, "proxy_command", None)
    if proxy:
        return (" REACH: the check goes through --proxy-command to %s: the host it connects from must have an address "
                "in %s (%s), else it reaches %s only once its DHCP lease from the router renews, and the check may "
                "time out before." % (ip, net, ALIAS_DOC, ip))
    if via:
        addrs = _jump_addresses(via)
        if addrs is None:
            return (" REACH: the jump host's addresses could not be read: it must have an address in %s to reach %s "
                    "afterwards (%s), else only once its DHCP lease from the router renews, and the check may time out "
                    "before." % (net, ip, ALIAS_DOC))
        inside = [a for a in addrs if ipaddress.IPv4Address(a) in net]
        if inside:
            return " REACH: the jump host has %s in %s: the check can reach %s." % (inside[0], net, ip)
        return (" REACH: the jump host has no address in %s (it has %s): it reaches %s only once its DHCP lease from "
                "the router renews, or with %s; the check may time out before." % (
                    net, ", ".join(addrs) or "none", ip, ALIAS_DOC))
    if _loopback(urllib.parse.urlsplit(r.url).hostname or ""):
        return (" REACH: %s is a loopback address and this run has no --via / --proxy-command (a forward made outside "
                "it): it cannot reach %s afterwards, so the check will fail. Check from a host in %s, or run lan set "
                "with --via." % (r.url, ip, net))
    return (" REACH: this host reaches %s afterwards only with an address in %s: once its DHCP lease from the router "
            "renews, or with %s." % (ip, net, ALIAS_DOC))


def lan_set(r: Router, args) -> tuple:
    iface = _iface(args.cidr, "IP/PREFIX")
    net = iface.network
    if not iface.ip.is_private or not 16 <= net.prefixlen <= 30:
        raise UsageError("the LAN address must be a private address with a /16 to /30 prefix")
    if iface.ip in (net.network_address, net.broadcast_address):
        raise UsageError("%s is not a usable host address in %s" % (iface.ip, net))
    start, end = args.dhcp_start, args.dhcp_end
    if (start is None) != (end is None):
        raise UsageError("--dhcp-start and --dhcp-end go together")
    hosts = net.num_addresses - 2
    if start is not None and not (1 <= start <= end <= hosts):
        raise UsageError("the DHCP range must satisfy 1 <= start <= end <= %d (host numbers in %s)" % (hosts, net))
    if start is not None and net.prefixlen != 24:
        raise UsageError("--dhcp-start / --dhcp-end go with a /24 (the router's page sends the range as host numbers "
                         "only then); set the address alone")
    info = r.unit_info()
    unit = client.unit_of(info)
    new_url = "%s://%s" % (r.url.split("://")[0], iface.ip)
    steps, extra = [], ""
    if start is not None:  # the address moves last, so this step is still reachable
        steps.append(("xqnetwork/set_lan_dhcp", None))
    steps.append(("xqnetwork/set_lan_ip", {"ip": str(iface.ip), "mask": str(iface.netmask)}))
    _page_calls(r, "setting/lannetset", [ep for ep, _ in steps])
    if start is not None:
        query, extra = _lan_dhcp_form(r, start, end)
        steps[0] = ("xqnetwork/set_lan_dhcp", query)
    extra += _wan_overlap(r, net) + _reach_note(r, args, net, iface.ip)
    plan = {"unit": C._target(r),
            "summary": "set the LAN address to %s%s" % (iface, " with DHCP hosts %d-%d" % (start, end)
                                                       if start is not None else ""),
            "requests": ["GET %s %s" % (ep, " ".join("%s=%s" % kv for kv in q.items())) for ep, q in steps],
            "note": "WARNING: this moves the admin address to %s and the router restarts (up to %d s): this session "
                    "and every LAN device's lease end, devices must renew, port forwards and DHCP reservations in the "
                    "old subnet no longer match, and if %s is wrong the router can only be reached again by a factory "
                    "reset.%s The router's own LAN page (web/setting/lannetset) uses these calls: yes. The calls are "
                    "%s." % (iface.ip, LAN_RESTART_WAIT, iface.ip, extra, LAN_PAGE),
            "new_url": new_url}
    out = {}
    forward = client.is_loopback(r.url) and not getattr(args, "via", None) and not getattr(args, "proxy_command", None)
    new_host = str(iface.ip) if r.host_header and not r.host_auto else None  # a given Host header follows the move

    def apply():
        for ep, q in steps[:-1]:
            r.call(ep, query=q)
        try:  # the address moves: sent once, never again, and never a new login for it
            r.call(steps[-1][0], query=steps[-1][1], auto=False)
        except RouterCode:
            raise  # the router said no: nothing changed by this call
        except RouterError as e:  # no answer, the login page, not JSON...: it may have been taken; the check tells
            return {"answered": False, "reply": str(e), "new_url": new_url}
        return {"answered": True, "new_url": new_url}

    def verify():
        tun = None
        try:
            if getattr(args, "via", None) or getattr(args, "proxy_command", None):
                from . import tunnel  # the run's tunnel reaches the old address; open one to the new address
                tun = tunnel.open_tunnel(new_url, args.via, args.proxy_command)
            try:
                rt, now = _settled_url(new_url, r.timeout, unit["hardware"], LAN_RESTART_WAIT,
                                       connect_url=tun.url if tun else None, host_header=new_host,
                                       router_id=unit["routerId"])
            except UnitMismatch as e:
                return False, "%s; not logged in there, nothing sent to it" % e
            except RouterError as e:
                if forward:
                    return False, ("the router did not answer at %s within %d s (%s). This run reached it through a "
                                   "loopback port forward (%s), which still points at the old address: re-point the "
                                   "forward to %s:80 (the host at its far end needs an address in %s: once its "
                                   "DHCP lease from the router renews, or a temporary alias, docs/RUNBOOK-NEW-UNIT.md), "
                                   "then run `xiaomi-router --router %s --host-header %s lan` (the router answers only "
                                   "when the Host header is its LAN address)" % (new_url, LAN_RESTART_WAIT, e, r.url,
                                                                               iface.ip, net, r.url, iface.ip))
                return False, ("the router did not answer at %s within %d s (%s); it may have kept the old address, or "
                               "this run cannot reach %s yet: the jump host (or this host) gets an address there only "
                               "once its DHCP lease from the router renews. Give it a temporary alias in %s and check "
                               "again (docs/RUNBOOK-NEW-UNIT.md)" % (new_url, LAN_RESTART_WAIT, e, net, net))
            out["unit"] = now
            if not unit["routerId"] or client.unit_of(now)["routerId"] != unit["routerId"]:
                return None, ("a unit answers at %s (%s), but its routerId cannot be matched with the one at %s (%s): "
                              "not logged in there, no session sent. Check that it is this unit, then `xiaomi-router "
                              "--router %s login` and `lan`" % (new_url, client.describe_unit(now), r.url,
                                                                unit["routerId"] or "none reported", new_url))
            rt.token = r.token  # the same routerId: the session goes to the unit it was made with
            try:
                lan = _lan_read(rt, auto=False)
            except AuthRequired:
                return None, "the router answers at %s; %snot checked: log in there (`xiaomi-router --router %s " \
                             "login`) and run `lan`" % (new_url, "the DHCP range %d-%d is " % (start, end)
                                                        if start is not None else "its LAN settings are ", new_url)
            if lan["ip"] != str(iface.ip):
                return False, "the router answers at %s but reports the LAN address %s" % (new_url, lan["ip"])
            if start is not None:
                want = (str(net.network_address + start), str(net.network_address + end))
                got = ((lan["dhcp"] or {}).get("start"), (lan["dhcp"] or {}).get("end"))
                if got != want:
                    return False, "the router answers at %s/%d but its DHCP range is %s-%s, not %s-%s" % (
                        lan["ip"], lan["prefix"], got[0], got[1], want[0], want[1])
            return True, "the router answers at %s and reports %s/%d" % (new_url, lan["ip"], lan["prefix"])
        finally:
            if tun:
                tun.close()
    lines, data, rc = C._write(args, plan, apply, verify)
    if forward and "result" in data:  # set_lan_ip went out: the Host header the unit behind this forward wants now
        with contextlib.suppress(OSError):
            client.save_lan(r.url, str(iface.ip), "the address `lan set` sent", unit["routerId"],
                            bool((data["result"] or {}).get("answered")), bool(data.get("verified")))
            r.lan_recorded = True
    if data.get("applied") and data.get("verified") is not False and "unit" in out:
        old_id, new_id = client.unit_of(info)["routerId"], client.unit_of(out["unit"])["routerId"]
        if old_id and old_id == new_id:
            moved = _move_credentials(r.url, new_url)
        else:
            moved = ["stored password and session not moved: the routerId at %s could not be matched with the one at "
                     "%s; move routers/%s.* by hand once you have checked" % (new_url, r.url, client.router_key(r.url))]
        data["credentials"] = moved
        lines += moved
    return lines, data, rc


def _lan_read(r: Router, auto: bool = True) -> dict:
    return C.lan_info(r, auto)


# --- mesh: scan / add / status ---------------------------------------------------------------------------------------

def _plain(d: dict) -> dict:
    return {C._clean(k): C._clean(v) for k, v in d.items() if k != "code" and not isinstance(v, (dict, list))}


def mesh_action(r: Router, args) -> tuple:
    action = args.action
    if action == "scan":
        d = r.call("xqnetwork/scan_mesh_node")
        items = C._items(d, "list", "xqnetwork/scan_mesh_node")
        nodes = [{"mac": C._str(x.get("mac")), **_plain(x)} for x in items]
        lines = ["  ".join("%s=%s" % kv for kv in n.items()) for n in nodes] or ["no unconfigured node found nearby"]
        return lines, {"router": r.url, "candidates": nodes, "source": "xqnetwork/scan_mesh_node (seen live in the "
                                                                       "router UI; reply shape not verified)"}, 0
    if action == "status":
        d = _plain(r.call("xqnetwork/get_addnode_status"))
        return ["%s: %s" % kv for kv in d.items()] or ["no add-node status"], {"router": r.url, "status": d}, 0
    if action == "remove":
        raise UsageError("removing a mesh node is not implemented: no endpoint has been seen. Remove it in the "
                         "router's Mesh page; `endpoints home --grep mesh` shows what that page calls")
    if action != "add":
        raise UsageError("unknown mesh action %r" % action)
    if not args.target:
        raise UsageError("mesh add needs the node's MAC (see `mesh scan`)")
    mac = C._mac(args.target)
    locate = args.locate or ""
    if len(locate) > 64 or any(not c.isprintable() for c in locate):
        raise UsageError("--locate must be at most 64 printable characters")
    before = len(C._topo_nodes(r.public("misystem/topo_graph")))
    form = {"mac": mac, "locate": locate}
    plan = {"unit": C._target(r),
            "summary": "add the mesh node %s to this router" % mac,
            "requests": ["POST xqnetwork/add_mesh_node mac=%s locate=%s" % (mac, locate),
                         "GET xqnetwork/get_addnode_status (until the node shows in the mesh)"],
            "note": "the node must be powered on, in factory state and within range; it reboots and takes up to "
                    "about 2 minutes to join. Endpoints seen live in the router's own UI, never run by this CLI "
                    "before: check the result on the router. A node added while it is wired to the main LAN joins "
                    "as a wired satellite."}

    def apply():
        r.call("xqnetwork/add_mesh_node", form=form)
        return {"status": _plain(r.call("xqnetwork/get_addnode_status"))}

    def verify():
        deadline = time.monotonic() + args.wait
        while True:
            n = len(C._topo_nodes(r.public("misystem/topo_graph")))
            if n > before:
                return True, "the mesh now has %d node(s) (was %d)" % (n, before)
            if time.monotonic() >= deadline:
                return False, "the mesh still has %d node(s) after %d s" % (n, args.wait)
            time.sleep(C.POLL)
    return C._write(args, plan, apply, verify)


# --- init: the first-run wizard ---------------------------------------------------------------------------------------

def init_status(r: Router, args) -> tuple:
    info = r.public("xqsystem/init_info")
    inited = C._int(info.get("inited")) == 1
    mesh = None if info.get("isSupportMesh") is None else C._int(info.get("isSupportMesh")) == 1
    modes = [{"mode": m, "what": w, "available": (not inited) and (m != "mesh-node" or mesh is not False)}
             for m, w in MODES.items()]
    data = {"router": r.url, "state": "initialised" if inited else "factory", "inited": inited,
            "bound": C._int(info.get("bound")), "router_id": client.unit_of(info)["routerId"],
            "hardware": C._str(info.get("hardware")),
            "model": C._str(info.get("displayName") or info.get("model")), "firmware": C._str(info.get("romversion")),
            "country": C._str(info.get("countrycode")), "language": C._str(info.get("language")),
            "login_hash": "sha256" if str(info.get("newEncryptMode")) == "1" else "sha1", "mesh_supported": mesh,
            "wizard_modes": modes, "init_pages": list(INIT_PAGES)}
    lines = ["state:    %s (inited=%s, bound=%s)" % (data["state"], info.get("inited"), info.get("bound")),
             "device:   %s (%s), firmware %s, country %s" % (data["model"], data["hardware"], data["firmware"],
                                                            data["country"]),
             "routerId: %s (`--expect-router-id` takes it)" % (C._str(data["router_id"]) or "not reported"),
             "mesh:     %s" % {True: "supported", False: "not supported", None: "not reported"}[mesh]]
    if inited:
        lines.append("the router is already set up; the wizard modes need a factory-reset unit")
    else:
        lines.append("the wizard offers:")
        lines += ["  init %-15s %s" % (m["mode"], m["what"]) for m in modes if m["available"]]
        lines.append("init pages (no login on a factory unit): `xiaomi-router endpoints --init [PAGE]`")
    return lines, data, 0


def _classes(pw: str) -> int:
    """How many of lower case, upper case, digits and symbols `pw` uses (init.js `routerpwdVlaueCheck`; its symbols
    are U+0020-002F, 003A-0040, 005B-0060, 007B-007E)."""
    return sum((any("a" <= c <= "z" for c in pw), any("A" <= c <= "Z" for c in pw), any("0" <= c <= "9" for c in pw),
                any(" " <= c <= "/" or ":" <= c <= "@" or "[" <= c <= "`" or "{" <= c <= "~" for c in pw)))


def _plain_ascii(pw: str) -> bool:
    """Printable ASCII without whitespace."""
    return all("!" <= c <= "~" for c in pw)


def check_admin_password(pw: str) -> None:
    """The wizard's admin password rules, the stricter of its two pages: the new-password page (chunk 22, shown when
    misystem/feature_info reports newRouterPwd 1): 10-63 characters, at least 3 of lower case, upper case, digits,
    symbols (`routerpwdVlaueCheck`), whitespace removed; the Wi-Fi page's admin field (chunk 4): 8-63 ASCII."""
    if not 10 <= len(pw) <= 63 or not _plain_ascii(pw):
        raise UsageError("the admin password must be 10-63 printable ASCII characters without spaces (the router's "
                         "own rule)")
    if _classes(pw) < 3:
        raise UsageError("the admin password must use at least 3 of: lower case, upper case, digits, symbols "
                         "(the router's own rule)")


def check_wifi_password(pw: str, complex_rule: bool, what: str) -> None:
    """The wizard's Wi-Fi password rules (chunk 4, WifiInput): 8-63 ASCII characters; when init_info `wifi_complexPwd`
    is 1 also at least 10 characters, 3 of lower case, upper case, digits, symbols, and no whitespace. This CLI
    refuses whitespace in every case."""
    if not 8 <= len(pw) <= 63 or not _plain_ascii(pw):
        raise UsageError("%s must be 8-63 printable ASCII characters without spaces (the router's own rule)" % what)
    if complex_rule and (len(pw) < 10 or _classes(pw) < 3):
        raise UsageError("%s: this unit asks for a complex Wi-Fi password (init_info complexPwd / wifi_complexPwd 1): "
                         "at least 10 characters using 3 of lower case, upper case, digits, symbols" % what)


def _ssid_len(name: str) -> int:
    """A Wi-Fi name's length as the wizard counts it (init.js `checklength`): UTF-16 units plus UTF-8 continuation
    bytes, i.e. the UTF-8 bytes for anything outside the astral planes."""
    return len(name.encode("utf-16-le")) // 2 + sum(1 for b in name.encode("utf-8") if 0x80 <= b <= 0xBF)


def check_ssid(name: str, what: str) -> None:
    """The wizard's Wi-Fi name rules (chunk 4): required, not only spaces, one line, at most 28 (`checklength`)."""
    if not name or not name.strip() or any(not c.isprintable() for c in name) or _ssid_len(name) > 28:
        raise UsageError("%s must be 1-28 bytes of printable characters, not only spaces (the router's own rule)"
                         % what)


def _wifi_inputs(args, info: dict) -> tuple:
    """(ssid, password, ssid5g, password5g, merged) from the options; passwords from files."""
    if not args.ssid:
        raise UsageError("--ssid is required")
    check_ssid(args.ssid, "--ssid")
    if not args.wifi_password_file:
        raise UsageError("--wifi-password-file is required")
    # the wizard reads init_info wifi_complexPwd (chunk 14); RN06 2.0.61 reports complexPwd: either one turns it on
    complex_rule = C._int(info.get("wifi_complexPwd")) == 1 or C._int(info.get("complexPwd")) == 1
    pw = secret_file(args.wifi_password_file, "the Wi-Fi password file", 8, 63)
    check_wifi_password(pw, complex_rule, "the Wi-Fi password")
    if args.merge_bands is not False:
        return args.ssid, pw, None, None, True
    ssid5 = args.ssid_5g or args.ssid + "_5G"
    check_ssid(ssid5, "the 5 GHz Wi-Fi name (--ssid-5g)")
    pw5 = secret_file(args.wifi_password_5g_file, "the 5 GHz Wi-Fi password file", 8, 63) \
        if args.wifi_password_5g_file else pw
    check_wifi_password(pw5, complex_rule, "the 5 GHz Wi-Fi password")
    return args.ssid, pw, ssid5, pw5, False


def _admin_password(args, wifi_pw) -> str:
    if args.admin_password_same_as_wifi:
        if wifi_pw is None:
            raise UsageError("--admin-password-same-as-wifi needs --wifi-password-file")
        pw = wifi_pw
    elif args.admin_password_file:
        pw = secret_file(args.admin_password_file, "the admin password file", 1, 64)
    else:
        raise UsageError("the admin password is required: --admin-password-file FILE (or "
                         "--admin-password-same-as-wifi)")
    check_admin_password(pw)
    return pw


_WIZARD_SCRIPT = re.compile(r"static/js/init\.[0-9A-Za-z]{4,64}\.js")
_ENCRYPT = re.compile(r"""Encrypt\s*:\s*\{\s*key\s*:\s*["']([0-9a-fA-F]{32})["']\s*,\s*iv\s*:\s*["']([0-9a-fA-F]{32})["']""")


def _wizard_script_keys(r: Router) -> tuple:
    """(key, iv, where) from the unit's own wizard script: a factory unit serves the wizard's page (no key, iv or
    deviceId in it) at /cgi-bin/luci/web (else /init.html); the init.<hash>.js it loads holds `Encrypt:{key, iv}`.
    Fetched as data (size-capped, never run). RouterError (nothing was sent) when it is not there."""
    for page in ("/cgi-bin/luci/web", "/init.html"):
        try:
            html = r.public_file(page).decode("utf-8", "replace")
        except RouterError as e:
            if isinstance(e, Unreachable):
                raise
            continue
        scripts = list(dict.fromkeys(p for p in C._SCRIPT.findall(html) if _WIZARD_SCRIPT.fullmatch(p)))
        if len(scripts) != 1:
            continue
        body = r.public_file("/" + scripts[0]).decode("utf-8", "replace")
        found = set(_ENCRYPT.findall(body))
        if len(found) != 1:
            raise RouterError("/%s (the wizard script the unit's page loads) has %s `Encrypt:{key, iv}`: this firmware's "
                              "wizard differs from the one this CLI follows; nothing was sent" % (
                                  scripts[0], "no" if not found else "more than one"))
        key, iv = found.pop()
        return key, iv, "/%s (Encrypt), the script the unit's own wizard page loads" % scripts[0]
    raise RouterError("the unit's page (/cgi-bin/luci/web, /init.html) loads no wizard script static/js/init.<hash>.js; "
                      "nothing was sent")


def _login_keys(r: Router, info: dict) -> tuple:
    """(key, iv, sha256, where) read before anything is sent. A factory unit (inited 0): key and iv from its own
    wizard script, the hash from init_info newEncryptMode (1: sha256, else sha1, as `Encrypt.oldPwd`). A set-up unit:
    from the login page. Either way they must be the wizard's own constants (init.js `Encrypt`): refuse when not."""
    mode_flag = info.get("newEncryptMode")
    if str(info.get("inited")) == "0":
        key, iv, where = _wizard_script_keys(r)
        sha256 = str(mode_flag) == "1"
    else:
        html = r.login_page()
        key, _, page_sha = client.parse_login_page(html)
        iv = client.parse_login_iv(html)
        if not key or not iv:
            raise RouterError("the login page has no key / iv; nothing was sent")
        where = "the login page (/cgi-bin/luci/web)"
        sha256 = str(mode_flag) == "1" if mode_flag is not None else page_sha
    if key.lower() != WIZARD_KEY or iv.lower() != WIZARD_IV:
        raise RouterError("the key / iv in %s are not the wizard's own (init.js Encrypt: key %s..., iv %s...): this "
                          "unit's wizard may hash and encrypt differently from the one this CLI follows; nothing was "
                          "sent" % (where, WIZARD_KEY[:8], WIZARD_IV[:8]))
    return key.lower(), iv.lower(), sha256, where


def _wizard_step(args, mode: str, keys: tuple, info: dict) -> tuple:
    """The wizard's final call (`common.setWifi` in init.js, firmware 2.0.61): misystem/set_router_normal (router) or
    set_router_lanap_init (wired-ap, plus initialize=1), with every field it sends: Wi-Fi, router name, `update` as the
    page's checkbox sends it (true / false), `bw160` ("1" unless xqnetwork/check_wan_type reports support160Mhz 0, or
    --no-bw160: 0; set when sent), and the admin password as nonce / oldPwd ("admin", the factory password) / newPwd /
    newPwd256 (AES-CBC) / routerPwd. The nonce and oldPwd are made when sent (after the login's nonce).
    wireless-relay's set_router_wifiap_init gets the same form, UNVERIFIED (its page was not read). Also returns the
    admin password."""
    ssid, pw, ssid5, pw5, merged = _wifi_inputs(args, info)
    if args.router_name is not None:
        check_ssid(args.router_name, "--router-name")
    admin = _admin_password(args, pw)
    key, iv, sha256, _ = keys
    form = {"locale": "Home", "name": args.router_name or ssid, "encryption": "mixed-psk", "txpwr": 1,
            "update": "true" if args.auto_upgrade else "false", "bw160": 0 if args.no_bw160 else "1",
            "bsd": 1 if merged else 0, "ssid": ssid, "password": pw}
    secrets = {"password": "from %s" % args.wifi_password_file}
    if not merged:
        form.update(ssid5g=ssid5, password5g=pw5)
        secrets["password5g"] = "from %s" % (args.wifi_password_5g_file or args.wifi_password_file)
    form.update(nonce="", oldPwd="", newPwd=crypt.new_pwd("admin", admin, key, iv, False),
                newPwd256=crypt.new_pwd("admin", admin, key, iv, True), routerPwd=admin)
    secrets.update(nonce="made when sent", oldPwd="hash of the factory password", newPwd="encrypted new admin password",
                   newPwd256="encrypted new admin password", routerPwd="the admin password")
    ep = {"router": "misystem/set_router_normal", "wired-ap": "misystem/set_router_lanap_init",
          "wireless-relay": "misystem/set_router_wifiap_init"}[mode]
    if mode == "wired-ap":
        form["initialize"] = 1
    later = {} if args.no_bw160 else {"bw160": "1 unless check_wan_type reports 160 MHz unsupported: then 0"}
    return {"ep": ep, "form": form, "secrets": secrets, "later": later, "wizard": True,
            "unverified": mode == "wireless-relay"}, admin


def _wan_step(args) -> dict:
    """The WAN page's call, xqnetwork/set_wan_new: static (chunk 4, module Nc/T: the page's `form`), PPPoE (chunk 2,
    DbKA: onSubmitOptAcc) or DHCP (chunk 3, r9pp: setDHCPMode)."""
    w = args.wan or ["dhcp"]
    kind = w[0]
    if kind == "dhcp" and len(w) == 1:
        return {"ep": "xqnetwork/set_wan_new", "form": {"wanType": "dhcp", "autoset": 0}}
    if kind == "static" and len(w) == 2:
        iface = _iface(w[1], "--wan static IP/PREFIX")
        gw = _ip(args.gateway or "", "--gateway")
        dns = [_ip(x, "--dns") for x in (args.dns or "").split(",") if x]
        if not dns or len(dns) > 2:
            raise UsageError("--dns needs one or two addresses (A[,B])")
        if iface.network.prefixlen > 30 or iface.ip in (iface.network.network_address,
                                                        iface.network.broadcast_address):
            raise UsageError("%s is not a usable host address with that mask" % iface.ip)
        if gw not in iface.network or gw == iface.ip:
            raise UsageError("--gateway must be another address inside %s" % iface.network)
        return {"ep": "xqnetwork/set_wan_new", "form": {
            "wanType": "static", "staticIp": str(iface.ip), "staticMask": str(iface.netmask), "staticGateway": str(gw),
            "dns1": str(dns[0]), "dns2": str(dns[1]) if len(dns) > 1 else ""}}
    if kind == "pppoe" and len(w) == 1:
        if not args.pppoe_user or not args.pppoe_password_file:
            raise UsageError("--wan pppoe needs --pppoe-user and --pppoe-password-file")
        if any(not c.isprintable() for c in args.pppoe_user) or len(args.pppoe_user) > 128:
            raise UsageError("--pppoe-user must be printable, at most 128 characters")
        pp = secret_file(args.pppoe_password_file, "the PPPoE password file", 1, 128)
        return {"ep": "xqnetwork/set_wan_new", "form": {"wanType": "pppoe", "pppoeName": args.pppoe_user,
                                                        "pppoePwd": pp},
                "secrets": {"pppoePwd": "from %s" % args.pppoe_password_file}, "wait_pppoe": not args.no_wait_pppoe}
    raise UsageError("--wan is dhcp, `static IP/PREFIX` (with --gateway and --dns) or pppoe")


def _wan_port_check(r: Router, port: int, warnings: list) -> None:
    """init --wan-port: before set_ps_service, the port must be one misystem/get_ps_map lists (read with the wizard
    token; a factory unit answers no reads before its factory login). A read that fails is a warning, not a stop."""
    try:
        reply = r.call("misystem/get_ps_map", auto=False, timeout=WIZARD_TIMEOUT)
        listed = [C._int(x.get("port")) for x in C._items(reply, "ports", "misystem/get_ps_map")]
    except RouterError as e:
        if isinstance(e, Unreachable):
            raise
        warnings.append("--wan-port %d not checked: %s" % (port, e))
        return
    if port not in listed:
        raise RouterError("--wan-port %d: the unit lists the ports %s (misystem/get_ps_map); set_ps_service was not "
                          "sent" % (port, ", ".join(str(x) for x in listed) or "none"))


def _wan_port_now(r: Router):
    """(mode, wan_port) from misystem/get_ps_service service=wan with the wizard token, or None when it cannot be
    read."""
    w = C._obj(r.call("misystem/get_ps_service", query={"service": "wan"}, auto=False, timeout=WIZARD_TIMEOUT),
               "wan", "misystem/get_ps_service")
    return C._int(w.get("mode")), C._int(w.get("wan_port"))


def _wan_port_wait(r: Router, port: int) -> None:
    """After set_ps_service service=wan: the unit restarts its network. After PS_SETTLE seconds, wait up to
    PS_INIT_WAIT until misystem/get_ps_service reports mode 1 and this port (any failed read but a refused token means
    "not yet"), so the WAN step does not go out into the restart."""
    time.sleep(PS_SETTLE)
    deadline, last = time.monotonic() + PS_INIT_WAIT, "no answer"
    while True:
        try:
            now = _wan_port_now(r)
            if now == (1, port):
                return
            last = "mode %s, wan_port %s" % now
        except AuthRequired:
            raise
        except RouterError as e:
            last = str(e)
        if time.monotonic() >= deadline:
            raise RouterError("the unit did not report WAN port %d within %d s after set_ps_service (last: %s); the WAN "
                              "step was not sent. %s; `--resume` then waits again without sending it twice" % (
                                  port, PS_INIT_WAIT, last, PS_RECOVER.replace("`xiaomi-router wan port`",
                                                                               "`init ... --resume`")))
        time.sleep(C.POLL)


def _init_wan_port(r: Router, st: dict, key: str, record: dict, progress, done: list, warnings: list) -> None:
    """init --wan-port: check the port, skip the call when the unit already reports it, send it once (a reply cut by
    the restart counts as sent), record that at once (`<key> sent`: a --resume goes straight to the wait), then wait
    for the restart."""
    port = st["form"]["wan_port"]
    sent = key + " sent"
    if sent not in (record.get("done") or []):
        _wan_port_check(r, port, warnings)
        try:
            already = _wan_port_now(r) == (1, port)
        except AuthRequired:
            raise
        except RouterError as e:
            if isinstance(e, Unreachable):
                raise
            already = False  # not readable: send it
        if already:
            done.append("misystem/get_ps_service")
            progress(key)
            return
        body = urllib.parse.urlencode(st["form"], quote_via=urllib.parse.quote)
        try:
            r.call(st["ep"], form=body, auto=False, timeout=WIZARD_TIMEOUT)
        except (Unreachable, NotReady):
            pass  # sent; the restart cut the reply: the wait tells
        done.append(st["ep"])
        progress(sent)
    _wan_port_wait(r, port)
    done.append("misystem/get_ps_service")
    progress(key)


def _wait_pppoe(r: Router, auto: bool) -> None:
    """As the PPPoE page does after set_wan_new (chunk 2, DbKA.checkPppoeStatus): misystem/pppoe_status every second
    while `status` is 0, 1 or 4; 2 is connected, 3 an error with `errcode` (691, 678)."""
    deadline = time.monotonic() + PPPOE_WAIT
    left = "the WAN is now set to PPPoE, but the wizard's final call was not sent"
    while True:
        d = r.call("misystem/pppoe_status", auto=auto, timeout=WIZARD_TIMEOUT)
        status = C._int(d.get("status"))
        if status == 2:
            return
        if status == 3:
            code, msg = C._str(d.get("errcode")), C._str(d.get("msg"))[:200]
            raise RouterError("PPPoE did not connect: %s; %s. Fix the account or the modem first" % (
                PPPOE_ERRORS.get(code) or "error %s%s" % (code or "?", " (%s)" % msg if msg else ""), left))
        if status not in (0, 1, 4):
            raise RouterError("misystem/pppoe_status answered status %s, which the wizard does not expect; %s" % (
                C._str(d.get("status")) or "?", left))
        if time.monotonic() >= deadline:
            raise RouterError("PPPoE did not connect within %d s (status %d); %s. Check the account and the modem "
                              "first" % (PPPOE_WAIT, status, left))
        time.sleep(PPPOE_POLL)


STOPPED = ("init stopped before its final call: the unit stays in factory state with the factory password, but it "
           "had its factory login. `init ... --resume` goes on from where it stopped with the wizard token this run "
           "kept (no new factory login); a new `init` without it refuses unless you pass --init-was-interrupted")
FINAL_REFUSED = ("refused (code %s), nothing changed, the admin password is still the factory one; the factory login "
                 "for this unit is used up: a factory reset, or an owner-approved `--init-was-interrupted`")
TIMEOUT_NOTE = ("A run usually ends within minutes, but every call may wait up to %d s (the final call %d s), then up "
                "to %d s for the restart: give it a timeout of at least 600 s, run it in the background, and never "
                "stop it after the final call.")


def _state_dir() -> str:
    """Per-user state that does not depend on XIAOMI_ROUTER_CONFIG_DIR: another config dir must not forget that a
    unit had its factory login."""
    return os.path.join(os.path.expanduser("~"), ".local", "state", "xiaomi-router")


def _markers_dir() -> str:
    """One record per unit whose factory login `init` sent (named by its routerId, else its hardware), with the wizard
    token next to it while the unit is in factory state, and init.lock (held for a whole run)."""
    return os.path.join(_state_dir(), "init-started")


def _legacy_markers_dirs() -> list:
    """Where 0.4.1 wrote the records (init-started in the config dir): still read, never written."""
    dirs = []
    for d in (os.path.join(client.config_dir(), "init-started"),
              os.path.join(os.path.expanduser("~/.config/xiaomi-router"), "init-started")):
        if d != _markers_dir() and d not in dirs:
            dirs.append(d)
    return dirs


def _marker_name(unit: dict) -> str:
    return re.sub(r"[^A-Za-z0-9.-]", "_", unit["routerId"] or "hardware-%s" % (unit["hardware"] or "unknown")) + ".json"


def _token_path(marker: str) -> str:
    return marker[:-len(".json")] + ".token"


def _same_unit(rec: dict, unit: dict) -> bool:
    """A record is this unit's when the routerIds match; without one on either side, when the hardware matches;
    without either (or an unreadable record): yes (fail closed)."""
    if rec.get("routerId") and unit["routerId"]:
        return rec["routerId"] == unit["routerId"]
    if rec.get("hardware") and unit["hardware"]:
        return rec["hardware"] == unit["hardware"]
    return True


def _marker_find(unit: dict) -> tuple:
    """(path, record) of this unit's record, whatever address it was reached at, from the state dir and the 0.4.1
    places; else (None, None). Of several, the one furthest on (final / unreadable, then final-refused, then
    login)."""
    best, rank = (None, None), -1
    for d in [_markers_dir()] + _legacy_markers_dirs():
        try:
            names = sorted(os.listdir(d))
        except FileNotFoundError:
            continue
        except OSError as e:
            raise RouterError("%s cannot be read (%s); nothing was sent" % (d, e.strerror))
        for name in names:
            if not name.endswith(".json"):
                continue
            path = os.path.join(d, name)
            try:
                with open(path, encoding="utf-8") as f:
                    rec = json.load(f)
            except (OSError, ValueError):
                rec = None
            rec = rec if isinstance(rec, dict) else {"stage": "unreadable"}
            if not _same_unit(rec, unit):
                continue
            n = {"login": 0, "final-refused": 1}.get(rec.get("stage"), 2)
            if n > rank:
                best, rank = (path, rec), n
    return best


@contextlib.contextmanager
def _init_lock():
    """An exclusive lock (flock on init-started/init.lock) for a whole `init` run: a second run refuses at once, so
    two overlapping runs cannot both send a factory login."""
    if client.fcntl is None:
        yield
        return
    d = _markers_dir()
    os.makedirs(d, mode=0o700, exist_ok=True)
    for x in (_state_dir(), d):
        os.chmod(x, 0o700)
    path = os.path.join(d, "init.lock")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        try:
            client.fcntl.flock(fd, client.fcntl.LOCK_EX | client.fcntl.LOCK_NB)
        except OSError:
            raise RouterError("another `init` is running on this machine (it holds %s): one run at a time, so no "
                              "two runs send a factory login. Nothing was sent; wait for it to end" % path)
        yield
    finally:
        os.close(fd)


def _marker_check(unit: dict, args) -> tuple:
    """Refuse a second factory login on one unit. Returns (path, record) of the earlier record that
    --init-was-interrupted or --resume goes on from, else (None, None)."""
    path, rec = _marker_find(unit)
    resume = getattr(args, "resume", False)
    if path is None:
        if resume:
            raise UsageError("--resume: no earlier init of this unit is recorded (%s); nothing to resume, nothing was "
                             "sent" % _markers_dir())
        return None, None
    stage = rec.get("stage")
    if stage == "login":
        if resume or args.init_was_interrupted:
            return path, rec
        raise RouterError("an earlier init sent this unit's factory login (%s; recorded in %s) and stopped before its "
                          "final call. The factory login is sent once per unit: `--resume` goes on from where it "
                          "stopped with that run's wizard token (no new factory login); only when you know that run "
                          "stopped and its token is gone (the unit still shows the setup wizard), pass "
                          "--init-was-interrupted to send the factory login again. After a factory reset of the unit, "
                          "delete %s (and %s) first. Nothing was sent" % (
                              C._str(rec.get("login_sent")) or "time unknown", path, path, _token_path(path)))
    if stage == "final-refused":
        if args.init_was_interrupted and not resume:
            return path, rec
        raise RouterError("init's final call to this unit was %s (%s; recorded in %s). After a factory reset of the "
                          "unit, delete %s (and %s) first. Nothing was sent" % (
                              FINAL_REFUSED % (C._str(rec.get("code")) or "?"),
                              C._str(rec.get("final_refused")) or "time unknown", path, path, _token_path(path)))
    raise RouterError("init's final call was already sent to this unit (%s; recorded in %s): %s. If the unit was "
                      "factory-reset since (the setup wizard shows again), delete that file (and its .token) first" % (
                          C._str(rec.get("final_sent")) or "time unknown", path,
                          _final_advice(C._str(rec.get("router")) or "URL", rec.get("password_saved") is True)))


def _wait_past(second: int) -> None:
    """The router takes a nonce only when its time field is later than the last one it saw (the login's)."""
    while int(client.CLOCK()) <= second:
        time.sleep(NONCE_POLL)


def _country_codes(r: Router, language: str) -> tuple:
    """({CODE: code as listed}, note) from xqsystem/country_code, the read the wizard's country page makes (chunk 13: POST
    `language`, no token; reply `list` of {code, name}); (None, note) when it cannot be read."""
    try:
        d = r.public("xqsystem/country_code", form=urllib.parse.urlencode({"language": language},
                                                                          quote_via=urllib.parse.quote))
    except RouterError as e:
        if isinstance(e, Unreachable):
            raise
        return None, "its country list (xqsystem/country_code) could not be read (%s): the country is not checked " \
                     "against it" % e
    lst = d.get("list")
    codes = {C._str(x.get("code")).upper(): C._str(x.get("code")) for x in lst
             if isinstance(x, dict) and C._str(x.get("code"))} if isinstance(lst, list) else {}
    return (codes, "") if codes else (None, "xqsystem/country_code listed no codes: the country is not checked")


def _password_files(url: str) -> list:
    """The stored passwords a new routers/<host>.password would replace or shadow."""
    files = [client.password_path(url)] + ([client.password_path()] if url == client.DEFAULT_ROUTER else [])
    found = [f for f in files if os.path.exists(f)]
    kc = client.keychain.backend
    if not client.keychain_ignored() and kc.available() and kc.exists(client.router_account(url)):
        found.append("the keychain item (service %s, account %s)" % (client.keychain.SERVICE,
                                                                     client.router_account(url)))
    return found


def _moved_lan(url: str, ip) -> str | None:
    """The admin URL after the final call when its reply's LAN `ip` differs from the address this run reached (the
    unit moves its LAN when its WAN got an address in the same subnet). None when it is the same, or this run's
    address is a loopback forward (nothing to compare)."""
    host = urllib.parse.urlsplit(url).hostname or ""
    try:
        new, old = ipaddress.IPv4Address(C._str(ip)), ipaddress.IPv4Address(host)
    except ValueError:
        return None
    return None if old.is_loopback or new == old else "%s://%s" % (url.split("://")[0], new)


def _record_lan(r: Router, ip, router_id: str | None) -> None:
    """Through a loopback port forward, keep the LAN address the final reply names: the set-up unit wants it as the
    Host header (client.Router._http names it)."""
    if not client.is_loopback(r.url) or r.connect_url:
        return
    try:
        lan = ipaddress.IPv4Address(C._str(ip))
    except ValueError:
        return
    if lan.is_private and not lan.is_loopback:
        with contextlib.suppress(OSError):  # best effort: after the final call nothing may stop the run
            client.save_lan(r.url, str(lan), "the LAN address in `init`'s final reply", router_id, True, False)
            r.lan_recorded = True


def _move_password(old: str, new: str) -> str:
    """The password `init --save-password` stored for `old`, with its binding, moved to `new` (never over a file)."""
    src, dst = client.password_path(old), client.password_path(new)
    if os.path.exists(dst):
        return "the admin password stays in %s: %s exists" % (src, dst)
    with open(src, encoding="utf-8") as f:
        client._write_private(dst, f.read())
    client.save_unit(new, "password", client.load_unit(old).get("password"))
    os.remove(src)
    client.save_unit(old, "password", None)
    return "the admin password moved from %s to %s" % (src, dst)


def _sigterm(signum, frame):
    raise KeyboardInterrupt("SIGTERM")


def init_run(r: Router, args) -> tuple:
    mode = args.init_mode
    info = r.public("xqsystem/init_info")
    r.info = info
    inited = C._int(info.get("inited")) == 1
    if args.force_reinit and mode != "mesh-node":
        raise UsageError("--force-reinit is refused for %s: the wizard's final call encrypts the new admin password "
                         "with the factory password `admin` as the old one, which is wrong on a set-up router. "
                         "Factory-reset the unit and run `init` on it; nothing was sent" % mode)
    if inited and mode == "mesh-node" and args.force_reinit:
        raise RouterError("mesh-node needs a factory-reset unit, even with --force-reinit; nothing sent")
    if inited:
        raise RouterError("this router is already initialised (inited=1); nothing sent. `init` is for a unit in "
                          "factory state; for a configured router use the specific commands (wan, lan, wifi...)")
    if mode == "mesh-node":
        return _init_mesh_node(r, args, info)
    if getattr(args, "resume", False) and args.init_was_interrupted:
        raise UsageError("--resume goes on with the earlier run's wizard token; --init-was-interrupted sends a new "
                         "factory login: one or the other")
    r.no_auto = r.no_stored = True  # only the wizard's own token, in memory: never a stored session or password
    with _init_lock():
        return _init_wizard(r, args, mode, info)


def _init_wizard(r: Router, args, mode: str, info: dict) -> tuple:
    unit = client.unit_of(info)
    resume = bool(getattr(args, "resume", False))
    old_marker, old_rec = _marker_check(unit, args)
    token = None
    if resume:
        if not unit["routerId"] or old_rec.get("routerId") != unit["routerId"]:
            raise RouterError("--resume: the unit's routerId (%s) cannot be matched with the record %s (%s): its "
                              "wizard token is not sent. Nothing was sent" % (
                                  unit["routerId"] or "none reported", old_marker,
                                  C._str(old_rec.get("routerId")) or "none"))
        token = client._read_token(_token_path(old_marker))
        if not token:
            raise RouterError("--resume: the wizard token of the earlier run is not kept (%s): the factory login for "
                              "this unit is used up: a factory reset (then delete %s), or an owner-approved "
                              "`--init-was-interrupted`. Nothing was sent" % (_token_path(old_marker), old_marker))
    if args.no_mesh_autojoin:
        raise UsageError("--no-mesh-autojoin: no endpoint for this has been seen on any firmware; find the "
                         "wizard's own call with `endpoints --init --grep mesh` on the factory unit first")
    if args.lan:
        raise UsageError("--lan: the wizard's own form has no LAN address field (read from its init.js), so the "
                         "address cannot be set in the same call. Run `init router ...` first, then `lan set %s` "
                         "right after (it needs a login: `xiaomi-router --router URL login`)" % args.lan)
    country = (args.country or C._str(info.get("countrycode"))).upper()
    language = args.language or "en"
    if not re.fullmatch(r"[A-Z]{2}", country):
        raise UsageError("--country CODE (two letters, e.g. TW) is needed: the router reports %r" % country)
    if not re.fullmatch(r"[a-z]{2}(_[a-z]{2})?", language):
        raise UsageError("--language must look like en or zh_tw")
    existing = _password_files(r.url)
    if args.save_password and existing and not args.replace_password_file:
        raise UsageError("--save-password would replace or shadow the stored password for %s (%s): another unit "
                         "may use this address. Pass --replace-password-file to allow it; nothing was sent" % (
                             r.url, ", ".join(existing)))
    steps = [{"ep": "xqsystem/login", "method": "GET", "login": True,
              "form": {"username": "admin", "logtype": 2, "nonce": "", "password": "", "init": 1, "privacy": 1},
              "secrets": {"nonce": "made when sent", "password": "hash of the factory password admin"}},
             {"ep": "misystem/set_location", "form": {"location": country}},
             {"ep": "misystem/set_language", "form": {"language": language}},
             {"ep": "xqnetwork/check_wan_type", "method": "GET", "form": {}, "read": True,
              "why": "read only: its support160Mhz decides bw160"}]
    if mode == "router":
        steps.append({"ep": "misystem/set_ps_service", "form": {"service": "wantag", "interface": "wan", "vid": 0,
                                                                "opt": "clean", "priority": 0, "profile": 0}})
        if args.wan_port is not None:
            if not 1 <= args.wan_port <= 16:
                raise UsageError("--wan-port N: a port number as the unit labels its ports (1-16)")
            steps.append({"ep": "misystem/set_ps_service", "key": "misystem/set_ps_service wan", "wan_port": True,
                          "form": {"service": "wan", "mode": 1, "wan_port": args.wan_port},
                          "why": "the fixed WAN port; port %d is checked against misystem/get_ps_map first, and nothing "
                                 "is sent when misystem/get_ps_service already reports it; then %d s for the network "
                                 "restart and a wait of up to %d s until get_ps_service reports it" % (
                                     args.wan_port, PS_SETTLE, PS_INIT_WAIT)})
        steps.append(_wan_step(args))
        if args.timezone:
            steps.append({"ep": "xqsystem/set_timezone", "form": {"timezone": args.timezone, "timezoneIndex": 0},
                          "unverified": True})
    elif mode == "wireless-relay":
        if not args.upstream_ssid or not args.upstream_password_file:
            raise UsageError("wireless-relay needs --upstream-ssid and --upstream-password-file")
        up = secret_file(args.upstream_password_file, "the upstream Wi-Fi password file", 8, 63)
        steps.append({"ep": "xqnetwork/set_wifi_ap", "form": {
            "ssid": args.upstream_ssid, "encryption": args.upstream_encryption, "pwd": up},
            "secrets": {"pwd": "from %s" % args.upstream_password_file}, "unverified": True})
    keys = _login_keys(r, info)
    wiz, admin_pw = _wizard_step(args, mode, keys, info)
    codes, country_note = _country_codes(r, language)
    if codes is not None and country not in codes:
        raise UsageError("the unit does not offer the country %s (xqsystem/country_code lists %d: %s...); pass "
                         "--country with one of them. Nothing was sent" % (country, len(codes),
                                                                           ", ".join(sorted(codes)[:12])))
    steps[1]["form"]["location"] = codes[country] if codes else country  # as the unit's list spells it
    steps.append({"ep": "misystem/vas_switch", "form": {"info": "auto_upgrade=%d" % (1 if args.auto_upgrade else 0)},
                  "warn": True, "why": "the wizard ignores its answer"})
    steps.append(wiz)
    done_before = set(old_rec.get("done") or []) if resume else set()
    for st in steps:
        st["skip"] = resume and (st.get("login") or st.get("read") or (st.get("key", st["ep"]) in done_before and
                                                                       not st.get("wizard")))
    bind = dict(unit)  # the saved password goes to this unit only (its routerId; without one, its MAC)
    if args.save_password and not unit["routerId"]:
        bind["mac"] = r.unit_mac()
    requests = []
    if resume:
        requests.append("GET xqnetwork/check_wan_type (resume: with the wizard token kept in %s, no factory login; a "
                        "refused token stops here; its support160Mhz decides bw160)" % _token_path(old_marker))
    for st in steps:
        if st["skip"]:
            if not st.get("login") and not st.get("read"):
                requests.append("(done in the earlier run, not sent again) " + _show(st))
            continue
        if st.get("wan_port") and st["key"] + " sent" in done_before:
            requests.append("(sent in the earlier run, not sent again: only the wait for get_ps_service) " + _show(st))
            continue
        requests.append(_show(st))
        if st.get("wait_pppoe"):
            requests.append("GET misystem/pppoe_status (every %g s, up to %d s, until status 2 = connected; 3 = "
                            "error: stop)" % (PPPOE_POLL, PPPOE_WAIT))
    requests.append("GET xqsystem/init_info (until inited 1, up to %d s + the final reply's cac_time, default %d; at "
                    "the reply's LAN ip when it differs)" % (INITED_WAIT, CAC_TIME))
    unverified = [s["ep"] for s in steps if s.get("unverified")]
    plan = {"unit": C._target(r),
            "summary": "set up %s as %s (%d call(s))" % (r.url, MODES[mode], len([s for s in steps
                                                                                   if not s["skip"]])),
            "requests": requests,
            "note": "WARNING: this sets the Wi-Fi name and password (%s) and the admin password: a device that is "
                    "connected over this router's Wi-Fi (a jump host!) loses its link and must rejoin with the new "
                    "name and password. privacy=1 accepts Xiaomi's user agreement and privacy policy, as the "
                    "wizard's checkbox does. The factory login is sent once per unit: it is recorded in %s, and a "
                    "second `init` on this unit is refused. key/iv: the wizard's own, read from %s. Country %s: %s.%s%s The "
                    "calls are %s.%s The LAN address is not part of the wizard: run `lan set IP/PREFIX` afterwards. "
                    "%s" % (
                        args.ssid or "?", _markers_dir(), keys[3], country,
                        "in the unit's list" if codes else country_note,
                        "" if args.save_password or not existing else " A stored password for this address exists (%s) "
                        "and `login` would send it, not the new one: afterwards write the new admin password to %s "
                        "(mode 600), or pass --save-password --replace-password-file." % (
                            ", ".join(existing), client.password_path(r.url)),
                        "" if not args.save_password or client.is_bound(bind) else " The unit reports no routerId and "
                        "no MAC: the saved password is bound to its hardware only, so it is used at %s only after an "
                        "explicit `login`." % client.DEFAULT_ROUTER, WIZARD,
                        " Marked [UNVERIFIED] (not part of the wizard's pages that were read): %s. %s" % (
                            ", ".join(unverified), UNVERIFIED) if unverified else "",
                        TIMEOUT_NOTE % (WIZARD_TIMEOUT, FINAL_TIMEOUT, INITED_WAIT + CAC_TIME))}
    if mode == "router" and args.wan_port is not None:
        plan["note"] += (" --wan-port %d: service=wan mode=1 wan_port=N is the router's own page web/setting/wan "
                         "call (setLag), verified live on a set-up RN06 2.0.61; it is not part of the wizard's pages: "
                         "not yet run with a wizard token. A factory unit answers no reads before its factory login, "
                         "so port %d is checked against misystem/get_ps_map right before that call; a port it does not "
                         "list stops init there (before the final call: `--resume` after fixing it). WARNING: port "
                         "%d stops being a LAN port: if this host's or the jump host's cable is in it, that link is "
                         "cut and init stops before the final call (`--resume` from another port or the Wi-Fi)." % (
                             args.wan_port, args.wan_port, args.wan_port))
    elif mode == "router" and (args.wan or ["dhcp"])[0] == "static":
        plan["note"] += " NOTE: --wan static without --wan-port: %s. Pass --wan-port N (the port the ISP's line is " \
                        "plugged into)." % STATIC_NO_WAN
    marker = old_marker if old_marker and os.path.dirname(old_marker) == _markers_dir() else \
        os.path.join(_markers_dir(), _marker_name(unit))
    legacy = old_marker if old_marker and old_marker != marker else None
    record = dict(old_rec) if resume else {}
    record.update(router=r.url, routerId=unit["routerId"], hardware=unit["hardware"], mode=mode)
    out = {"warnings": [], "notes": [], "marker_written": marker == old_marker}

    def advice() -> str:
        return _final_advice(out.get("moved") or r.url, bool(out.get("password_file")))

    def write_record(exclusive: bool = False) -> None:
        client._write_private(marker, json.dumps(record, indent=2, sort_keys=True) + "\n", exclusive=exclusive)

    def mark(stage: str, **extra) -> None:
        record.update(extra, stage=stage, **{{"login": "login_sent", "final": "final_sent",
                                               "final-refused": "final_refused"}[stage]: time.strftime(
                                                   "%Y-%m-%d %H:%M:%S")})
        try:
            write_record(exclusive=not out["marker_written"])
        except FileExistsError:
            raise RouterError("a record for this unit appeared in %s meanwhile (another init?); the factory login "
                              "was not sent" % marker)
        except OSError as e:
            raise RouterError("could not record the %s in %s (%s); it was not sent" % (
                "factory login" if stage == "login" else "final call", marker, e.strerror))
        out["marker_written"] = True

    def progress(ep: str) -> None:
        """What is done, for --resume; best effort (resending a done step is harmless)."""
        record.setdefault("done", [])
        if ep not in record["done"]:
            record["done"].append(ep)
        with contextlib.suppress(OSError):
            write_record()

    def save_password() -> None:
        if not (args.save_password and admin_pw) or out.get("password_file"):
            return
        path = client.password_path(r.url)
        existed = os.path.exists(path)
        if existed and not args.replace_password_file:
            out["warnings"].append("the admin password was not saved: %s appeared meanwhile" % path)
            return
        try:
            if existed:  # kept in memory only, to put back when the final call turns out refused
                with open(path, encoding="utf-8") as f:
                    out["replaced"] = (f.read(), client.load_unit(r.url).get("password"))
            client._write_private(path, admin_pw)
            client.save_unit(r.url, "password", bind)
        except (OSError, UnicodeDecodeError) as e:
            out["warnings"].append("the admin password could not be saved to %s (%s); %s" % (
                path, getattr(e, "strerror", None) or e, advice()))
            return
        out.update(password_file=path)
        record["password_saved"] = True
        with contextlib.suppress(OSError):
            write_record()  # the record still says the final call went out; only its advice is less precise

    def drop_token() -> None:
        with contextlib.suppress(OSError):
            os.remove(_token_path(marker))

    def move_saved() -> None:
        if not (out.get("password_file") and out.get("moved")) or out.get("password_moved"):
            return
        note = _move_password(r.url, out["moved"])
        out["password_moved"] = True
        if " moved " in note:
            out["password_file"] = client.password_path(out["moved"])
            if out.get("replaced"):  # the old address gets back what it held
                with contextlib.suppress(OSError):
                    client._write_private(client.password_path(r.url), out["replaced"][0])
                    client.save_unit(r.url, "password", out["replaced"][1])
                    note += "; %s holds the password it held before again" % client.password_path(r.url)
        out["notes"].append(note)

    def final_refused(e: RouterError) -> None:
        """The final call answered a non-zero code (or 401: its token refused). Read init_info once: still inited 0
        (the same unit) means nothing changed; else (set up, or unknown) it may have been taken, and the usual advice
        stands."""
        code = e.code if isinstance(e, RouterCode) else 401
        try:
            now = r.public("xqsystem/init_info")
        except RouterError:
            return
        if C._int(now.get("inited")) != 0 or _other_unit(r.url, now, unit["hardware"], unit["routerId"]):
            return
        out["final_refused"] = code
        with contextlib.suppress(RouterError):
            mark("final-refused", code=code)
        note, path = "", out.get("password_file")
        if path:  # the unit did not take it: what was there before goes back
            try:
                if out.get("replaced"):
                    client._write_private(path, out["replaced"][0])
                    client.save_unit(r.url, "password", out["replaced"][1])
                    note = "; %s holds the password it held before again (the new one is not the unit's)" % path
                else:
                    os.remove(path)
                    client.save_unit(r.url, "password", None)
                    note = "; the admin password saved to %s is removed again (it is not the unit's)" % path
                out.pop("password_file")
            except OSError as e:
                note = "; WARNING: %s holds the new admin password, which the unit did not take (%s): fix it by " \
                       "hand" % (path, e.strerror)
        out["after"] = "the final call was " + FINAL_REFUSED % code + note

    def apply():
        done, warnings = [], out["warnings"]
        key, _, sha256, _ = keys
        login_time = C._int(record.get("login_time")) or 0
        if resume:
            r.token = token
            try:
                d = r.call("xqnetwork/check_wan_type", auto=False, timeout=WIZARD_TIMEOUT)
            except RouterCode as e:  # the token was taken (no 401): the read itself failed
                d = {}
                warnings.append("%s; bw160 as the wizard then sends it" % e)
            except AuthRequired as e:
                raise AuthRequired("--resume: the unit refused the wizard token of the earlier run (%s): nothing was "
                                   "sent. The factory login for this unit is used up: a factory reset, or an "
                                   "owner-approved `--init-was-interrupted`" % e)
            out["support160Mhz"] = C._int(d.get("support160Mhz"))
            wiz["form"]["bw160"] = 0 if args.no_bw160 or out["support160Mhz"] == 0 else "1"
            done.append("xqnetwork/check_wan_type")
        for st in steps:
            ep, step_key = st["ep"], st.get("key", st["ep"])  # (`key` is the wizard's login key)
            if st["skip"]:
                continue
            if st.get("wan_port"):
                _init_wan_port(r, st, step_key, record, progress, done, warnings)
                continue
            if st.get("login"):
                mark("login")
                out["login_sent"] = True
                try:  # the nonce's device field is empty, as the wizard's (init.js Encrypt.nonceCreat)
                    login_time = r.init_login(key, "", sha256, timeout=WIZARD_TIMEOUT)
                except RouterError as e:
                    raise e.__class__("%s. It is recorded in %s, so a new `init` on this unit refuses: find out why "
                                      "first (a factory login is sent once per unit)" % (e, marker))
                record["login_time"] = login_time
                try:
                    client._write_private(_token_path(marker), r.token + "\n")
                except OSError as e:
                    warnings.append("the wizard token could not be kept in %s (%s): `--resume` is not possible" % (
                        _token_path(marker), e.strerror))
                done.append(ep)
                progress(ep)
                continue
            if st.get("read"):
                try:
                    d = r.call(ep, auto=False, timeout=WIZARD_TIMEOUT)
                except RouterError as e:  # a read: the browser goes on, with bw160 "1"
                    d = {}
                    warnings.append("%s; bw160 as the wizard then sends it" % e)
                out["support160Mhz"] = C._int(d.get("support160Mhz"))
                wiz["form"]["bw160"] = 0 if args.no_bw160 or out["support160Mhz"] == 0 else "1"
                done.append(ep)
                progress(ep)
                continue
            if st.get("wizard"):
                _wait_past(login_time)
                nonce = client.make_nonce("")  # the device field empty, as the wizard sends it
                st["form"].update(nonce=nonce, oldPwd=client.hash_password("admin", key, nonce, sha256))
                mark("final")
                out["final_sent"] = True
                save_password()  # from now on it may be the admin password; never sent while the unit is inited 0
            body = urllib.parse.urlencode(st["form"], quote_via=urllib.parse.quote)
            try:
                reply = r.call(ep, form=body, auto=False, timeout=FINAL_TIMEOUT if st.get("wizard") else WIZARD_TIMEOUT)
            except RouterError as e:
                if st.get("warn"):
                    warnings.append("%s; the wizard ignores this answer, so init went on" % e)
                    done.append(ep)
                    progress(ep)
                    continue
                if not st.get("wizard"):
                    raise
                if isinstance(e, (RouterCode, AuthRequired)):  # a code, or its token refused: not taken
                    final_refused(e)
                    raise  # after the final call, `after` below says what to do
                if not isinstance(e, (Unreachable, NotReady)):
                    raise  # an answer this CLI cannot read: `after` says not to run init again
                reply = None  # sent, no usable answer: the read-back tells
            done.append(ep)
            if st.get("wizard"):
                out["reply"] = reply
                if reply is not None:  # code 0: the unit took it; its wizard token is no use from now on
                    drop_token()
                    _record_lan(r, reply.get("ip"), unit["routerId"])
                    moved = _moved_lan(r.url, reply.get("ip"))
                    if moved:  # it moves its LAN (its WAN got an address in the same subnet): the password follows
                        out["moved"] = moved
                        move_saved()
                continue
            if st.get("wait_pppoe"):
                _wait_pppoe(r, False)
                done.append("misystem/pppoe_status")
            progress(step_key)
        return {"calls": done, "bw160": wiz["form"]["bw160"], "support160Mhz": out.get("support160Mhz"),
                "final_answered": out.get("reply") is not None, "warnings": warnings}

    def verify():
        reply = out.get("reply") or {}
        cac = C._int(reply.get("cac_time"))
        wait = INITED_WAIT + (cac if cac is not None and 0 <= cac <= 600 else CAC_TIME)
        moved = out.get("moved")
        url, tun = moved or r.url, None
        deadline, last = time.monotonic() + wait, "no answer"
        try:
            if moved and (getattr(args, "via", None) or getattr(args, "proxy_command", None)):
                from . import tunnel  # the run's tunnel reaches the old address; open one to the new address
                tun = tunnel.open_tunnel(moved, args.via, args.proxy_command)
            while True:
                try:
                    if moved:
                        rt = _new_router(moved, r.timeout)
                        rt.connect_url = tun.url if tun else rt.connect_url
                        # a given Host header follows the move; the automatic router.miwifi.com does not
                        rt.host_header = urllib.parse.urlsplit(moved).hostname if r.host_header and \
                            not r.host_auto else None
                    else:
                        rt = r
                    now = rt.public("xqsystem/init_info")
                except RouterError as e:  # no answer, any HTTP status, not JSON, not code 0: not yet
                    last = str(e)
                else:
                    why = _other_unit(url, now, unit["hardware"], unit["routerId"])
                    if why:
                        return False, ("%s. If it is this unit (its routerId changed with the wizard: check its "
                                       "label, MAC or Wi-Fi name), remove %s and run `xiaomi-router --router %s "
                                       "login`; %s" % (why, client.unit_path(url), url, advice()))
                    if unit["routerId"] and client.unit_of(now)["routerId"] != unit["routerId"]:
                        # a unit that reports no routerId cannot be confirmed as this run's: never call it done (that
                        # would drop the record that guards against a second factory login); keep waiting
                        last = "a unit that reports no routerId answers (not confirmed as routerId %s)" % \
                               unit["routerId"]
                    elif C._int(now.get("inited")) == 1:
                        out["unit"] = now
                        drop_token()
                        return True, "the router reports inited=1 at %s%s" % (
                            url, " (it moved its LAN there: the final reply's ip)" if moved else "")
                    else:
                        last = "inited=%s" % C._str(now.get("inited"))
                if time.monotonic() >= deadline:
                    return False, "the router at %s did not report inited=1 within %d s (last: %s)%s; %s" % (
                        url, wait, last, "" if not moved else ". It moved its LAN to %s: this run reaches it only "
                        "from an address in that subnet (the jump host's DHCP lease from the unit renews later; "
                        "give it a temporary alias there, docs/RUNBOOK-NEW-UNIT.md)" % urllib.parse.urlsplit(
                            moved).hostname, advice())
                time.sleep(C.POLL)
        finally:
            if tun:
                tun.close()

    def after() -> str:
        if out.get("after"):
            return out["after"]
        return advice() if out.get("final_sent") else STOPPED

    prev = None
    with contextlib.suppress(ValueError):  # not the main thread (the MCP server): no SIGTERM handler
        prev = signal.signal(signal.SIGTERM, _sigterm)
    try:
        lines, data, rc = C._write(args, plan, apply, verify, after=after, interrupt=False)
    except KeyboardInterrupt:
        if out.get("final_sent") or out.get("login_sent"):
            print("xiaomi-router: interrupted %s: %s" % ("after the final call went out" if out.get("final_sent") else
                                                        "after the factory login", after()), file=sys.stderr)
        raise
    finally:
        if prev is not None:
            signal.signal(signal.SIGTERM, prev)
    url = out.get("moved") or r.url
    if out.get("moved"):
        lines.append("the unit moved its LAN to %s (the final reply's ip): its admin address is now %s" % (
            urllib.parse.urlsplit(url).hostname, url))
        data["moved_to"] = url
    if data.get("verified"):
        for f in (marker, _token_path(marker), legacy):
            if f:
                with contextlib.suppress(OSError):
                    os.remove(f)
        save_password()  # the final call got no answer, but the unit is set up
        move_saved()
        if out.get("password_file"):
            now_unit = client.unit_of(out["unit"])
            if now_unit["routerId"]:
                client.save_unit(url, "password", now_unit)
    lines += out["notes"]
    lines += ["warning: " + w for w in out["warnings"]]
    data["warnings"] = out["warnings"]
    if out.get("password_file"):
        data["password_file"] = out["password_file"]
    if out.get("final_refused") is not None:
        data["final_refused"] = out["final_refused"]
    if rc == 0 and data.get("verified"):
        data["admin_url"] = url  # the wizard's form has no LAN field: `lan set` moves it afterwards
        nxt = ["admin address: %s" % url]
        if out.get("password_file"):
            nxt.append("admin password saved to %s (mode 600): later commands log in with it" % out["password_file"])
        elif existing:
            nxt.append("next: write the new admin password to %s (mode 600), then `xiaomi-router --router %s login`: "
                       "the stored password of this address (%s) is another unit's" % (
                           client.password_path(url), url, ", ".join(existing)))
        else:
            nxt.append("next: `xiaomi-router --router %s login` (or pass --save-password / write %s)" % (
                url, client.password_path(url)))
        lines += nxt
        data["next"] = nxt
    elif out.get("password_file"):
        lines.append("admin password saved to %s (mode 600) when the final call was sent" % out["password_file"])
    return lines, data, rc


def _init_mesh_node(r: Router, args, info: dict) -> tuple:
    if C._int(info.get("isSupportMesh")) == 0:
        raise RouterError("this unit reports that it does not support mesh; nothing sent")
    if not args.main:
        raise UsageError("mesh-node: the satellite is added from the main router: pass --main NAME|URL (and --mac "
                         "MAC of this unit, or leave it out when `mesh scan` on the main router finds only this "
                         "unit)")
    main = _new_router(client.normalize_router(client.resolve_router(args.main)), r.timeout)
    mac = args.mac
    if not mac:
        found = C._items(main.call("xqnetwork/scan_mesh_node"), "list", "xqnetwork/scan_mesh_node")
        if len(found) != 1:
            raise RouterError("`mesh scan` on %s found %d candidate(s); pass --mac MAC (see `mesh scan`)" % (
                main.url, len(found)))
        mac = C._str(found[0].get("mac"))
    ns = argparse.Namespace(**dict(vars(args), action="add", target=mac, locate=args.locate or "", wait=args.wait))
    return mesh_action(main, ns)
