"""The commands. Each takes (router, args) and returns (lines, data, rc): text lines, the `--json` object and the
exit status. Nothing here prints except the confirmation prompt (stderr).

Reads show allowlisted fields only, so a password in a reply (Wi-Fi keys in wifi_detail_all, a PPPoE password in
wan_info) never reaches the output. Writes print a plan, need --yes or a typed y, re-read the router and report
whether the change is there (`verified`); --dry-run sends nothing.
"""

from __future__ import annotations

import base64
import binascii
import getpass
import ipaddress
import json
import os
import re
import sys
import time

from . import client, keychain, oui
from .client import Router
from .errors import AuthRequired, InputRequired, RouterError, Unreachable, UsageError, can_prompt

PROTO = {"tcp": 1, "udp": 2, "both": 3}
PROTO_NAME = {1: "tcp", 2: "udp", 3: "both"}
CONN = {0: "wired", 1: "2.4G", 2: "5G", 3: "guest"}
POLL = 2.0  # seconds between checks while waiting for a reboot (tests set it lower)
SETTLE = 30.0  # seconds to wait for the router to answer again after redirect_apply (firewall restart, ~20 s)
MAC_RE = re.compile(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$")


# --- helpers ------------------------------------------------------------------

def _int(v, default=None):
    try:
        return int(float(v))
    except (TypeError, ValueError, OverflowError):
        return default


def _str(v) -> str:
    """Text from the router, with control characters (terminal escapes, newlines) replaced: names are data."""
    return "" if v is None else _clean(str(v))


def _clean(v):
    """`v` with every control or non-printable character in its strings (also nested) replaced by '?'."""
    if isinstance(v, str):
        return "".join(c if c.isprintable() else "?" for c in v)
    if isinstance(v, dict):
        return {_clean(k): _clean(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_clean(x) for x in v]
    return v


def _items(data: dict, key: str, endpoint: str) -> list:
    """data[key] as a list of objects; missing means empty, anything else is an unexpected reply."""
    v = data.get(key)
    if v is None:
        return []
    if not isinstance(v, list) or not all(isinstance(x, dict) for x in v):
        raise RouterError("%s: unexpected reply ('%s' is not a list of objects)" % (endpoint, key))
    return v


def _obj(data: dict, key: str, endpoint: str) -> dict:
    v = data.get(key)
    if v is None:
        return {}
    if not isinstance(v, dict):
        raise RouterError("%s: unexpected reply ('%s' is not an object)" % (endpoint, key))
    return v


def _lan_ip(text: str) -> str:
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        raise UsageError("%r is not an IPv4 address" % text)
    if not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        raise UsageError("%s is not a LAN address (a private IPv4 address such as 192.168.31.20)" % ip)
    return str(ip)


def _mac(text: str) -> str:
    m = (text or "").strip().upper().replace("-", ":")
    if not MAC_RE.match(m):
        raise UsageError("%r is not a MAC address (six octets, like 02:00:00:00:00:01)" % text)
    return m


def _mac_norm(text) -> str | None:
    """The upper-case colon form of a MAC with ':' or '-' and one or two digits per octet (macOS `arp` drops leading
    zeros: 2:0:0:0:0:1), else None."""
    parts = re.split(r"[:-]", str(text or "").strip())
    if len(parts) != 6 or not all(re.fullmatch(r"[0-9A-Fa-f]{1,2}", p) for p in parts):
        return None
    return ":".join(p.zfill(2).upper() for p in parts)


def _label_of(labels: dict, *macs) -> str | None:
    """The local label of the first of `macs` that has one (a unit's LAN MAC, then its WAN MAC)."""
    return next((_str(labels[m]) for m in map(_mac_norm, macs) if m and m in labels), None)


def _port(v, what: str = "port") -> int:
    p = _int(v)
    if p is None or str(v).strip() != str(p) or not 1 <= p <= 65535:
        raise UsageError("%s must be a number from 1 to 65535" % what)
    return p


def _port_spec(v, what: str = "PORT") -> tuple:
    """(first, last) from `N` (last None) or a range `A-B` with 1 <= A < B <= 65535."""
    text = str(v).strip()
    if "-" not in text.lstrip("-"):
        return _port(text, what), None
    first, _, last = text.partition("-")
    first, last = _port(first, what + " (range start)"), _port(last, what + " (range end)")
    if first >= last:
        raise UsageError("%s: a range A-B needs A < B" % what)
    return first, last


def _duration(seconds) -> str:
    s = _int(seconds)
    if s is None:
        return ""
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    return ("%dd " % d if d else "") + "%02d:%02d:%02d" % (h, m, s)


def _confirm(args, plan_lines: list) -> int | None:
    """None: go ahead. 3: input needed and not possible. 1: not confirmed."""
    if getattr(args, "yes", False):
        return None
    if not can_prompt():
        return 3
    sys.stderr.write("\n".join(plan_lines) + "\nApply? [y/N] ")
    sys.stderr.flush()
    answer = sys.stdin.readline().strip().lower()
    return None if answer in ("y", "yes") else 1


def _write(args, plan: dict, apply, verify, after=None, interrupt: bool = True) -> tuple:
    """Plan -> (dry run | confirm) -> apply -> verify by reading the router again. `after()` says what to do when a
    step fails after a request went out (default: read the router before trying again). Ctrl-C after a request went
    out reports APPLIED PARTLY (exit 130) unless `interrupt` is False (the caller handles it: `init`)."""
    lines = ["plan: " + plan["summary"]] + (["  TARGET UNIT: " + plan["unit"]] if plan.get("unit") else []) + \
        ["  " + r for r in plan["requests"]]
    if plan.get("note"):
        lines.append("  note: " + plan["note"])
    data = {"plan": plan, "applied": False, "verified": None}
    if getattr(args, "dry_run", False):
        data["dry_run"] = True
        return lines + ["dry run: nothing sent"], data, 0
    rc = _confirm(args, lines)
    if rc == 3:
        data["error"] = "confirmation needed: add --yes to apply (or --dry-run to only see the plan)"
        return lines + [data["error"]], data, 3
    if rc == 1:
        data["error"] = "not confirmed; nothing sent"
        return lines + [data["error"]], data, 1
    sent = client.CALLS[0]
    try:
        data["result"] = apply()
    except KeyboardInterrupt:
        if client.CALLS[0] == sent or not interrupt:
            raise
        data.update(applied=True, verified=False, error="interrupted after request(s) went out: %s" % (
            after() if after else "the router may have changed; read it before trying again"))
        return lines + ["APPLIED PARTLY, INTERRUPTED: " + data["error"]], data, 130
    except RouterError as e:
        # a step after the first request failed: the router may have changed, so say so (never "not applied")
        if client.CALLS[0] == sent:
            raise
        data.update(applied=True, verified=False, error="%s (request(s) were already sent: %s)" % (
            e, after() if after else "the router may have changed; read it before trying again"))
        return lines + ["APPLIED PARTLY, NOT VERIFIED: " + data["error"]], data, e.exit_code or 1
    data["applied"] = True
    try:
        ok, detail = verify()
    except RouterError as e:
        data.update(verified=False, error="applied, but the read-back failed: %s" % e)
        return lines + ["NOT VERIFIED: " + data["error"]], data, e.exit_code or 1
    data["verified"] = ok
    data["check"] = detail
    lines.append(("verified: " if ok else "NOT VERIFIED: ") + detail if ok is not None else "applied; " + detail)
    return lines, data, 0 if ok or ok is None else 1


def _target(r: Router) -> str:
    """The plan's TARGET UNIT line: which unit answers at this address now (init_info, no login). Several units can
    answer at one address (every factory unit is 192.168.31.1), so a write says which one it goes to."""
    try:
        info = r.unit_info()
    except RouterError as e:
        if isinstance(e, Unreachable):
            raise
        return "%s: not identified (xqsystem/init_info: %s)" % (r.url, e)
    return "%s = %s%s" % (r.url, client.describe_unit(info), " (matches --expect-router-id)" if r.expected_router_id
                          else "; check this is the unit you mean (--expect-router-id ID refuses any other)")


ROUTER_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")


def expect_unit(r: Router, router_id: str) -> None:
    """--expect-router-id: refuse (before any login or write) unless the unit answering reports this routerId."""
    if not ROUTER_ID_RE.fullmatch(router_id or ""):
        raise UsageError("--expect-router-id must be a routerId as `init status` shows it")
    info = r.unit_info()
    now = client.unit_of(info)["routerId"]
    if now != router_id:
        raise RouterError("--expect-router-id %s: the unit at %s is %s. Not that unit: refused before any login or "
                          "change" % (router_id, r.url, client.describe_unit(info)))
    r.expected_router_id = router_id


# --- session ------------------------------------------------------------------

def login(r: Router, args) -> tuple:
    kc, account = keychain.backend, client.router_account(r.url)
    if args.forget:
        if client.keychain_ignored():
            raise UsageError("--forget: XIAOMI_ROUTER_CONFIG_DIR is set, and keychain items are not used (or removed) "
                             "with a config dir of its own; run it without XIAOMI_ROUTER_CONFIG_DIR. Nothing removed")
        removed = kc.delete(account) if kc.available() else False
        return (["keychain item %s (service %s, account %s)%s" % (
                    "removed" if removed else "not found", keychain.SERVICE, account,
                    "; the password file %s is not touched" % _pw_file(r.url)
                    if os.path.exists(_pw_file(r.url)) else "")],
                {"router": r.url, "keychain_item_removed": removed}, 0)
    lines, stored, source = [], False, "typed"
    cred = None if args.save_to_keychain else r.stored_password()
    if cred:
        source = cred[0]
        result = r.login_stored(cred=cred, retry=args.retry_stored, adopt=False, explicit=True)
    else:
        if args.save_to_keychain and not kc.available():
            raise RouterError("--save-to-keychain needs the macOS login keychain; on this system `login` is "
                              "interactive only (nothing was sent)")
        if args.save_to_keychain and client.keychain_ignored():
            raise UsageError("--save-to-keychain: XIAOMI_ROUTER_CONFIG_DIR is set, and keychain items are not used "
                             "with a config dir of its own (they belong to the user, not to that dir). Write the "
                             "password to %s (mode 600) instead. Nothing was sent" % client.password_path(r.url))
        if not can_prompt():
            raise InputRequired("login needs the admin password: store it once (a 600 file, e.g. from a "
                                "password manager, or `xiaomi-router login --save-to-keychain` in a terminal), or run "
                                "`xiaomi-router login` in a terminal. Nothing was sent")
        r.refuse_factory()  # before the prompt: a factory unit gets no login (`init` sets it up)
        password = getpass.getpass("Admin password for %s (one try; %s): " % (
            r.url, "kept in the keychain after a successful login" if args.save_to_keychain else "not stored"))
        if not password:
            raise UsageError("no password typed; nothing was sent")
        try:
            result = r.login(password)
            if args.save_to_keychain:
                kc.write(account, password)
                client.clear_refusal("keychain", password)
                client.save_unit(r.url, "keychain", r.unit_now())
                stored = True
        finally:
            password = None
    lines.append("logged in to %s with the %s password (%s login hash); session token kept in %s (mode 600). "
                 "`xiaomi-router logout` ends it." % (r.url, {"file": "stored (file)", "keychain": "stored (keychain)",
                                                              "typed": "typed"}[source], result["hash"],
                                                     client.stok_path(r.url)))
    if result.get("bound"):
        lines.append("the stored password is now bound to this unit (%s): it is sent to no other unit at %s" % (
            result["bound"], r.url))
    if stored:
        lines.append("password stored in the %s (service %s, account %s). When the session is missing or expired, "
                     "later commands log in with it automatically, once; a refused password is not tried again."
                     % (kc.kind, keychain.SERVICE, account))
        if os.path.exists(_pw_file(r.url)):
            lines.append("note: %s exists and is used first" % _pw_file(r.url))
    return lines, {"router": r.url, "logged_in": True, "source": source, "hash": result["hash"],
                   "token_file": client.stok_path(r.url), "keychain_stored": stored}, 0


def _pw_file(url: str) -> str:
    """The password file a login to `url` would read: routers/<host>.password, else (default router) admin.password."""
    own = client.password_path(url)
    legacy = client.password_path()
    return legacy if url == client.DEFAULT_ROUTER and not os.path.exists(own) else own


def _known_routers() -> list:
    """Every router this config knows: registry entries and routers/<host>.* files."""
    reg = client.load_registry()
    out = {}
    for name, e in reg.items():
        out[client.router_key(e["url"])] = {"name": name, "url": e["url"], "note": e.get("note", "")}
    try:
        names = os.listdir(client.routers_dir())
    except OSError:
        names = []
    for n in names:
        key = n.rsplit(".", 1)[0] if n.endswith((".stok", ".password")) else None
        if key:
            out.setdefault(key, {"name": None, "url": None, "note": ""})
    res = []
    for key, e in sorted(out.items()):
        url = e["url"]
        pw = os.path.exists(os.path.join(client.routers_dir(), key + ".password")) or \
            (url == client.DEFAULT_ROUTER and os.path.exists(client.password_path()))
        sess = os.path.exists(os.path.join(client.routers_dir(), key + ".stok")) or \
            (url == client.DEFAULT_ROUTER and client.load_session(url) is not None)
        res.append(dict(e, key=key, password_file=pw, session=sess))
    return res


def credentials(r: Router, args) -> tuple:
    kc, account = keychain.backend, client.router_account(r.url)
    path = _pw_file(r.url)
    file_state = None
    if os.path.exists(path):
        mode = os.stat(path).st_mode & 0o777
        file_state = "present (mode %o%s)" % (mode, ", readable by others: not used" if mode & 0o077 else "")
    available = kc.available() and not client.keychain_ignored()
    item = kc.exists(account) if available else False
    session = client.load_session(r.url) is not None
    source, refused = None, None
    try:
        cred = r.stored_password()
    except AuthRequired as e:  # a file other users can read, empty or not UTF-8 is not used
        cred, unusable = None, str(e).replace("; nothing was sent", "").replace(". Nothing was sent", "")
    else:
        unusable = None
    if unusable:
        source, auto = "file", "off: %s" % unusable
    elif cred is None:
        auto = "off (no stored password)"
    else:
        source = cred[0]
        refused = client.refusal(*cred)
        if refused:
            auto = "off: %s at %s (%s)" % ("the router refused the %s password" % source
                                           if refused.get("kind") != "pending" else
                                           "a login with the %s password got no reply" % source,
                                           refused.get("time"), refused.get("reply"))
        else:
            auto = "on (%s; one login when the session is missing or expired)" % source
    data = {"router": r.url, "password_file": {"path": path, "present": bool(file_state), "state": file_state},
            "keychain": {"available": available, "kind": kc.kind if available else None,
                         "service": keychain.SERVICE, "account": account, "item": item,
                         "ignored": client.keychain_ignored()},
            "source": source, "session_saved": session, "token_file": client.stok_path(r.url),
            "known_routers": _known_routers(),
            "auto_login": auto.split(" ")[0].rstrip(":"), "auto_login_detail": auto, "refused": refused}
    lines = ["router:        %s" % r.url,
             "password file: %s %s" % (path, file_state or "not present"),
             "keychain:      %s" % ("%s, service %s, account %s: %s" % (kc.kind, keychain.SERVICE, account,
                                                                       "item stored" if item else "no item")
                                    if available else "not used: XIAOMI_ROUTER_CONFIG_DIR is set"
                                    if client.keychain_ignored() else "not available on this system"),
             "session:       %s" % ("saved (%s)" % client.stok_path(r.url) if session else "none"),
             "auto-login:    %s" % auto]
    known = data["known_routers"]
    if known:
        lines.append("known routers:")
        lines += ["  %-14s %-28s password file %-3s  session %s" % (
            e["name"] or "-", e["url"] or e["key"] + " (no registry entry)", "yes" if e["password_file"] else "no",
            "saved" if e["session"] else "none") for e in known]
    return lines, data, 0


def stok_from_safari(r: Router, args) -> tuple:
    host = re.escape(client.router_account(r.url).split(":")[0] if not r.url.split("://")[1].startswith("[")
                     else client.router_account(r.url))
    pat = re.compile(r"^https?://%s(:\d+)?/cgi-bin/luci/;stok=([0-9A-Za-z]{8,128})/" % host)
    tokens = [m.group(2) for m in (pat.match(u) for u in client.safari_urls()) if m]
    if not tokens:
        raise AuthRequired("no logged-in tab for %s in Safari: open %s, log in, then run this again" % (r.url, r.url))
    client.save_session(r.url, tokens[0])
    client.save_unit(r.url, "session", None)  # a session a person took from the browser: bound once the probe works
    r.token = tokens[0]
    note = None
    try:
        r.call(_pf_mod(r) + "/portforward", query={"ftype": 1}, auto=False)
        client.save_unit(r.url, "session", r.unit_now())
    except AuthRequired:
        client.drop_session(r.url)
        raise AuthRequired("the session of the Safari tab has expired: log in again in Safari")
    except RouterError as e:
        if isinstance(e, Unreachable):
            raise
        note = str(e)  # the token was accepted (no 401); the probe itself failed: not bound
    return (["session token taken from Safari%s; kept in %s (mode 600)" % (
                " and checked" if note is None else " (probe: %s)" % note, client.stok_path(r.url))],
            {"router": r.url, "token_file": client.stok_path(r.url), "checked": note is None, "probe_error": note}, 0)


def logout(r: Router, args) -> tuple:
    ended = r.logout()
    removed = client.drop_session(r.url)
    lines = ["router session %s; token file %s" % ("ended" if ended else "not ended (no session or no answer)",
                                                    "removed" if removed else "not present")]
    return lines, {"router": r.url, "router_logout": ended, "token_file_removed": removed}, 0


# --- reads ----------------------------------------------------------------------

def _topo_nodes(topo: dict) -> list:
    graph = _obj(topo, "graph", "misystem/topo_graph")
    nodes = []

    def ssid(v, leaf):
        v = _str(v)
        if leaf and v:
            try:
                dec = base64.b64decode(v, validate=True).decode("utf-8")
                if dec.isprintable() and base64.b64encode(dec.encode("utf-8")).decode() == v:
                    return dec
            except (binascii.Error, ValueError, UnicodeDecodeError):
                pass
        return v

    def walk(n, depth, parent):
        if not isinstance(n, dict):
            raise RouterError("misystem/topo_graph: unexpected reply (a node is not an object)")
        nodes.append({"name": _str(n.get("name")), "ip": _str(n.get("ip")), "hardware": _str(n.get("hardware")),
                      "role": "main" if depth == 0 else "satellite", "parent": parent, "depth": depth,
                      "link": _str(n.get("link_type")) or None, "signal": n.get("signal"),
                      "clients": _int(n.get("onlines")), "ssid": ssid(n.get("ssid"), depth > 0),
                      "locale": _str(n.get("locale")) or None, "mode": _int(n.get("mode")),
                      "version": _str(n.get("version")) or None})
        leafs = n.get("leafs") or []
        if not isinstance(leafs, list):
            raise RouterError("misystem/topo_graph: unexpected reply ('leafs' is not a list)")
        for c in leafs:
            walk(c, depth + 1, _str(n.get("name")) or None)

    if graph:
        walk(graph, 0, None)
    return nodes


def _health(r: Router, data: dict, lines: list) -> None:
    """One line an agent can read first: firmware, uptime, WAN, mesh, devices, port forwards, UPnP. Only with a valid
    session; the extra reads never log in by themselves (a failure just leaves that part out)."""
    s = data["system"]
    parts = ["fw %s" % data["firmware"]] if data["firmware"] else []
    summary = {"firmware": data["firmware"], "uptime_s": s["uptime_s"], "devices_online": s["devices_online"]}
    if s["uptime_s"] is not None:
        parts.append("up %s" % _duration(s["uptime_s"]))
    r.no_auto = True
    try:
        try:
            w = _wan_pppoe_status(r)
            summary["wan_up"] = _wan_up(w)
            port = _wan_port(r)
            summary["wan_link"], summary["wan_speed_mbps"] = port["link"], port["speed_mbps"]
            parts.append("WAN " + {True: "up", False: "down", None: "unknown"}[summary["wan_up"]] +
                         (" (no link on the WAN port)" if port["link"] is False else
                          " (%d Mbit/s link)" % port["speed_mbps"] if port["speed_mbps"] else ""))
        except RouterError as e:
            if isinstance(e, Unreachable):
                raise
        topo = data.get("topo") or []
        if topo:
            sats = [n for n in topo if n["depth"] > 0]
            wired = len([n for n in sats if n["link"] == "wired"])
            summary["mesh"] = {"nodes": len(topo), "wired": wired, "wireless": len(sats) - wired}
            parts.append("mesh %d node%s (%d wired, %d wireless)" % (len(topo), "" if len(topo) == 1 else "s", wired,
                                                                     len(sats) - wired))
        if s["devices_online"] is not None:
            parts.append("%d device%s online" % (s["devices_online"], "" if s["devices_online"] == 1 else "s"))
        try:
            n = len(_pf_list(r)["rules"])
            summary["port_forwards"] = n
            parts.append("%d port forward%s" % (n, "" if n == 1 else "s"))
        except RouterError as e:
            if isinstance(e, Unreachable):
                raise
        try:
            up = _upnp(r)["enabled"]
            summary["upnp"] = up
            parts.append("UPnP " + ("on" if up else "off"))
        except RouterError as e:
            if isinstance(e, Unreachable):
                raise
    finally:
        r.no_auto = False
    data["summary"] = summary
    data["health"] = " · ".join(parts)
    lines.insert(0, "health:   " + data["health"])


def status(r: Router, args) -> tuple:
    info = r.public("xqsystem/init_info")
    info = _clean(info)
    data = {"router": r.url, "name": info.get("routername"), "model": info.get("displayName") or info.get("model"),
            "hardware": info.get("hardware"), "firmware": info.get("romversion"),
            "country": info.get("countrycode"), "language": info.get("language"),
            "login_hash": "sha256" if str(info.get("newEncryptMode")) == "1" else "sha1",
            "mesh": None, "session": "none", "system": None, "errors": []}
    try:
        nodes = _topo_nodes(r.public("misystem/topo_graph"))
        data["topo"] = nodes
        data["mesh"] = {"nodes": len(nodes), "satellites": len([n for n in nodes if n["depth"] > 0])}
    except RouterError as e:
        if isinstance(e, Unreachable):
            raise
        data["errors"].append(str(e))
    lines = ["router:   %s %s (%s), firmware %s" % (_str(data["name"]), "- " + _str(data["model"]) if data["model"]
                                                    else "", _str(data["hardware"]), _str(data["firmware"])),
             "address:  %s   country %s   login hash %s" % (r.url, _str(data["country"]), data["login_hash"])]
    if data["mesh"]:
        lines.append("mesh:     %d node(s), %d satellite(s)" % (data["mesh"]["nodes"], data["mesh"]["satellites"]))
    if client.load_session(r.url):
        try:
            st = r.call("misystem/status", auto=False)
            data["session"] = "valid"
            hw, cpu, mem = (_obj(st, k, "misystem/status") for k in ("hardware", "cpu", "mem"))
            count, wan = _obj(st, "count", "misystem/status"), _obj(st, "wan", "misystem/status")
            data["system"] = {"uptime_s": _int(st.get("upTime")), "cpu_cores": _int(cpu.get("core")),
                              "cpu_load": cpu.get("load"), "mem_total": mem.get("total"),
                              "mem_usage": mem.get("usage"), "temperature": st.get("temperature"),
                              "devices_online": _int(count.get("online")), "devices_all": _int(count.get("all")),
                              "wan_down_speed": _int(wan.get("downspeed")), "wan_up_speed": _int(wan.get("upspeed")),
                              "mac": hw.get("mac"), "platform": hw.get("platform")}
            s = data["system"]
            lines.append("system:   up %s, cpu %s core(s) load %s, memory %s used of %s, %s device(s) online"
                         % (_duration(s["uptime_s"]), _str(s["cpu_cores"]), _str(s["cpu_load"]), _str(s["mem_usage"]),
                            _str(s["mem_total"]), _str(s["devices_online"])))
            _health(r, data, lines)
        except AuthRequired:
            data["session"] = "expired"
        except RouterError as e:
            if isinstance(e, Unreachable):
                raise
            data["session"] = "valid"
            data["errors"].append(str(e))
    lines.append("session:  %s" % {"none": "not logged in (status and mesh need no login)",
                                   "valid": "logged in", "expired": "saved session expired"}[data["session"]])
    lines += ["error:    " + e for e in data["errors"]]
    data.pop("topo", None)
    return lines, data, 0


def _node_macs(r: Router, labels: dict) -> dict:
    """{node IP: MAC} for the labels of plain `mesh`: read only when labels exist and a session is saved, never
    logging in by itself (like the extras of `status`); {} otherwise or when the read fails."""
    if not labels or not client.load_session(r.url):
        return {}
    r.no_auto = True
    try:
        return {n["ip"]: n["mac"] for n in _snapshot(r)[1] if n["ip"]}
    except RouterError as e:
        if isinstance(e, Unreachable):
            raise
        return {}
    finally:
        r.no_auto = False


def mesh(r: Router, args) -> tuple:
    if getattr(args, "action", None):
        from . import setup
        return setup.mesh_action(r, args)
    nodes = _topo_nodes(r.public("misystem/topo_graph"))
    labels = client.load_labels()
    if not getattr(args, "clients", False):
        mac_of = _node_macs(r, labels)
        for n in nodes:
            n["mac"] = mac_of.get(n["ip"])
            n["label"] = _label_of(labels, n["mac"])
    if not getattr(args, "clients", False) and len(nodes) <= 1:
        return (["%s%s" % ("%-6s %-15s %-24s main" % (nodes[0]["hardware"], nodes[0]["ip"], nodes[0]["name"])
                           if nodes else "no mesh topology reported",
                           "  (label %s)" % nodes[0]["label"] if nodes and nodes[0]["label"] else ""),
                 "this router is not part of a mesh: no satellites are connected"],
                {"router": r.url, "nodes": nodes, "standalone": True}, 0)
    if not getattr(args, "clients", False):
        lines = []
        for n in nodes:
            extra = ", ".join(x for x in ("label %s" % n["label"] if n["label"] else "",
                                          "%s link" % n["link"] if n["link"] else "",
                                          "%s client(s)" % n["clients"] if n["clients"] is not None else "") if x)
            lines.append("%s%-6s %-15s %-24s %s%s" % ("  " * n["depth"], n["hardware"], n["ip"], n["name"], n["role"],
                                                    ("  (" + extra + ")") if extra else ""))
        return lines or ["no mesh topology reported"], {"router": r.url, "nodes": nodes}, 0
    devs, macs, _ = _snapshot(r)
    mac_of = {m["ip"]: m["mac"] for m in macs if m["ip"]}
    lines, wired, unmatched = [], [], []
    for n in nodes:
        n["mac"] = mac_of.get(n["ip"])
        n["label"] = _label_of(labels, n["mac"])
        n["devices"] = [d for d in devs if not d["is_ap"] and d["node_ip"] and d["node_ip"] == n["ip"]
                        and d["node_match"] != "unsure"]
    for d in devs:
        if d["is_ap"]:
            continue
        if not d["parent"] and d["node_match"] != "main":
            wired.append(d)
        elif d["node_match"] in (None, "unsure") or not any(d["node_ip"] == n["ip"] for n in nodes):
            unmatched.append(d)
    for n in nodes:
        bits = ["label %s" % n["label"] if n["label"] else "", "%s backhaul" % n["link"] if n["link"] else "",
                "signal %s" % n["signal"] if n["signal"] is not None and n["depth"] else "",
                "mac %s" % n["mac"] if n["mac"] else "", "%d client(s)" % len(n["devices"])]
        lines.append("%s%s  %s  %s  (%s)" % ("", n["name"], n["ip"], n["role"], ", ".join(b for b in bits if b)))
        lines += ["    %-24s %-15s %-9s %s" % (_named(d)[:24], ",".join(d["ips"]) or "-", d["connection"] or "-",
                                                _where(d) if d["node_match"] == "nearest" else "")
                  for d in n["devices"]]
    if wired:
        lines.append("wired (port not reported)  (%d)" % len(wired))
        lines += ["    %-24s %-15s %s" % (_named(d)[:24], ",".join(d["ips"]) or "-", d["connection"] or "-")
                  for d in wired]
    if unmatched:
        lines.append("node unknown or unsure  (%d)" % len(unmatched))
        lines += ["    %-24s %-15s %-9s %s" % (_named(d)[:24], ",".join(d["ips"]) or "-", d["connection"] or "-",
                                                _where(d)) for d in unmatched]
    return lines or ["no mesh topology reported"], {"router": r.url, "nodes": nodes, "wired": wired,
                                                    "unmatched": unmatched}, 0


def _named(d: dict) -> str:
    """A device's name with its local label in front: `[A] name`."""
    return "[%s] %s" % (d["label"], d["name"]) if d.get("label") else d["name"]


# `type` of a devicelist entry, as the router's own home page maps it (`typeDict` in web/home, RN06 fw 2.0.83).
# The numbers differ between firmware versions, so the page is read once per router and firmware and cached.
TYPE_NAMES = {"mesh": "mesh", "wired": "wired", "2g": "2.4G", "5g": "5G", "5gGame": "5G-Game", "5g2": "5G-2",
              "6g": "6G", "guest": "guest", "mlo": "MLO", "iot": "IoT"}
_TYPEDICT = re.compile(r"typeDict\s*=\s*\{([^{}]*)\}")
# keys come bare (mesh: 0), quoted ('2g': 2) or, on RN06 2.0.83, bracketed (["mesh"] : 0)
_TYPEDICT_ITEM = re.compile(r"""\[?\s*['"]?([A-Za-z0-9_]+)['"]?\s*\]?\s*:\s*(\d+)""")


def _typedict_path() -> str:
    return os.path.join(client.config_dir(), "typedict.json")


def _type_names(r: Router) -> tuple:
    """({type number: connection name}, source): "router" (read from the home page now), "cache" (read earlier for
    this router and firmware) or "published" (the page had no typeDict: the old published mapping, uncertain)."""
    try:
        firmware = _str(r.public("xqsystem/init_info").get("romversion"))
    except RouterError as e:
        if isinstance(e, Unreachable):
            raise
        firmware = ""
    key = "%s|%s" % (r.url, firmware)
    try:
        with open(_typedict_path(), encoding="utf-8") as f:
            cache = json.load(f)
    except (OSError, ValueError):
        cache = {}
    hit = cache.get(key) if isinstance(cache, dict) and firmware else None
    if isinstance(hit, dict) and all(isinstance(v, int) for v in hit.values()) and hit:
        return {v: TYPE_NAMES.get(k, k) for k, v in hit.items()}, "cache"
    try:
        html = r.page("home")
    except RouterError as e:
        if isinstance(e, (AuthRequired, Unreachable)):
            raise
        html = ""
    m = _TYPEDICT.search(html)
    found = {k: int(v) for k, v in _TYPEDICT_ITEM.findall(m.group(1))} if m else {}
    if found and len(set(found.values())) == len(found):
        if firmware:
            cache = cache if isinstance(cache, dict) else {}
            cache[key] = found
            client._write_private(_typedict_path(), json.dumps(cache, indent=2, sort_keys=True) + "\n")
        return {v: TYPE_NAMES.get(k, k) for k, v in found.items()}, "router"
    return dict(CONN), "published"


def _mac_parts(mac: str):
    parts = mac.lower().split(":")
    try:
        return [int(x, 16) for x in parts] if len(parts) == 6 else None
    except ValueError:
        return None


def match_node(parent: str, nodes: list) -> tuple:
    """(node, how) for a device's `parent` (the MAC of the node radio it is attached to). `nodes` are dicts with a
    `mac` (the node's own entry in the device list). The radio MAC can differ from the node's own MAC in the last
    octet(s): exact match, else the nodes that share the first five octets; one of them is taken, several are
    resolved by the nearest last octet ("nearest", a guess) or reported as ("unsure") when two are equally near."""
    want = _mac_parts(parent)
    if want is None:
        return None, None
    nodes = [n for n in nodes if _mac_parts(n["mac"] or "")]  # the main router's MAC may be unknown
    exact = [n for n in nodes if _mac_parts(n["mac"]) == want]
    if exact:
        return exact[0], "exact"
    near = [n for n in nodes if (_mac_parts(n["mac"]) or [None])[:5] == want[:5]]
    if len(near) == 1:
        return near[0], "prefix"
    if not near:
        return None, None
    dist = sorted((abs(_mac_parts(n["mac"])[5] - want[5]), i) for i, n in enumerate(near))
    if dist[0][0] == dist[1][0]:
        return None, "unsure"
    return near[dist[0][1]], "nearest"


def _main_mac(r: Router) -> str | None:
    """The router's own LAN MAC (xqnetwork/lan_info `mac`), or None when the read fails (login and connection errors
    go up)."""
    try:
        d = r.call("xqnetwork/lan_info")
    except RouterError as e:
        if isinstance(e, (AuthRequired, Unreachable)):
            raise
        return None
    info = d.get("info") if isinstance(d.get("info"), dict) else d
    return _mac_norm(info.get("mac"))


def _snapshot(r: Router) -> tuple:
    """(devices, nodes, source) from one devicelist read (plus the typeDict and topo_graph): the devices with their
    connection and the mesh node they are attached to, and the nodes (main router and satellites, with their MACs)."""
    ep = "misystem/devicelist"
    reply = r.call(ep, query={"mlo": 1})
    items = _items(reply, "list", ep)
    names, source = _type_names(r)
    topo = {}
    try:
        topo = {n["ip"]: n for n in _topo_nodes(r.public("misystem/topo_graph")) if n["ip"]}
    except RouterError as e:
        if isinstance(e, Unreachable):
            raise
    nodes = []  # the main router and the satellites, as devicelist entries (node radios are `parent` values)
    for d in items:
        if _int(d.get("isap"), 0):
            ip = next((_str(x.get("ip")) for x in d.get("ip") or [] if isinstance(x, dict) and x.get("ip")), "")
            nodes.append({"mac": _str(d.get("mac")), "ip": ip,
                          "name": (topo.get(ip) or {}).get("name") or _str(d.get("name") or d.get("oname"))})
    # the main router itself: devicelist's top-level `mac` is the MAC of the host that asks, not the router's (seen
    # live); its LAN MAC is xqnetwork/lan_info `mac`
    own = _main_mac(r)
    main_node = next((n for n in nodes if own and _mac_parts(n["mac"]) == _mac_parts(own)), None)
    if main_node is None:
        main = next((n for n in topo.values() if n["role"] == "main"), {})
        main_node = {"mac": own, "ip": main.get("ip") or "", "name": main.get("name") or "main router"}
        nodes.append(main_node)
    out, labels = [], client.load_labels()
    for d in items:
        ips = [x for x in d.get("ip") or [] if isinstance(x, dict)] if isinstance(d.get("ip"), list) else []
        ips.sort(key=lambda x: _int(x.get("active"), 0) != 1)
        stats = d.get("statistics") if isinstance(d.get("statistics"), dict) else {}
        first = ips[0] if ips else {}
        t = _int(d.get("type"))
        conn = names.get(t, _str(t) or None)
        if source == "published" and conn is not None:
            conn += "?"
        parent = _str(d.get("parent")) or None
        node, how = match_node(parent, nodes) if parent else (None, None)
        if not parent and not _int(d.get("isap"), 0) and source != "published" and conn in WIFI_LINKS:
            # a Wi-Fi client without a parent radio MAC: on the main router's own radios (RN06 2.0.83 reports an
            # empty parent for those); a wired client without one stays "port not reported"
            node, how = main_node, "main"
        out.append({"name": _str(d.get("name") or d.get("oname") or d.get("mac")), "mac": _str(d.get("mac")),
                    "ips": [_str(x.get("ip")) for x in ips if x.get("ip")], "connection": conn,
                    "connection_source": source,
                    "online": _int(d.get("online")), "online_s": _int(stats.get("online", first.get("online"))),
                    "down_speed": _int(stats.get("downspeed", first.get("downspeed"))),
                    "up_speed": _int(stats.get("upspeed", first.get("upspeed"))),
                    "parent": parent, "node": node["name"] if node else None,
                    "node_ip": node["ip"] or None if node else None, "node_match": how,
                    "is_ap": _int(d.get("isap"), 0) != 0, "label": _label_of(labels, d.get("mac")),
                    "vendor": oui.vendor_name(d.get("mac"))})
    return out, nodes, source


def _where(d: dict) -> str:
    if d["node_match"] == "unsure":
        return "unsure"
    if d["node"]:
        return d["node"] + ("?" if d["node_match"] == "nearest" else "")
    return "-" if not d["parent"] else "?"


WIFI_LINKS = {"2.4G", "5G", "5G-Game", "5G-2", "6G", "guest", "MLO", "IoT"}  # connections that are Wi-Fi (TYPE_NAMES)


def _device_line(d: dict) -> str:
    return "%-24s %-17s %-15s %-9s %-18s %s" % (d["name"][:24], d["mac"], ",".join(d["ips"]) or "-",
                                                d["connection"] or "-", _where(d)[:18], _duration(d["online_s"]) or "-")


_DEVICE_HEAD = "%-24s %-17s %-15s %-9s %-18s %s" % ("NAME", "MAC", "IP", "LINK", "NODE", "ONLINE")


def _is_node(d: dict, node: str) -> bool:
    """True when the device is attached to the node named or addressed by `node`."""
    if d["node_match"] in (None, "unsure"):
        return False
    return node.lower() == (d["node_ip"] or "").lower() or node.lower() in (d["node"] or "").lower()


def devices(r: Router, args) -> tuple:
    out, nodes, source = _snapshot(r)
    find, node = getattr(args, "find", None), getattr(args, "node", None)
    if node is not None and not any(node.lower() == n["ip"].lower() or node.lower() in n["name"].lower()
                                    for n in nodes):
        raise UsageError("no mesh node matches %r (nodes: %s)" % (
            node, ", ".join("%s (%s)" % (n["name"], n["ip"] or "?") for n in nodes) or "none"))
    shown = [d for d in out
             if (find is None or any(find.lower() in x.lower() for x in [d["name"], d["mac"]] + d["ips"]))
             and (node is None or _is_node(d, node))]
    lines = [_DEVICE_HEAD] + [_device_line(d) for d in shown]
    if any(d["label"] for d in shown):  # a LABEL column in front, only when a local label is set
        w = max(5, max(len(d["label"] or "") for d in shown))
        lines = ["%-*s %s" % (w, "LABEL", lines[0])] + ["%-*s %s" % (w, d["label"] or "-", line)
                                                        for d, line in zip(shown, lines[1:])]
    data = {"router": r.url, "connection_source": source, "devices": shown}
    if find is not None or node is not None:
        data["filter"] = {"find": find, "node": node}
    return lines if shown else ["no devices reported" if not (find or node) else "no device matches"], data, 0


def watch(r: Router, args) -> tuple:
    """Poll the device list until the device appears (or, with --gone, disappears)."""
    target, gone = args.target, args.gone
    if args.wait < 0 or args.interval <= 0:
        raise UsageError("--wait must be 0 or more and --interval more than 0")
    mac = _mac(target) if re.fullmatch(r"(?i)([0-9a-f]{2}[:-]){5}[0-9a-f]{2}", target) else None
    low = target.lower()

    def matches(d):
        if mac:
            return _mac_parts(d["mac"]) == _mac_parts(mac)
        return low in [x.lower() for x in d["ips"]] or low in d["name"].lower()
    start = time.monotonic()
    seen_unreachable = False
    while True:
        try:
            ep = "misystem/devicelist"
            items = _items(r.call(ep), "list", ep)
            now = []
            for d in items:
                ips = [_str(x.get("ip")) for x in d.get("ip") or [] if isinstance(x, dict) and x.get("ip")] \
                    if isinstance(d.get("ip"), list) else []
                now.append({"name": _str(d.get("name") or d.get("oname") or d.get("mac")), "mac": _str(d.get("mac")),
                            "ips": ips, "online": _int(d.get("online"))})
            hit = [d for d in now if matches(d) and d["online"] != 0]
            if bool(hit) != gone:
                waited = time.monotonic() - start
                what = hit[0] if hit else None
                text = "%s %s at %s (after %d s)" % (
                    what["name"] if what else target, "gone" if gone else "appeared", time.strftime("%H:%M:%S"),
                    waited)
                return [text], {"router": r.url, "target": target, "state": "gone" if gone else "appeared",
                                "waited_s": round(waited, 1), "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                                "device": what}, 0
        except Unreachable:
            seen_unreachable = True  # the router itself is busy (a restart): keep waiting
        if time.monotonic() - start >= args.wait:
            msg = "timed out after %d s: %s is still %s%s" % (
                args.wait, target, "present" if gone else "not on the network",
                " (the router did not always answer)" if seen_unreachable else "")
            return [msg], {"router": r.url, "target": target, "state": "timeout", "waited_s": args.wait,
                           "error": msg}, 1
        time.sleep(min(args.interval, max(0.0, args.wait - (time.monotonic() - start))) or 0.001)


def _wan_pppoe_status(r: Router) -> dict:
    """xqnetwork/pppoe_status (what the router's own home page reads): proto, ip{address,mask}, gw, dns[], status."""
    ep = "xqnetwork/pppoe_status"
    d = r.call(ep)
    ip = _obj(d, "ip", ep)
    dns = d.get("dns")
    return {"source": ep, "type": _str(d.get("proto")) or None, "ifname": None,
            "ipv4": [{"ip": _str(ip.get("address")), "mask": _str(ip.get("mask"))}] if ip.get("address") else [],
            "gateway": _str(d.get("gw")) or None,
            "dns": [_str(x) for x in dns if x] if isinstance(dns, list) else ([_str(dns)] if dns else []),
            "mac": None, "mtu": None, "link": None, "status": _int(d.get("status")), "uptime_s": None,
            "ipv6_type": None}


def _wan_info(r: Router) -> dict:
    """xqnetwork/wan_info (older firmware)."""
    ep = "xqnetwork/wan_info"
    info = _obj(r.call(ep), "info", ep)
    details = info.get("details") if isinstance(info.get("details"), dict) else {}
    ipv4 = [x for x in info.get("ipv4") or [] if isinstance(x, dict)] if isinstance(info.get("ipv4"), list) else []
    v6 = info.get("ipv6_info") if isinstance(info.get("ipv6_info"), dict) else {}
    return {"source": ep, "type": _str(details.get("wanType")) or None,
            "ifname": _str(details.get("ifname")) or None,
            "ipv4": [{"ip": _str(x.get("ip")), "mask": _str(x.get("mask"))} for x in ipv4],
            "gateway": _str(info.get("gateWay")) or None,
            "dns": [x for x in (_str(info.get("dnsAddrs")), _str(info.get("dnsAddrs1"))) if x],
            "mac": _str(info.get("mac")) or None, "mtu": _int(info.get("mtu")), "link": _int(info.get("link")),
            "status": _int(info.get("status")), "uptime_s": _int(info.get("uptime")),
            "ipv6_type": _str(v6.get("wanType")) or None}


WAN_MODES = {"pppoe": "PPPoE", "dhcp": "DHCP", "static": "static address", "dhcpv6": "DHCPv6"}


def _wan_port(r: Router) -> dict:
    """The WAN port: {"link": True / False / None, "speed_mbps": int or None, "errors": [...]} from xqnetwork/wan_link
    `link` (1 when a cable has link) and xqnetwork/get_wan_status `ipv4.wanSpeed` (Mbit/s), both read live on RN06
    2.0.83. A failed read leaves its part None; AuthRequired and Unreachable go up."""
    out = {"link": None, "speed_mbps": None, "errors": []}
    try:
        out["link"] = {1: True, 0: False}.get(_int(r.call("xqnetwork/wan_link").get("link")))
    except RouterError as e:
        if isinstance(e, (AuthRequired, Unreachable)):
            raise
        out["errors"].append(str(e))
    try:
        out["speed_mbps"] = _int(_obj(r.call("xqnetwork/get_wan_status"), "ipv4", "xqnetwork/get_wan_status")
                                 .get("wanSpeed"))
    except RouterError as e:
        if isinstance(e, (AuthRequired, Unreachable)):
            raise
        out["errors"].append(str(e))
    return out


PS_MODES = {1: "fixed WAN port", 2: "WAN/LAN auto-sensing", 3: "all ports LAN (no WAN)"}


def _ps_wan(r: Router) -> dict:
    """The WAN port role: misystem/get_ps_service service=wan (read live on RN06 2.0.61: {"wan": {"wan_label": "-1",
    "mode": 2, "wan_port": -1}}; mode 1 fixed port, 2 auto-sensing, 3 all ports LAN; wan_port -1 none chosen;
    without `service` it answers code 1523)."""
    ep = "misystem/get_ps_service"
    w = _obj(r.call(ep, query={"service": "wan"}), "wan", ep)
    mode, port, label = _int(w.get("mode")), _int(w.get("wan_port")), _str(w.get("wan_label"))
    return {"mode": mode, "mode_name": PS_MODES.get(mode), "port": port if port and port > 0 else None,
            "label": label if label and label != "-1" else None}


def _ps_map(r: Router) -> list:
    """Every port and its role: misystem/get_ps_map (read live on RN06 2.0.61: {"ports": [{"port": "1", "index": "1",
    "label": "1", "speed": "1G", "service": "LAN"}, ...]}; `port` is a string there)."""
    ep = "misystem/get_ps_map"
    out = []
    for x in _items(r.call(ep), "ports", ep):
        port = _int(x.get("port"))
        if port is None:
            raise RouterError("%s: unexpected reply (a port without a number)" % ep)
        out.append({"port": port, "label": _str(x.get("label")) or str(port), "speed": _str(x.get("speed")) or None,
                    "service": _str(x.get("service")) or None})
    return out


def _ps_text(ps: dict | None, ports: list | None) -> list:
    """The `wan port` / `ports` lines for the WAN port role."""
    lines = []
    if ps is not None:
        lines.append("WAN port: %s%s" % (
            "port %s (%s)" % (ps["port"], ps["label"] or ps["port"]) if ps["port"] else "none chosen",
            ", %s (mode %s)" % (ps["mode_name"] or "unknown mode", _str(ps["mode"]) or "?")))
    if ports is not None:
        lines.append("roles:    " + "  ".join("%s %s%s" % (p["label"], p["service"] or "?", " " + p["speed"]
                                                          if p["speed"] else "") for p in ports))
    return lines


def _port_text(p: dict) -> str:
    """"link up, 1000 Mbit/s" / "no link (cable or modem)" / "not reported"."""
    if p["link"] is False:
        return "no link (no cable, or the device at the other end is off)"
    if p["link"] is None and p["speed_mbps"] is None:
        return "not reported"
    return ", ".join(x for x in ("link up" if p["link"] else "link not reported",
                                 "%d Mbit/s" % p["speed_mbps"] if p["speed_mbps"] else "") if x)


def _wan_up(data: dict):
    """True / False / None from `link` (wan_info) or `status` (pppoe_status: 2 is what a working connection reports)."""
    if data.get("link") is not None:
        return data["link"] == 1
    if data.get("status") is not None:
        return data["status"] == 2
    return None


def _host_number(v, net) -> str | None:
    """A DHCP range end as an address: the router may report a host number (100) or an address."""
    if v in (None, ""):
        return None
    try:
        return str(ipaddress.IPv4Address(_str(v)))
    except ValueError:
        n = _int(v)
        return str(net.network_address + n) if n is not None and net is not None else _str(v)


def lan_info(r: Router, auto: bool = True) -> dict:
    """The LAN address and DHCP pool (xqnetwork/lan_info and lan_dhcp; the reply keys are tolerated in a few shapes,
    see docs/API-NOTES.md)."""
    ep = "xqnetwork/lan_info"
    d = r.call(ep, auto=auto)
    info = d.get("info") if isinstance(d.get("info"), dict) else d
    v4 = info.get("ipv4") if isinstance(info.get("ipv4"), list) else [info]
    first = next((x for x in v4 if isinstance(x, dict) and (x.get("ip") or x.get("address"))), {})
    ip, mask = _str(first.get("ip") or first.get("address")), _str(first.get("mask"))
    try:
        iface = ipaddress.IPv4Interface("%s/%s" % (ip, mask)) if ip and mask else None
    except ValueError:
        iface = None
    net = iface.network if iface else None
    out = {"ip": ip or None, "mask": mask or None, "prefix": net.prefixlen if net else None,
           "network": str(net) if net else None, "mac": _str(info.get("mac")) or None, "dhcp": None}
    try:
        dd = r.call("xqnetwork/lan_dhcp", auto=auto)
    except RouterError as e:
        if isinstance(e, (AuthRequired, Unreachable)):
            raise
        return out
    dh = next((dd[k] for k in ("info", "lan", "dhcp") if isinstance(dd.get(k), dict)), dd)
    end = dh.get("endip") or dh.get("end")
    if end in (None, "") and _int(dh.get("start")) is not None and _int(dh.get("limit")) is not None:
        end = _int(dh.get("start")) + _int(dh.get("limit")) - 1  # RN06 2.0.83 reports start and limit, no end
    out["dhcp"] = {"enabled": _int(dh.get("ignore"), 0) == 0 if "ignore" in dh else None,
                   "start": _host_number(dh.get("startip") or dh.get("start"), net), "end": _host_number(end, net),
                   "lease": _str(dh.get("leasetime")) or None}
    return out


def lan(r: Router, args) -> tuple:
    if args.action == "set":
        from . import setup
        return setup.lan_set(r, args)
    d = dict(router=r.url, **lan_info(r))
    dh = d["dhcp"]
    lines = ["address:  %s/%s (network %s)" % (d["ip"] or "?", d["prefix"] if d["prefix"] is not None else "?",
                                                d["network"] or "?"),
             "mask:     %s" % (d["mask"] or "?")]
    if dh:
        lines.append("dhcp:     %s, %s - %s%s" % ("on" if dh["enabled"] in (True, None) else "off", dh["start"] or "?",
                                                 dh["end"] or "?", ", lease %s" % dh["lease"] if dh["lease"] else ""))
    return lines, d, 0


MODE_NAMES = {0: "router", 1: "wireless relay", 2: "wired access point", 3: "mesh node (wired)",
              4: "mesh node (wireless)"}  # published values, unverified except 0


def mode(r: Router, args) -> tuple:
    info = r.public("xqsystem/init_info")
    nodes = _topo_nodes(r.public("misystem/topo_graph"))
    main = nodes[0] if nodes else {}
    m = main.get("mode")
    standalone = len(nodes) <= 1
    name = MODE_NAMES.get(m, "mode %s" % m if m is not None else None)
    if m == 0 and standalone:
        role = "standalone router: not part of a mesh (no satellites)"
    elif m == 0:
        role = "main router of a mesh with %d satellite(s)" % (len(nodes) - 1)
    else:
        role = name or "unknown"
    data = {"router": r.url, "mode": m, "mode_name": name, "mode_source": "published values (0 = router verified)",
            "mesh_nodes": len(nodes), "standalone": standalone,
            "mesh_supported": None if info.get("isSupportMesh") is None else _int(info.get("isSupportMesh")) == 1,
            "role": role, "initialised": _int(info.get("inited")) == 1 if info.get("inited") is not None else None}
    return ["role:     %s" % role, "mode:     %s" % (name or "?"),
            "mesh:     %d node(s)%s" % (len(nodes), "" if not standalone else " (not part of a mesh)")], data, 0


def init(r: Router, args) -> tuple:
    from . import setup
    return setup.init_status(r, args) if args.init_mode == "status" else setup.init_run(r, args)


def routers(r: Router, args) -> tuple:
    action = args.action or "list"
    reg = client.load_registry()
    if action == "list":
        known = _known_routers()
        lines = ["%-14s %-28s %-6s %-7s %s" % ("NAME", "ADDRESS", "PASSWD", "SESSION", "NOTE")] + [
            "%-14s %-28s %-6s %-7s %s" % (e["name"] or "-", e["url"] or e["key"] + "?", "file" if e["password_file"]
                                         else "-", "saved" if e["session"] else "-", e["note"] or "") for e in known]
        return (lines if known else ["no routers known: `xiaomi-router routers add NAME URL`"],
                {"routers": known}, 0)
    if action == "add":
        if not client.NAME_RE.fullmatch(args.name or ""):
            raise UsageError("NAME is a letter followed by up to 31 letters, digits, '-' or '_'")
        if args.name in reg:
            raise RouterError("%s is already %s; `routers rm %s` first" % (args.name, reg[args.name]["url"], args.name))
        note = args.note or ""
        if len(note) > 120 or any(not c.isprintable() for c in note):
            raise UsageError("--note must be at most 120 printable characters")
        url = client.normalize_router(args.url)
        reg[args.name] = {"url": url, "note": note}
        client.save_registry(reg)
        return ["added %s -> %s" % (args.name, url)], {"name": args.name, "url": url, "note": note}, 0
    if args.name not in reg:
        raise RouterError("no router named %s" % args.name)
    gone = reg.pop(args.name)
    client.save_registry(reg)
    return ["removed %s (%s); its password file and session files are not touched" % (args.name, gone["url"])], \
        {"removed": args.name, "url": gone["url"]}, 0


LABEL_MAX = 32


def label(r: Router, args) -> tuple:
    """Local names for MACs (labels.json on this machine; nothing is sent to a router): list | MAC NAME | rm MAC.
    --dry-run only shows what would change."""
    words = list(getattr(args, "words", None) or [])
    labels = client.load_labels()
    if words in ([], ["list"]):
        rows = sorted(((m, _str(v)) for m, v in labels.items()), key=lambda kv: (kv[1].lower(), kv[0]))
        lines = ["%-17s %s" % ("MAC", "LABEL")] + ["%-17s %s" % kv for kv in rows]
        return (lines if rows else ["no labels yet: `xiaomi-router label MAC NAME`"],
                {"labels": [{"mac": m, "label": v} for m, v in rows], "file": client.labels_path()}, 0)
    if len(words) != 2:
        raise UsageError("usage: label [list] | label MAC NAME | label rm MAC")
    rm = words[0] == "rm"
    mac = _mac_norm(words[1] if rm else words[0])
    if mac is None:
        raise UsageError("%r is not a MAC address (six octets, like 02:00:00:00:00:01)" % (words[1] if rm else words[0]))
    prev = labels.get(mac)
    if rm:
        if prev is None:
            raise RouterError("no label for %s" % mac)
        name, new = None, {m: v for m, v in labels.items() if m != mac}
        summary = "remove the label %s of %s" % (_str(prev), mac)
    else:
        name = words[1].strip()
        if not name or len(name) > LABEL_MAX or any(not c.isprintable() for c in name):
            raise UsageError("NAME must be 1-%d printable characters" % LABEL_MAX)
        new = dict(labels)
        new[mac] = name
        summary = "label %s as %s%s" % (mac, name, " (was %s)" % _str(prev) if prev is not None else "")
    data = {"mac": mac, "label": name, "previous": prev, "file": client.labels_path(), "applied": False}
    lines = ["plan: %s in %s (this machine only)" % (summary, client.labels_path())]
    if getattr(args, "dry_run", False):
        data["dry_run"] = True
        return lines + ["dry run: nothing written"], data, 0
    client.save_labels(new)
    ok = client.load_labels().get(mac) == name
    data.update(applied=True, verified=ok)
    return lines + [("verified: labels.json has %s" % ("%s = %s" % (mac, name) if name else "no label for %s" % mac))
                    if ok else "NOT VERIFIED: labels.json does not show the change"], data, 0 if ok else 1


def wan(r: Router, args) -> tuple:
    if getattr(args, "action", None) in ("static", "port"):
        from . import setup
        return setup.wan_static(r, args) if args.action == "static" else setup.wan_port(r, args)
    # pppoe_status first (the RN06 web UI uses it); when the router answers it with an error, wan_info
    try:
        data = _wan_pppoe_status(r)
    except RouterError as e:
        if isinstance(e, (AuthRequired, Unreachable)):
            raise
        try:
            data = _wan_info(r)
        except RouterError as e2:
            if isinstance(e2, (AuthRequired, Unreachable)):
                raise
            raise RouterError("%s; %s" % (e, e2))
        data["fallback_from"] = str(e)
    data = dict(router=r.url, **data)
    data["mode"] = WAN_MODES.get((data["type"] or "").lower(), data["type"])
    # `status` (pppoe_status / get_wan_status) says whether the WAN has an address (2: connected; 0 only "no address"),
    # not whether a cable has link: the physical link is xqnetwork/wan_link's (`port`)
    data["connected"] = _wan_up(data)
    data["port"] = _wan_port(r)
    data["link_state"] = {True: "up", False: "down", None: None}[data["port"]["link"]]
    lines = ["mode:     %s" % (data["mode"] or "?"),
             "type:     %s%s" % (data["type"] or "?", "  (%s)" % data["ifname"] if data["ifname"] else ""),
             "address:  %s" % (", ".join("%s/%s" % (x["ip"], x["mask"]) for x in data["ipv4"]) or "none"),
             "gateway:  %s%s" % (data["gateway"] or "-", "  (ISP side)" if data["gateway"] else ""), "dns:      %s" % (", ".join(data["dns"]) or "-"),
             "status:   %s%s%s" % (_str(data["status"]) or "?", {True: " (connected)", False: " (not connected: no "
                                                                   "address yet)", None: ""}[data["connected"]],
                                   "   uptime %s" % _duration(data["uptime_s"]) if data["uptime_s"] else ""),
             "port:     %s" % _port_text(data["port"])]
    return lines, data, 0


def wifi(r: Router, args) -> tuple:
    if getattr(args, "action", None) == "set":
        from . import admin
        return admin.wifi_set(r, args)
    ep = "xqnetwork/wifi_detail_all"
    reply = r.call(ep)
    out = []
    for w in _items(reply, "info", ep):
        ch = w.get("channelInfo") if isinstance(w.get("channelInfo"), dict) else {}
        channel = _int(ch.get("channel"), _int(w.get("channel")))
        out.append({"ifname": _str(w.get("ifname")), "ssid": _str(w.get("ssid")),
                    "enabled": _int(w.get("status")) == 1 if w.get("status") is not None else None,
                    "band": ("2.4G" if channel <= 14 else "5G/6G") if channel else None, "channel": channel,
                    "bandwidth": _str(ch.get("bandwidth", w.get("bandwidth"))) or None,
                    "encryption": _str(w.get("encryption")) or None,
                    "hidden": _int(w.get("hidden")) == 1 if w.get("hidden") is not None else None,
                    "txpwr": _str(w.get("txpwr")) or None,
                    "password_set": bool(w.get("password") or w.get("pwd") or w.get("key"))})
    lines = ["%-6s %-24s %-4s %-6s %-8s %s" % ("IF", "SSID", "ON", "BAND", "CHANNEL", "SECURITY")] + [
        "%-6s %-24s %-4s %-6s %-8s %s%s" % (w["ifname"], w["ssid"][:24],
                                          {True: "yes", False: "no"}.get(w["enabled"], "?"),
                                          w["band"] or "-", _str(w["channel"]) or "-", w["encryption"] or "-",
                                          "  (password set, not shown)" if w["password_set"] else "")
        for w in out]
    return lines, {"router": r.url, "band_steering": _int(reply.get("bsd")) == 1 if "bsd" in reply else None,
                   "networks": out}, 0


# --- port forwarding --------------------------------------------------------------

def _pf_rule(x: dict, kind: str) -> dict:
    dest = x.get("dest") if isinstance(x.get("dest"), dict) else {}
    rule = {"name": _str(x.get("name")), "type": kind,
            "proto": PROTO_NAME.get(_int(x.get("proto")), _str(x.get("proto"))),
            "dest_ip": _str(x.get("destip") or dest.get("ip") or x.get("ip")) or None}
    src = x.get("srcport")
    if kind == "port":
        rule["port"] = _int(src if src is not None else x.get("sport"))
        rule["dest_port"] = _int(x.get("destport") or dest.get("port") or x.get("dport"))
    else:
        f, t = x.get("fport"), x.get("tport")
        if isinstance(src, dict):
            f = f if f is not None else next((src[k] for k in ("f", "from", "fport", "start") if k in src), None)
            t = t if t is not None else next((src[k] for k in ("t", "to", "tport", "end") if k in src), None)
        elif isinstance(src, str) and "-" in src:
            f, t = (src.split("-", 1) + [None])[:2] if f is None else (f, t)
        rule["port"], rule["to_port"] = _int(f), _int(t)
    return rule


PF = "xqsystem"  # port forwarding module on RN06 2.0.83 (verified live); older firmware used xqnetwork


def _module(r: Router, page: str, name: str, default: str) -> str:
    """The API module (xqsystem / xqnetwork) that the router's own page uses for `name`: read from the page's code
    once per run, else `default`. Firmware versions put the same calls in different modules."""
    cache = r.__dict__.setdefault("_modules", {})
    if (page, name) not in cache:
        found = None
        try:
            m = re.search(r"/api/([a-z]+)/%s\b" % re.escape(name), r.page(page))
            found = m.group(1) if m else None
        except RouterError as e:
            if isinstance(e, (AuthRequired, Unreachable)):
                raise
        cache[(page, name)] = found or default
    return cache[(page, name)]


def _pf_mod(r: Router) -> str:
    return _module(r, "prosetting/nat", "portforward", PF)


def _dhcp_mod(r: Router) -> str:
    return _module(r, "setting/lannetset", "macbind_info", "xqnetwork")
APPLY_WARNING = ("redirect_apply restarts the router firewall: connections through the router (SSH, VPN, calls, "
                 "downloads) drop for about 20 s")


def _pf_list(r: Router) -> dict:
    PF = _pf_mod(r)
    ep = PF + "/portforward"
    single = r.call(ep, query={"ftype": 1})
    ranged = r.call(ep, query={"ftype": 2})
    rules = [_pf_rule(x, "port") for x in _items(single, "list", ep + "?ftype=1")] + \
        [_pf_rule(x, "range") for x in _items(ranged, "list", ep + "?ftype=2")]
    return {"status": _int(single.get("status")), "lanmask": single.get("lanmask"), "rules": rules}


def _pf_text(x: dict) -> str:
    src = "%s-%s" % (x["port"], x["to_port"]) if x["type"] == "range" else _str(x["port"])
    dst = "%s:%s" % (x["dest_ip"], x["dest_port"]) if x.get("dest_port") else _str(x["dest_ip"])
    return "%-20s %-5s %11s -> %s" % (x["name"][:20], x["proto"], src, dst)


def _pf_short(x: dict) -> str:
    return " ".join(_pf_text(x).split())


def _only_change(before: list, after: list, added=(), removed=()) -> str | None:
    """None when `after` is exactly `before` plus `added` minus `removed` (as sets of whole records), else what
    differs: a write must not change anything else."""
    def keys(items):
        return sorted(json.dumps(x, sort_keys=True) for x in items)
    want = keys(before)
    for x in removed:
        want.remove(json.dumps(x, sort_keys=True))
    want = sorted(want + keys(added))
    got = keys(after)
    if got == want:
        return None
    gone = [k for k in want if k not in got]
    new = [k for k in got if k not in want]
    return "other entries changed too (missing: %s; unexpected: %s)" % (
        "; ".join(gone[:3]) or "none", "; ".join(new[:3]) or "none")


def _overlap(a: str, b: str) -> bool:
    return a == b or "both" in (a, b)


def _settled(read, applied: bool, hint: str = "check with `xiaomi-router portfwd list`",
             wait: float | None = None) -> tuple:
    """Run the read-back `read()` -> (ok, detail); after a change the router may not answer, or answer HTTP 5xx, for a
    while (redirect_apply ~20 s, a Wi-Fi restart longer), so retry on Unreachable and NotReady for up to SETTLE (or
    `wait`) seconds, then report "not verified" with `hint` instead of failing."""
    deadline = time.monotonic() + ((SETTLE if wait is None else wait) if applied else 0)
    while True:
        try:
            return read()
        except (Unreachable, client.NotReady) as e:
            if time.monotonic() >= deadline:
                return False, "applied, but the router did not answer the read-back (%s); %s" % (e, hint)
            time.sleep(POLL)


def _redirect_apply(r: Router) -> dict:
    PF = _pf_mod(r)
    """redirect_apply; a dropped connection is expected while the firewall restarts (the request was sent)."""
    try:
        r.call(PF + "/redirect_apply", form={})
        return {"apply_answered": True}
    except Unreachable:
        return {"apply_answered": False}


def _pf_apply_steps(args, PF: str = "xqsystem") -> tuple:
    """(request lines, note) for the apply step of an add/rm."""
    if getattr(args, "no_apply", False):
        return [], "saved without applying (--no-apply): not active until `xiaomi-router portfwd apply`"
    return ["POST %s/redirect_apply" % PF], "WARNING: " + APPLY_WARNING


def _in_lan(r: Router, ip: str) -> None:
    """Refuse (nothing sent) a forward to an address outside the router's LAN (xqnetwork/lan_info address and mask);
    fail closed when the router does not report them."""
    lan = lan_info(r)
    if not lan["network"]:
        raise RouterError("the router did not report its LAN address and mask (xqnetwork/lan_info), so %s cannot be "
                          "checked against its LAN; nothing sent" % ip)
    net, addr = ipaddress.IPv4Network(lan["network"]), ipaddress.IPv4Address(ip)
    if addr not in net:
        raise UsageError("%s is outside the router's LAN %s (the router is %s); nothing sent" % (
            ip, lan["network"], lan["ip"]))
    if ip == lan["ip"]:
        raise UsageError("%s is the router's own LAN address, not a device; nothing sent" % ip)
    if net.prefixlen < 31 and addr in (net.network_address, net.broadcast_address):
        raise UsageError("%s is the %s address of the router's LAN %s, not a device; nothing sent" % (
            ip, "network" if addr == net.network_address else "broadcast", net))


RANGE_SOURCE = ("add_range_redirect is the router's own page's call (web/prosetting/nat, its addRange), verified live on "
                "RN06 2.0.61")


def _pf_add_range(r: Router, args, PF: str, apply_req: list, note: str, cur: dict, name: str, proto: str, port: int,
                  last: int, ip: str) -> tuple:
    """portfwd add NAME A-B IP: the router's page sends add_range_redirect name, proto, fport, tport, ip (in that
    order); the router maps A-B to the same ports on IP."""
    form = {"name": name, "proto": PROTO[proto], "fport": port, "tport": last, "ip": ip}
    plan = {"unit": _target(r),
            "summary": "forward %s ports %d-%d on the WAN to the same ports on %s (%s)" % (proto, port, last, ip, name),
            "requests": ["POST %s/add_range_redirect " % PF + " ".join("%s=%s" % kv for kv in form.items())]
            + apply_req, "note": note + ". " + RANGE_SOURCE,
            "rule": {"name": name, "proto": proto, "port": port, "to_port": last, "dest_ip": ip}}

    def apply():
        r.call(PF + "/add_range_redirect", form=form)
        return _redirect_apply(r) if apply_req else None

    def read():
        after = _pf_list(r)["rules"]
        found = [x for x in after if x["type"] == "range" and x["port"] == port and x["to_port"] == last
                 and x["proto"] == proto and x["dest_ip"] == ip]
        if not found:
            return False, "the router does not list a %s range %d-%d -> %s after the change" % (proto, port, last, ip)
        extra = _only_change(cur["rules"], after, added=found[:1])
        if extra:
            return False, "the router lists %s, but %s" % (_pf_short(found[0]), extra)
        return True, "the router lists " + _pf_short(found[0])
    return _write(args, plan, apply, lambda: _settled(read, bool(apply_req)))


def portfwd(r: Router, args) -> tuple:
    action = args.action or "list"
    if action == "list":
        cur = _pf_list(r)
        lines = [_pf_text(x) for x in cur["rules"]] or ["no port forwards"]
        return lines, dict(cur, router=r.url), 0
    if action == "apply":
        PF = _pf_mod(r)
        plan = {"unit": _target(r),
                "summary": "apply the saved port forwarding rules", "requests": ["POST %s/redirect_apply" % PF],
                "note": "WARNING: " + APPLY_WARNING}

        def apply():
            return _redirect_apply(r)

        def verify():
            return _settled(lambda: (True, "the router answers again and lists %d rule(s)"
                                     % len(_pf_list(r)["rules"])), True)
        return _write(args, plan, apply, verify)
    if action == "add":
        port, last = _port_spec(args.port, "PORT")
        if last is not None and args.to is not None:
            raise UsageError("--to is for a single port: a range %d-%d goes to the same ports on the LAN address (the "
                             "router maps them one to one)" % (port, last))
        to = _port(args.to if args.to is not None else args.port, "--to") if last is None else None
        ip, proto = _lan_ip(args.ip), args.proto
        name = args.name
        if not name or len(name) > 64 or any(not c.isprintable() for c in name):
            raise UsageError("NAME must be 1-64 printable characters")
        PF = _pf_mod(r)
        apply_req, note = _pf_apply_steps(args, PF)
        cur = _pf_list(r)
        unreadable = [x for x in cur["rules"] if x["port"] is None or x["proto"] not in PROTO or x["type"] == "range"
                      and (x.get("to_port") is None or x["to_port"] < x["port"])]
        if unreadable:  # an overlap cannot be ruled out: fail closed
            raise RouterError("the router lists %d rule(s) this CLI cannot read, so an overlap cannot be ruled out: "
                              "%s; nothing sent" % (len(unreadable), "; ".join(
                                  "'%s' (port %s%s, proto %s)" % (x["name"] or "no name", _str(x["port"]) or "?",
                                                                   "-%s" % (_str(x.get("to_port")) or "?")
                                                                   if x["type"] == "range" else "", x["proto"] or "?")
                                  for x in unreadable[:3])))
        hi = last or port
        clash = [x for x in cur["rules"] if _overlap(x["proto"], proto) and x["port"] is not None and
                 x["port"] <= hi and port <= (x.get("to_port") or x["port"])]
        what = "external port %d" % port if last is None else "external ports %d-%d" % (port, last)
        if clash:
            raise RouterError("%s/%s %s already forwarded: %s; nothing sent" % (
                what, proto, "is" if last is None else "overlap what is", "; ".join(_pf_short(x) for x in clash)))
        _in_lan(r, ip)
        if last is not None:
            return _pf_add_range(r, args, PF, apply_req, note, cur, name, proto, port, last, ip)
        form = {"name": name, "proto": PROTO[proto], "sport": port, "ip": ip, "dport": to}
        plan = {"unit": _target(r),
                "summary": "forward %s port %d on the WAN to %s:%d (%s)" % (proto, port, ip, to, name),
                "requests": ["POST %s/add_redirect " % PF + " ".join("%s=%s" % kv for kv in form.items())] + apply_req,
                "note": note, "rule": {"name": name, "proto": proto, "port": port, "dest_ip": ip, "dest_port": to}}

        def apply():
            r.call(PF + "/add_redirect", form=form)
            return _redirect_apply(r) if apply_req else None

        def read():
            after = _pf_list(r)["rules"]
            found = [x for x in after if x["type"] == "port" and x["port"] == port
                     and x["proto"] == proto and x["dest_ip"] == ip and x["dest_port"] in (to, None)]
            if not found:
                return False, ("the router does not list a %s rule for port %d -> %s:%d after the change"
                               % (proto, port, ip, to))
            extra = _only_change(cur["rules"], after, added=found[:1])
            if extra:
                return False, "the router lists %s, but %s" % (_pf_short(found[0]), extra)
            return True, "the router lists " + _pf_short(found[0])
        return _write(args, plan, apply, lambda: _settled(read, bool(apply_req)))
    # rm: a single rule by its port, a range by its first port (or as A-B)
    port, last = _port_spec(args.port, "PORT")
    PF = _pf_mod(r)
    apply_req, note = _pf_apply_steps(args, PF)
    cur = _pf_list(r)
    mine = [x for x in cur["rules"] if args.proto is None or x["proto"] == args.proto]
    match = [x for x in mine if x["port"] == port and (last is None or x["type"] == "range" and x["to_port"] == last)]
    if not match:
        inside = [x for x in mine if x["type"] == "range" and x["port"] is not None and
                  x["port"] < port <= (x["to_port"] or x["port"])] if last is None else []
        if inside:
            raise RouterError("port %d is inside the range %s, not its first port: a range is removed by its first port "
                              "(`portfwd rm %d`); nothing sent" % (port, _pf_short(inside[0]), inside[0]["port"]))
        raise RouterError("no port forward with external port%s %s%s; nothing sent" % (
            "" if last is None else "s", port if last is None else "%d-%d" % (port, last),
            "/" + args.proto if args.proto else ""))
    if last is None and args.proto is None and len({x["type"] for x in match}) > 1:
        rng = next(x for x in match if x["type"] == "range")
        raise UsageError("port %d starts both a single rule and a range, under different protocols: %s. Say which: "
                         "--proto, or `portfwd rm %d-%s` for the range; nothing sent" % (
                             port, "; ".join(_pf_short(x) for x in match), port, _str(rng["to_port"]) or "B"))
    pairs = []
    for x in match:
        p = PROTO.get(x["proto"])
        if (port, p) not in pairs:
            pairs.append((port, p))
    plan = {"unit": _target(r),
            "summary": "remove %d port forward(s): %s" % (len(match), "; ".join(_pf_short(x) for x in match)),
            "requests": ["POST %s/delete_redirect port=%d%s" % (PF, p, " proto=%s" % pr if pr else "")
                         for p, pr in pairs] + apply_req, "note": note, "rules": match}

    def apply():
        for p, pr in pairs:
            if not (isinstance(p, int) and 1 <= p <= 65535):  # port 0 or none deletes EVERY rule on the router
                raise RouterError("refusing %s/delete_redirect without a valid port" % PF)
            form = {"port": p}
            if pr:
                form["proto"] = pr
            r.call(PF + "/delete_redirect", form=form)
        return _redirect_apply(r) if apply_req else None

    def read_gone():
        after = _pf_list(r)["rules"]
        left = [x for x in after if any(x["port"] == m["port"] and x["proto"] == m["proto"]
                                      and x["type"] == m["type"] for m in match)]
        if left:
            return False, "still listed: " + "; ".join(_pf_short(x) for x in left)
        extra = _only_change(cur["rules"], after, removed=match)
        return (False, "the rule(s) for port %d are gone, but %s" % (port, extra)) if extra else \
            (True, "the rule(s) for port %d are gone" % port)
    return _write(args, plan, apply, lambda: _settled(read_gone, bool(apply_req)))


# --- router pages (debug) ------------------------------------------------------------

PAGES = ("home", "prosetting/nat", "prosetting/upnp", "prosetting/dmz", "prosetting/ddns")
_API_REF = re.compile(r"/api/([A-Za-z0-9_]+/[A-Za-z0-9_]+)")
_API_KEY = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*:\s*['\"][^'\"]*?/api/([A-Za-z0-9_]+/[A-Za-z0-9_]+)")


_SECRET = re.compile(r"stok=[^/\s'\"&)?;]+|\b[0-9a-fA-F]{32,}\b")
# a quoted value under a key that names a secret, as page code writes it inline: "password":"...", pwd5g: '...'
# (the Wi-Fi settings page embeds every network's password in its `wifiinfo` JSON)
# quotes as page code writes them: plain, backslash-escaped (JSON inside a JS string), &quot; (HTML), backticks;
# bounded so a long identifier stays linear
_SECRET_PAIR = re.compile(r"""(?i)((?:\\?["']|&quot;)?)(\b[A-Za-z0-9_-]{0,40}(?:pass|pwd|psk|token|secret|"""
                          r"""(?<![a-z])key|(?-i:Key)|wpakey|wepkey)"""
                          r"""[A-Za-z0-9_-]{0,40})\1(\s*[:=]\s*)(\\?["'`]|&quot;)((?:\\.|(?!\4)[^\\\n]){0,2000}?)\4""")


_ENDPOINT_VALUE = re.compile(r"(?:/cgi-bin/luci(?:/;stok=[^/'\"\s]*)?)?/api/[A-Za-z0-9_]+/[A-Za-z0-9_]+(?:\?[^'\"\s]*)?")


def _mask_pair(m) -> str:
    value = m.group(5)
    if not value or _ENDPOINT_VALUE.fullmatch(value):
        return m.group(0)  # empty ("not set") or the whole value one of the router's endpoint paths: nothing secret
    q = m.group(1)
    return q + m.group(2) + q + m.group(3) + m.group(4) + "***" + m.group(4)


def mask(text: str) -> str:
    """Session tokens (`stok=...`), long hex keys and quoted values under secret-named keys (`"password":"..."`)
    replaced: page code is shown only through this."""
    text = _SECRET_PAIR.sub(_mask_pair, text)
    return _SECRET.sub(lambda m: "stok=***" if m.group(0).startswith("stok=") else "***", text)


def _grep(html: str, pattern, context: int, chars: int = 300) -> list:
    """[{line, text, match}] for every line matching, with `context` lines around. A long (minified) line gives one
    entry per match, `chars` characters each side, with its column (`col`). Always masked."""
    lines = mask(html).splitlines()
    hits = [i for i, ln in enumerate(lines) if pattern.search(ln)][:50]
    shown, out, n = set(), [], 0
    for i in hits:
        for j in range(max(0, i - context), min(len(lines), i + context + 1)):
            if j in shown:
                continue
            shown.add(j)
            ln = lines[j]
            if len(ln) <= 2 * chars:
                out.append({"line": j + 1, "text": _clean(ln), "match": j == i or bool(pattern.search(ln))})
                continue
            found = list(pattern.finditer(ln))
            if not found:
                out.append({"line": j + 1, "text": _clean(ln[:chars]) + "...", "match": False})
            for m in found[:max(0, 50 - n)]:
                c = m.start()
                out.append({"line": j + 1, "col": c + 1, "match": True,
                            "text": ("..." if c > chars else "") + _clean(ln[max(0, c - chars):m.end() + chars]) +
                                    ("..." if m.end() + chars < len(ln) else "")})
                n += 1
    return sorted(out, key=lambda x: (x["line"], x.get("col", 0)))


_SCRIPT = re.compile(r"""<script\b[^>]*\bsrc=["']?/(static/js/[A-Za-z0-9_-][A-Za-z0-9._-]*\.js)""", re.I)
_CHUNKS = re.compile(r"""["']static/js/["']\s*\+\s*\w+\s*\+\s*["']\.["']\s*\+\s*\{([^{}]{1,20000})\}""")
_CHUNK = re.compile(r"""["']?(\d{1,4})["']?\s*:\s*["']([0-9a-f]{6,64})["']""")
FETCH_MAX_FILES = 200
FETCH_MAX_TOTAL = 64 << 20


def _fetch_init(r: Router, out_dir: str) -> tuple:
    """/init.html, the scripts it loads and every chunk of the webpack manifest's map, saved (never run) into the
    new directory `out_dir` (700, files 600). ([(name, size)], whether a manifest was found)."""
    if os.path.lexists(out_dir):
        raise UsageError("--fetch: %s already exists; give a new directory" % out_dir)
    html = r.public_file("/init.html")
    paths = list(dict.fromkeys(_SCRIPT.findall(html.decode("utf-8", "replace"))))
    files, total = [("init.html", html)], len(html)
    manifest = None
    i = 0
    while i < len(paths):
        path = paths[i]
        i += 1
        if len(files) >= FETCH_MAX_FILES:
            raise RouterError("--fetch: more than %d files; stopped, nothing saved" % FETCH_MAX_FILES)
        body = r.public_file("/" + path)
        total += len(body)
        if total > FETCH_MAX_TOTAL:
            raise RouterError("--fetch: more than %d MiB in all; stopped, nothing saved" % (FETCH_MAX_TOTAL >> 20))
        files.append((path.rsplit("/", 1)[1], body))
        if manifest is None and path.rsplit("/", 1)[1].startswith("manifest."):
            manifest = body.decode("utf-8", "replace")
            for block in _CHUNKS.findall(manifest):
                for cid, digest in _CHUNK.findall(block):
                    chunk = "static/js/%s.%s.js" % (cid, digest)
                    if chunk not in paths:
                        paths.append(chunk)
    os.makedirs(out_dir, mode=0o700)
    for name, body in files:
        fd = os.open(os.path.join(out_dir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(body)
    return [(name, len(body)) for name, body in files], manifest is not None


def endpoints(r: Router, args) -> tuple:
    """The api/MODULE/METHOD paths a page of the router's own web UI references (with the session)."""
    init = getattr(args, "init", False)
    if init:
        from .setup import INIT_PAGES
    pages = args.pages or list(INIT_PAGES if init else PAGES)
    out, lines = [], []
    pattern = None
    chars = getattr(args, "chars", 300)
    if getattr(args, "grep", None) is not None:
        try:
            pattern = re.compile(args.grep)
        except re.error as e:
            raise UsageError("--grep is not a valid regular expression: %s" % e)
        if not 0 <= args.context <= 20:
            raise UsageError("--context must be 0 to 20")
        if not 20 <= chars <= 5000:
            raise UsageError("--chars must be 20 to 5000")
    if getattr(args, "fetch", None):
        if not init or args.pages:
            raise UsageError("--fetch goes with --init and no PAGE: it saves the factory wizard's own files")
        saved, manifest = _fetch_init(r, args.fetch)
        data = {"router": r.url, "dir": args.fetch, "files": [{"name": n, "bytes": b} for n, b in saved],
                "manifest": manifest}
        lines.append("saved %d file(s), %d bytes, to %s (never run them)%s" % (
            len(saved), sum(b for _, b in saved), args.fetch, "" if manifest else
            "; no webpack manifest in /init.html, so no chunks"))
        lines += ["  %-48s %9d" % kv for kv in saved]
        if pattern is not None:
            found_all = []
            for n, _ in saved:
                with open(os.path.join(args.fetch, n), encoding="utf-8", errors="replace") as f:
                    found = _grep(f.read(), pattern, args.context, chars)
                if found:
                    found_all.append({"file": n, "grep": args.grep, "lines": found})
                    lines.append("%s: %d match(es)" % (n, len([x for x in found if x["match"]])))
                    lines += ["%5d%s%s %s" % (x["line"], ":%d" % x["col"] if "col" in x else "",
                                              ":" if x["match"] else "-", x["text"]) for x in found]
            data["grep"] = found_all
        return lines, data, 0
    for page in pages:
        page = page.strip("/")
        if page.startswith("web/"):
            page = page[4:]
        if not re.match(r"^[a-z0-9_]+(/[a-z0-9_]+)*$", page):
            raise UsageError("PAGE must look like prosetting/nat or home")
        try:
            html = r.public_page(page) if init else r.page(page)
        except RouterError as e:
            if isinstance(e, (AuthRequired, Unreachable)):
                raise
            out.append({"page": page, "error": str(e), "endpoints": []})
            lines.append("web/%s: %s" % (page, e))
            continue
        if pattern is not None:
            found = _grep(html, pattern, args.context, chars)
            out.append({"page": page, "grep": args.grep, "lines": found})
            lines.append("web/%s: %d matching line(s)" % (page, len({x["line"] for x in found if x["match"]})))
            lines += ["%5d%s%s %s" % (x["line"], ":%d" % x["col"] if "col" in x else "", ":" if x["match"] else "-",
                                      x["text"]) for x in found]
            continue
        html = mask(html)
        names = {}
        for key, ep in _API_KEY.findall(html):
            names.setdefault(ep, key)
        eps = sorted(set(_API_REF.findall(html)))
        out.append({"page": page, "endpoints": [{"api": ep, "name": names.get(ep)} for ep in eps]})
        lines.append("web/%s:" % page)
        lines += ["  %-36s %s" % (ep, names.get(ep) or "") for ep in eps] or ["  (no api/... references)"]
    return lines, {"router": r.url, "pages": out}, 0


# --- DHCP reservations ------------------------------------------------------------

def _dhcp_list(r: Router) -> list:
    ep = _dhcp_mod(r) + "/macbind_info"
    return [{"name": _str(x.get("name")), "mac": _str(x.get("mac")).upper(), "ip": _str(x.get("ip"))}
            for x in _items(r.call(ep), "list", ep)]


def _next_free_ip(r: Router, reserved: list) -> str:
    """The lowest unused host address of the LAN (from .2 up), skipping the router, reservations, addresses seen in
    the device list and the DHCP pool."""
    lan = lan_info(r)
    if not lan["ip"] or not lan["mask"]:
        raise RouterError("--auto: the router did not report its LAN address; pass the IP")
    net = ipaddress.IPv4Interface("%s/%s" % (lan["ip"], lan["mask"])).network
    used = {lan["ip"]} | {x["ip"] for x in reserved}
    ep = "misystem/devicelist"
    for d in _items(r.call(ep), "list", ep):
        for x in d.get("ip") or []:
            if isinstance(x, dict) and x.get("ip"):
                used.add(_str(x["ip"]))
    pool = lan["dhcp"] or {}
    lo, hi = pool.get("start"), pool.get("end")
    try:
        lo, hi = ipaddress.IPv4Address(lo), ipaddress.IPv4Address(hi)
    except ValueError:
        lo = hi = None
    for h in list(net.hosts())[1:]:
        if str(h) in used or (lo is not None and lo <= h <= hi):
            continue
        return str(h)
    raise RouterError("--auto: no free address left in %s outside the DHCP pool" % net)


def dhcp(r: Router, args) -> tuple:
    action = args.action or "list"
    if action == "list":
        cur = _dhcp_list(r)
        lines = ["%-17s %-15s %s" % (x["mac"], x["ip"], x["name"]) for x in cur] or ["no DHCP reservations"]
        return lines, {"router": r.url, "reservations": cur}, 0
    mac = _mac(args.mac)
    DM = _dhcp_mod(r)
    cur = _dhcp_list(r)
    mine = [x for x in cur if x["mac"] == mac]
    if action == "add":
        if bool(args.ip) == bool(args.auto):
            raise UsageError("dhcp add needs either IP or --auto (the next free address)")
        ip = _lan_ip(args.ip) if args.ip else _next_free_ip(r, cur)
        name = args.name or ""
        if len(name) > 64 or any(not c.isprintable() for c in name):
            raise UsageError("--name must be at most 64 printable characters")
        if mine:
            raise RouterError("%s already has a reservation (%s); remove it first; nothing sent" % (mac, mine[0]["ip"]))
        taken = [x for x in cur if x["ip"] == ip]
        if taken:
            raise RouterError("%s is already reserved for %s; nothing sent" % (ip, taken[0]["mac"]))
        payload = json.dumps([{"mac": mac, "ip": ip, "name": name}], ensure_ascii=False)
        plan = {"unit": _target(r),
                "summary": "reserve %s for %s%s" % (ip, mac, " (%s)" % name if name else ""),
                "requests": ["POST %s/mac_bind data=" % DM + payload],
                "note": "the device gets the address at its next DHCP renewal (or reconnect)",
                "reservation": {"mac": mac, "ip": ip, "name": name}}

        def apply():
            r.call(DM + "/mac_bind", form={"data": payload})

        def verify():
            after = _dhcp_list(r)
            found = [x for x in after if x["mac"] == mac]
            if found and found[0]["ip"] == ip:
                extra = _only_change(cur, after, added=found[:1])
                return (False, "the router lists %s -> %s, but %s" % (mac, ip, extra)) if extra else \
                    (True, "the router lists %s -> %s" % (mac, ip))
            return False, "the router lists %s" % ("%s -> %s" % (mac, found[0]["ip"]) if found
                                                   else "no reservation for %s" % mac)
        return _write(args, plan, apply, verify)
    # rm
    if not mine:
        raise RouterError("no DHCP reservation for %s; nothing sent" % mac)
    plan = {"unit": _target(r),
            "summary": "remove the reservation %s -> %s%s" % (mac, mine[0]["ip"],
                                                               " (%s)" % mine[0]["name"] if mine[0]["name"] else ""),
            "requests": ["POST %s/mac_unbind mac=" % DM + mac], "reservation": mine[0]}

    def apply():
        r.call(DM + "/mac_unbind", form={"mac": mac})

    def verify():
        after = _dhcp_list(r)
        left = [x for x in after if x["mac"] == mac]
        if left:
            return False, "still listed: %s -> %s" % (mac, left[0]["ip"])
        extra = _only_change(cur, after, removed=mine[:1])
        return (False, "no reservation for %s any more, but %s" % (mac, extra)) if extra else \
            (True, "no reservation for %s any more" % mac)
    return _write(args, plan, apply, verify)


# --- UPnP -------------------------------------------------------------------------

def _upnp(r: Router) -> dict:
    ep = "xqsystem/upnp"
    d = r.call(ep)
    return {"enabled": _int(d.get("status")) == 1, "mappings": _clean(_items(d, "list", ep))}


def upnp(r: Router, args) -> tuple:
    action = args.action or "status"
    cur = _upnp(r)
    if action == "status":
        lines = ["UPnP: %s, %d mapping(s)" % ("on" if cur["enabled"] else "off", len(cur["mappings"]))] + [
            "  " + "  ".join("%s=%s" % (k, v) for k, v in m.items() if not isinstance(v, (dict, list)))
            for m in cur["mappings"]]
        return lines, dict(cur, router=r.url), 0
    want = action == "on"
    if cur["enabled"] == want:
        return (["UPnP is already %s; nothing sent" % action],
                {"router": r.url, "plan": None, "applied": False, "verified": True, "enabled": want}, 0)
    plan = {"unit": _target(r),
            "summary": "turn UPnP %s" % action,
            "requests": ["POST xqsystem/upnp_switch switch=%d" % (1 if want else 0)],
            "note": "devices on the LAN can open WAN ports through UPnP while it is on" if want else
            "port mappings that LAN devices opened through UPnP are dropped"}

    def apply():
        r.call("xqsystem/upnp_switch", form={"switch": 1 if want else 0})

    def verify():
        now = _upnp(r)["enabled"]
        return (now == want, "the router reports UPnP %s" % ("on" if now else "off"))
    return _write(args, plan, apply, verify)


# --- reboot -------------------------------------------------------------------------

def reboot(r: Router, args) -> tuple:
    wait = args.wait
    plan = {"unit": _target(r),
            "summary": "reboot %s" % r.url,
            "requests": ["GET xqsystem/reboot client=web"],
            "note": "Wi-Fi and wired LAN drop for a minute or two; mesh satellites lose their uplink meanwhile. "
                    + ("Then wait up to %d s for the router to go down and answer again." % wait if wait
                       else "Not waited for (--wait 0).")}

    def apply():
        try:
            r.call("xqsystem/reboot", query={"client": "web"})
            return {"answered": True}
        except Unreachable:
            return {"answered": False}  # it may already be restarting; the check below tells

    def verify():
        if not wait:
            return None, "not checked (--wait 0)"
        deadline, went_down, start = time.monotonic() + wait, False, time.monotonic()
        while time.monotonic() < deadline:
            try:
                r._json("xqsystem/init_info", "/cgi-bin/luci/api/xqsystem/init_info", timeout=min(5.0, POLL + 3))
                if went_down:
                    return True, "the router went down and answered again after %d s" % (time.monotonic() - start)
            except RouterError:
                went_down = True
            time.sleep(POLL)
        return False, ("the router did not answer again within %d s" % wait if went_down else
                       "the router kept answering for %d s; it did not restart (or restarted faster than the checks)"
                       % wait)
    return _write(args, plan, apply, verify)
