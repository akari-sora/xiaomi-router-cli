"""Finding things: unconfigured units nearby, Wi-Fi networks the router hears, one device's full picture, physical
ports, the whole topology, every Xiaomi unit in view (`units`) and which unit this host hangs off (`where`).
Read-only. Vendor names come from the IEEE registry cache (`oui update`), else a small built-in table: a guess."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import sys
import threading
import urllib.parse

from . import client, oui as O
from . import commands as C
from .client import Router
from .errors import AuthRequired, RouterError, Unreachable, UsageError

XIAOMI_OUI = O.XIAOMI_OUI  # the built-in table lives in oui.py (BUILTIN); the IEEE cache replaces it when present
FACTORY_SSID = "_minet_"  # the provisioning network of an unconfigured Xiaomi mesh unit: <hardware>_minet_<id>
# A factory unit's setup Wi-Fi ends in 4 hex digits (Xiaomi_XXXX, or <hardware>_minet_xxxx). On two RN06 units the WAN
# MAC was 44:F7:70:70 followed by those 4 digits: a guess from two data points, shown as such (wan_mac_guess).
SETUP_SSID = re.compile(r"(?:^Xiaomi_|_minet_)([0-9A-Fa-f]{4})$")
WAN_GUESS_NOTE = ("a guess: on two RN06 units the WAN MAC was 44:F7:70:70 followed by the 4 hex digits that end the "
                  "setup Wi-Fi name; label it to spot the unit in `where --arp` / `listen`")


def wan_mac_guess(ssid, hardware) -> str | None:
    """The guessed WAN MAC of an RN06 factory unit from its setup SSID (see SETUP_SSID), or None."""
    m = SETUP_SSID.search(ssid or "")
    hw = (hardware or ((ssid or "").split("_")[0] if FACTORY_SSID in (ssid or "").lower() else "")).upper()
    if not m or hw != "RN06":
        return None
    d = m.group(1).upper()
    return "44:F7:70:70:%s:%s" % (d[:2], d[2:])


def is_private_mac(mac: str) -> bool:
    """A locally administered address (bit 0x02 of the first octet): a random or virtual MAC, not a vendor's."""
    parts = C._mac_parts(mac)
    return bool(parts and parts[0] & 0x02)


def vendor(mac: str) -> dict:
    if is_private_mac(mac):
        return {"vendor": None, "guess": "private / randomized MAC (locally administered): no vendor information"}
    hit = O.lookup(mac)
    v = hit["vendor"]
    return {"vendor": v, "guess": v or ("unknown vendor (not in the IEEE registry cache)" if hit["source"] == "ieee"
                                        else "unknown vendor (not in the small OUI table; `xiaomi-router oui update` "
                                             "loads the IEEE registry)")}


def _mesh_nodes(info: dict) -> list:
    """The units init_info lists in `mesh_nodes` (unconfigured units nearby; a factory unit has inited 0)."""
    raw = info.get("mesh_nodes")
    if raw is not None and (not isinstance(raw, list) or not all(isinstance(x, dict) for x in raw)):
        raise RouterError("xqsystem/init_info: unexpected reply ('mesh_nodes' is not a list of objects)")
    nodes = [{"mac": C._str(x.get("mac")), "ssid": C._str(x.get("ssid")), "model": C._str(x.get("model")) or None,
              "hardware": C._str(x.get("hardware")) or None, "rssi": C._int(x.get("rssi")),
              "inited": C._int(x.get("inited"))} for x in (raw or [])]
    for n in nodes:
        n["factory"] = n["inited"] == 0
    return nodes


def candidates(r: Router, args) -> tuple:
    nodes = _mesh_nodes(r.public("xqsystem/init_info"))
    lines = ["%-17s %-22s %-8s %-6s %s" % ("MAC", "SSID", "HARDWARE", "RSSI", "STATE")] + [
        "%-17s %-22s %-8s %-6s %s" % (n["mac"], n["ssid"], n["hardware"] or "-", n["rssi"] if n["rssi"] is not None
                                      else "-", "factory (inited 0)" if n["factory"] else "configured")
        for n in nodes]
    return (lines if nodes else ["no unconfigured Xiaomi unit nearby (init_info lists none)"],
            {"router": r.url, "candidates": nodes}, 0)


def _mesh_macs(r: Router) -> list:
    """The MACs of this mesh's nodes: the satellites' devicelist entries and the main router's lan_info MAC (the
    devicelist's top-level `mac` is the asking host's, not the router's)."""
    d = r.call("misystem/devicelist")
    macs = [C._str(x.get("mac")) for x in C._items(d, "list", "misystem/devicelist") if C._int(x.get("isap"), 0)]
    own = C._main_mac(r)
    return macs + ([own] if own else [])


def nearby(r: Router, args) -> tuple:
    ep = "xqnetwork/wifi_list"
    items = C._items(r.call(ep), "list", ep)
    mine = [C._mac_parts(m) for m in _mesh_macs(r)]
    out = []
    for x in items:
        bssid, ssid = C._str(x.get("bssid")), C._str(x.get("ssid"))
        enc = C._str(x.get("encryption"))
        parts = C._mac_parts(bssid)
        n = {"ssid": ssid, "bssid": bssid, "band": C._str(x.get("band")) or None, "channel": C._int(x.get("channel")),
             "signal": C._int(x.get("signal")), "rssi": C._int(x.get("rssi")), "encryption": enc,
             "quality": C._int(x.get("quality")), "quality_max": C._int(x.get("quality_max")),
             "xiaomi": O.is_xiaomi(bssid),
             "open": enc.lower() in ("none", "open", ""),
             "mesh_member": bool(parts) and any(m and m[:5] == parts[:5] for m in mine)}
        n["factory"] = FACTORY_SSID in ssid.lower() or (n["xiaomi"] and n["open"])
        n["wan_mac_guess"] = wan_mac_guess(ssid, None) if n["factory"] else None
        out.append(n)
    out.sort(key=lambda n: -(n["rssi"] if n["rssi"] is not None else -999))
    shown = [n for n in out if (not args.xiaomi or n["xiaomi"]) and (not args.open or n["open"])]

    def flags(n):
        return ",".join(f for f, on in (("xiaomi", n["xiaomi"]), ("factory", n["factory"]), ("open", n["open"]),
                                        ("this-mesh", n["mesh_member"])) if on)
    lines = ["%-26s %-17s %-5s %-3s %-5s %-10s %s" % ("SSID", "BSSID", "BAND", "CH", "RSSI", "ENCRYPTION", "FLAGS")] + [
        "%-26s %-17s %-5s %-3s %-5s %-10s %s" % (n["ssid"][:26] or "(hidden)", n["bssid"], n["band"] or "-",
                                                  n["channel"] if n["channel"] is not None else "-",
                                                  n["rssi"] if n["rssi"] is not None else "-", n["encryption"][:10],
                                                  flags(n)) for n in shown]
    return (lines if shown else ["no matching network"],
            {"router": r.url, "total": len(out), "networks": shown, "filter": {"xiaomi": args.xiaomi,
                                                                              "open": args.open}}, 0)


def _resolve_name(ip: str) -> str | None:
    """Best effort reverse lookup (the system resolver, which may ask mDNS), cut off after 1.5 s."""
    box = []

    def go():
        try:
            box.append(socket.gethostbyaddr(ip)[0])
        except (OSError, ValueError):
            pass
    t = threading.Thread(target=go, daemon=True)
    t.start()
    t.join(1.5)
    return box[0] if box else None


def whois(r: Router, args) -> tuple:
    devs, nodes, source = C._snapshot(r)
    t = args.target.lower()
    mac = C._mac(args.target) if C.re.fullmatch(r"(?i)([0-9a-f]{2}[:-]){5}[0-9a-f]{2}", args.target) else None
    hits = [d for d in devs if (C._mac_parts(d["mac"]) == C._mac_parts(mac) if mac else
                                t in [x.lower() for x in d["ips"]] or t in d["name"].lower())]
    exact = [d for d in hits if t in [x.lower() for x in d["ips"]] or t == d["name"].lower()]
    hits = exact if len(exact) == 1 else hits
    if not hits:
        raise RouterError("no device matches %r" % args.target)
    if len(hits) > 1:
        raise RouterError("%d devices match %r: %s; use the IP or MAC" % (
            len(hits), args.target, ", ".join("%s (%s)" % (d["name"], ",".join(d["ips"]) or d["mac"]) for d in hits)))
    d = hits[0]
    reservation = next((x for x in C._dhcp_list(r) if C._mac_parts(x["mac"]) == C._mac_parts(d["mac"])), None)
    forwards = [x for x in C._pf_list(r)["rules"] if x["dest_ip"] in d["ips"]]
    lookup = _resolve_name(d["ips"][0]) if d["ips"] else None
    data = {"router": r.url, "device": d, "vendor": vendor(d["mac"]), "private_mac": is_private_mac(d["mac"]),
            "dhcp_reservation": reservation, "port_forwards": forwards, "name_lookup": lookup,
            "name_lookup_note": "reverse lookup from the machine running the CLI (best effort, may be empty)"}
    lines = ["name:        %s" % d["name"], "MAC:         %s (%s)" % (d["mac"], data["vendor"]["guess"]),
             "IP:          %s" % (", ".join(d["ips"]) or "-"),
             "connection:  %s%s" % (d["connection"] or "-", " via %s" % C._where(d) if d["parent"] or d["node"] else ""),
             "online:      %s" % (C._duration(d["online_s"]) or "-"),
             "DHCP:        %s" % ("reserved %s%s" % (reservation["ip"], " (%s)" % reservation["name"]
                                                    if reservation["name"] else "") if reservation else
                                   "no reservation"),
             "forwards:    %s" % ("; ".join(C._pf_short(x) for x in forwards) or "none"),
             "host name:   %s" % (lookup or "not resolved")]
    return lines, data, 0


def ports(r: Router, args) -> tuple:
    p = C._wan_port(r)  # the physical link from xqnetwork/wan_link, the speed from get_wan_status
    errors = list(p["errors"])
    wan = {"link": p["link"], "speed_mbps": p["speed_mbps"], "mode": None, "mode_name": None, "port": None,
           "label": None}
    roles = None
    try:
        ps = C._ps_wan(r)
        wan.update(mode=ps["mode"], mode_name=ps["mode_name"], port=ps["port"], label=ps["label"])
    except RouterError as e:
        if isinstance(e, (AuthRequired, Unreachable)):
            raise
        ps, _ = None, errors.append(str(e))
    try:
        roles = C._ps_map(r)
    except RouterError as e:
        if isinstance(e, (AuthRequired, Unreachable)):
            raise
        errors.append(str(e))
    lan_links = None
    try:
        raw = r.call("xqnetwork/lan_info")
        info = raw.get("info") if isinstance(raw.get("info"), dict) else raw
        ll = info.get("linkList", raw.get("linkList"))
        if isinstance(ll, list):
            lan_links = [C._int(x) for x in ll]
    except RouterError as e:
        if isinstance(e, (AuthRequired, Unreachable)):
            raise
        errors.append(str(e))
    try:
        nodes = C._topo_nodes(r.public("misystem/topo_graph"))
    except RouterError as e:
        if isinstance(e, Unreachable):
            raise
        nodes, _ = [], errors.append(str(e))
    wired = [{"name": n["name"], "ip": n["ip"]} for n in nodes if n["depth"] > 0 and n["link"] == "wired"]
    wireless = [{"name": n["name"], "ip": n["ip"]} for n in nodes if n["depth"] > 0 and n["link"] != "wired"]
    data = {"router": r.url, "wan": wan, "port_roles": roles,
            "lan_ports": [{"port": i + 1, "link": v == 1} for i, v in enumerate(lan_links)]
            if lan_links is not None else None, "wired_backhaul": wired, "wireless_backhaul": wireless,
            "errors": errors}
    role = ("port %s (%s), %s" % (wan["port"], wan["label"] or wan["port"], wan["mode_name"] or "?") if wan["port"]
            else "no port chosen, %s" % wan["mode_name"] if wan["mode_name"] else "port role not reported")
    lines = ["WAN:  %s; %s" % (role, C._port_text(p))]
    if roles is not None:
        lines.append("roles: " + "  ".join("%s %s" % (x["label"], x["service"] or "?") for x in roles))
    if lan_links is not None:
        lines.append("LAN:  " + "  ".join("port %d %s" % (i + 1, "up" if v == 1 else "down")
                                           for i, v in enumerate(lan_links)))
    lines.append("wired satellites:    %s" % (", ".join("%s (%s)" % (n["name"], n["ip"]) for n in wired) or "none"))
    lines.append("wireless satellites: %s" % (", ".join("%s (%s)" % (n["name"], n["ip"]) for n in wireless) or "none"))
    lines += ["error: " + e for e in errors]
    return lines, data, 0


def topology(r: Router, args) -> tuple:
    errors = []
    try:
        w = C._wan_pppoe_status(r)
    except RouterError as e:
        if isinstance(e, (AuthRequired, Unreachable)):
            raise
        w, _ = {"type": None, "ipv4": [], "gateway": None, "dns": []}, errors.append(str(e))
    wan = {"mode": C.WAN_MODES.get((w["type"] or "").lower(), w["type"]), "ip": (w["ipv4"] or [{}])[0].get("ip"),
           "gateway": w["gateway"], "up": C._wan_up(w)}
    plines, pdata, _ = ports(r, args)
    wan["speed_mbps"], wan["link"] = pdata["wan"]["speed_mbps"], pdata["wan"]["link"]
    _, m, _ = C.mesh(r, _clients_args(args))
    try:
        _, c, _ = candidates(r, args)
        cand = c["candidates"]
    except RouterError as e:
        if isinstance(e, (AuthRequired, Unreachable)):
            raise
        cand, _ = [], errors.append(str(e))
    data = {"router": r.url, "wan": wan, "ports": {k: pdata[k] for k in ("wan", "port_roles", "lan_ports")},
            "nodes": m["nodes"],
            "wired": m["wired"], "unmatched": m["unmatched"], "candidates": cand, "errors": errors + pdata["errors"]}
    lines = ["WAN       %s %s via %s, %s, link %s%s" % (
        wan["mode"] or "?", wan["ip"] or "no address", wan["gateway"] or "-",
        {True: "connected", False: "not connected", None: "connection ?"}[wan["up"]],
        {True: "up", False: "down", None: "?"}[wan["link"]],
        ", %s Mbit/s" % wan["speed_mbps"] if wan["speed_mbps"] else "")]
    lines += ["PORTS     " + l for l in plines if l.startswith(("WAN:", "roles:", "LAN:"))]
    for n in m["nodes"]:
        lines.append("%s%s  %s  (%s backhaul, %d client(s))" % ("  " * (1 if n["depth"] else 0), n["name"], n["ip"],
                                                                  n["link"] or "?", len(n["devices"])))
        lines += ["%s    %s  %s" % ("  " * (1 if n["depth"] else 0), d["name"], ",".join(d["ips"]))
                  for d in n["devices"]]
    if m["wired"]:
        lines.append("wired (port not reported): " + ", ".join(d["name"] for d in m["wired"]))
    if m["unmatched"]:
        lines.append("node unknown or unsure: " + ", ".join(d["name"] for d in m["unmatched"]))
    lines.append("nearby unconfigured units: %s" % (", ".join("%s (%s, rssi %s)" % (c["ssid"], c["mac"], c["rssi"])
                                                               for c in cand) or "none"))
    return lines + ["error: " + e for e in data["errors"]], data, 0


def _clients_args(args):
    import argparse
    return argparse.Namespace(clients=True, action=None, target=None)


# --- units: every Xiaomi unit one router (or every router in routers.json) can see -----------------------------------

BANDS = {"2g": "2.4G", "2.4g": "2.4G", "5g": "5G", "6g": "6G"}


def _backhaul(link, conn):
    """A satellite's backhaul: wired, or the band when the topo_graph link type or the satellite's own devicelist
    connection names one; else what topo_graph says (e.g. "wireless": the band is not reported)."""
    c = (conn or "").rstrip("?")
    if (link or "").lower() == "wired" or c == "wired":
        return "wired"
    if c in ("2.4G", "5G", "5G-2", "5G-Game", "6G", "MLO"):
        return c
    return BANDS.get((link or "").lower(), link or None)


def _unit(**kw) -> dict:
    u = dict.fromkeys(("label", "role", "name", "ip", "lan_mac", "lan_mac_source", "seen_mac", "seen_mac_source",
                       "wan_mac", "hardware", "model", "firmware", "country", "inited", "mode", "wan_mode", "wan_ip",
                       "wan_link", "wan_speed_mbps", "wan_mac_guess", "vendor", "backhaul", "parent", "ssid", "rssi",
                       "router"))
    u.update(kw)
    return u


def _opt(v):
    return C._str(v) or None


def _wan_extras(r: Router) -> tuple:
    """(WAN mode, WAN IP, WAN MAC, error) from pppoe_status (mode, address) and wan_info (older firmware; the only
    one that reports the WAN MAC). Each may fail; AuthRequired and Unreachable go up."""
    mode = ip = mac = None
    errs = {}
    for name, read in (("status", C._wan_pppoe_status), ("info", C._wan_info)):
        try:
            w = read(r)
        except RouterError as e:
            if isinstance(e, (AuthRequired, Unreachable)):
                raise
            errs[name] = str(e)
            continue
        mode = mode or (C.WAN_MODES.get((w["type"] or "").lower(), w["type"]) if w["type"] else None)
        ip = ip or (w["ipv4"][0]["ip"] if w["ipv4"] else None)
        mac = mac or w["mac"]
    err = "; ".join(errs.values()) if len(errs) == 2 else \
        "WAN MAC not reported (%s)" % errs["info"] if "info" in errs else None
    return mode, ip, C._mac_norm(mac) or mac, err


def _units_of(r: Router, labels: dict) -> dict:
    """What one router shows: itself, its satellites (topo_graph) and the units init_info lists nearby (mesh_nodes),
    all public. With a saved session, and never logging in by itself (like the extras of `status`): the LAN MACs from
    the device list, the satellites' connection, and for a main / standalone router its WAN mode, address and MAC."""
    errors = []
    info = C._clean(r.public("xqsystem/init_info"))
    try:
        topo = C._topo_nodes(r.public("misystem/topo_graph"))
    except RouterError as e:
        if isinstance(e, Unreachable):
            raise
        topo, _ = [], errors.append(str(e))
    try:
        near = _mesh_nodes(info)
    except RouterError as e:
        near, _ = [], errors.append(str(e))
    root, sats = (topo[0] if topo else {}), [n for n in topo if n["depth"] > 0]
    inited, mode = C._int(info.get("inited")), root.get("mode")
    if inited == 0:
        role = "factory"
    elif sats:
        role = "main"
    elif mode == 0:
        role = "standalone"
    elif mode in (3, 4):
        role = "satellite"
    else:
        role = C.MODE_NAMES.get(mode)  # relay / access point (published values), or None when not reported
    session, mac_of, conn_of, wan, port = "none", {}, {}, (None, None, None, None), {"link": None, "speed_mbps": None}
    if client.load_session(r.url):
        r.no_auto = True
        try:
            try:
                devs, nodes, _ = C._snapshot(r)
                mac_of = {n["ip"]: n["mac"] for n in nodes if n["ip"]}
                conn_of = {ip: d["connection"] for d in devs if d["is_ap"] for ip in d["ips"]}
            except RouterError as e:
                if isinstance(e, (AuthRequired, Unreachable)):
                    raise
                errors.append(str(e))
            session = "valid"
            if role in ("main", "standalone"):
                wan = _wan_extras(r)
                if wan[3]:
                    errors.append(wan[3])
                port = C._wan_port(r)
                errors += port["errors"]
        except AuthRequired:
            session = "expired"
        finally:
            r.no_auto = False
    own_ip = root.get("ip") or urllib.parse.urlsplit(r.url).hostname
    units = [_unit(role=role, name=root.get("name") or _opt(info.get("routername")), ip=own_ip,
                   lan_mac=mac_of.get(own_ip), hardware=_opt(info.get("hardware")) or root.get("hardware") or None,
                   model=_opt(info.get("displayName") or info.get("model")), firmware=_opt(info.get("romversion")),
                   country=_opt(info.get("countrycode")), inited=None if inited is None else inited == 1,
                   mode=C.MODE_NAMES.get(mode), wan_mode=wan[0], wan_ip=wan[1], wan_mac=wan[2],
                   wan_link=port["link"], wan_speed_mbps=port["speed_mbps"])]
    units += [_unit(role="satellite", name=n["name"] or None, ip=n["ip"] or None, lan_mac=mac_of.get(n["ip"]),
                    hardware=n["hardware"] or None, firmware=n["version"], inited=True, parent=n["parent"],
                    backhaul=_backhaul(n["link"], conn_of.get(n["ip"]))) for n in sats]
    # a unit nearby: init_info's mesh_nodes MAC is not its sticker / LAN MAC (seen live: it differs in the last
    # octet), so it goes in seen_mac, never lan_mac
    units += [_unit(role="factory" if c["factory"] else "nearby", seen_mac=C._mac_norm(c["mac"]) or c["mac"] or None,
                    hardware=c["hardware"], model=c["model"], inited=None if c["inited"] is None else c["inited"] == 1,
                    ssid=c["ssid"] or None, rssi=c["rssi"], seen_mac_source=SEEN_MAC,
                    wan_mac_guess=wan_mac_guess(c["ssid"], c["hardware"]) if c["factory"] else None) for c in near]
    for u in units:
        u["lan_mac"] = C._mac_norm(u["lan_mac"]) or u["lan_mac"]
        if u["lan_mac"] and not u["lan_mac_source"]:
            u["lan_mac_source"] = "xqnetwork/lan_info (session)" if u is units[0] else "devicelist (session)"
        u["label"] = C._label_of(labels, u["lan_mac"], u["wan_mac"], u["seen_mac"], u["wan_mac_guess"])
        u["vendor"] = next((O.vendor_name(m) for m in (u["lan_mac"], u["wan_mac"], u["seen_mac"]) if m), None)
        if u["wan_mac_guess"]:
            u["wan_mac_guess_note"] = WAN_GUESS_NOTE
        u["router"] = r.url
    return {"router": r.url, "role": role, "session": session, "units": units, "errors": errors}


SEEN_MAC = "as init_info mesh_nodes reports it, not the sticker MAC"


def _unit_detail(u: dict) -> str:
    if u["role"] in ("factory", "nearby") and u["ssid"] is not None:
        return "setup Wi-Fi %s%s%s" % (u["ssid"], ", rssi %s" % u["rssi"] if u["rssi"] is not None else "",
                                       ", WAN MAC guess %s" % u["wan_mac_guess"] if u["wan_mac_guess"] else "")
    if u["role"] == "factory":
        return "factory (inited 0): the setup wizard is open"
    if u["backhaul"]:
        return "backhaul %s%s" % (u["backhaul"], " (band not reported)" if u["backhaul"] == "wireless" else "")
    bits = ["WAN %s %s" % (u["wan_mode"] or "?", u["wan_ip"] or "no address") if u["wan_mode"] or u["wan_ip"] else "",
            "WAN MAC %s" % u["wan_mac"] if u["wan_mac"] else "",
            "WAN port %s" % C._port_text({"link": u["wan_link"], "speed_mbps": u["wan_speed_mbps"]})
            if u["wan_link"] is not None or u["wan_speed_mbps"] else "", "mode: %s" % u["mode"] if u["mode"] and
            u["role"] not in ("main", "standalone") else ""]
    return ", ".join(b for b in bits if b)


_UNITS_ROW = "%-*s %-10s %-18s %-15s %-18s %-6s %-8s %-3s %s"  # the label column is as wide as the longest label


def units(r: Router, args) -> tuple:
    labels = client.load_labels()
    if not getattr(args, "all", False):
        res = _units_of(r, labels)
        results, data = [res], dict(res)
    else:
        reg = client.load_registry()
        if not reg:
            raise UsageError("routers.json names no router: `xiaomi-router routers add NAME URL` (or leave out --all)")
        results, failed = [], []
        for name, e in sorted(reg.items()):
            try:
                res = _units_of(Router(e["url"], r.timeout), labels)
            except RouterError as err:
                failed.append({"name": name, "router": e["url"], "error": str(err), "exit_code": err.exit_code})
                continue
            res["name"] = name
            results.append(res)
        # one row per unit: a satellite the main router lists may also be in routers.json itself
        merged, by_mac = [], {}
        for res in sorted(results, key=lambda x: x["role"] != "main"):
            for u in res["units"]:
                u["router_name"] = res["name"]
                key = u["lan_mac"] or (u["seen_mac"] and "seen " + u["seen_mac"])
                seen = by_mac.get(key) if key else None
                if seen is None:
                    merged.append(u)
                    if key:
                        by_mac[key] = u
                    continue
                for k, v in u.items():
                    if seen.get(k) is None:
                        seen[k] = v
        data = {"routers": [{"name": x["name"], "router": x["router"], "role": x["role"], "session": x["session"],
                             "errors": x["errors"]} for x in results] + failed,
                "units": merged}
        if not results:
            lines = ["%s (%s): %s" % (f["name"], f["router"], f["error"]) for f in failed]
            return lines, data, failed[-1]["exit_code"] or 1
    shown = data["units"]
    w = max([5] + [len(u["label"] or "") for u in shown])
    head = ("FROM           " if getattr(args, "all", False) else "") + _UNITS_ROW % (
        w, "LABEL", "ROLE", "NAME", "IP", "LAN MAC", "HW", "FIRMWARE", "CC", "DETAIL")
    lines = [head] + [(("%-14s " % (u.get("router_name") or "-")[:14] if getattr(args, "all", False) else "") +
                       _UNITS_ROW % (w, u["label"] or "-", u["role"] or "?", (u["name"] or "-")[:18], u["ip"] or "-",
                                     u["lan_mac"] or (u["seen_mac"] + "*" if u["seen_mac"] else "-"),
                                     (u["hardware"] or "-")[:6], (u["firmware"] or "-")[:8], u["country"] or "-",
                                     _unit_detail(u))).rstrip() for u in shown]
    if any(u["seen_mac"] and not u["lan_mac"] for u in shown):
        lines.append("* %s" % SEEN_MAC)
    for x in results:
        who = "%s: " % x["name"] if "name" in x else ""
        if x["session"] == "none":
            lines.append("%sno saved session: LAN MACs, WAN and backhaul band not read (`xiaomi-router login`; units "
                         "never logs in by itself)" % who)
        elif x["session"] == "expired":
            lines.append("%ssaved session expired: LAN MACs and WAN not read (`xiaomi-router login`)" % who)
        lines += ["%serror: %s" % (who, e) for e in x["errors"]]
    lines += ["%s (%s): %s" % (f["name"], f["router"], f["error"]) for f in data.get("routers", []) if "error" in f]
    return lines, data, 0


# --- where: which unit this host hangs off ----------------------------------------------------------------------------

PLATFORM = sys.platform  # chooses the macOS / BSD or the Linux commands (tests set it)
GATEWAY_TIMEOUT = 3.0  # seconds: the gateway's init_info is one small local request
_IFACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@-]{0,31}")
_ARP_BSD = re.compile(r"\((\d{1,3}(?:\.\d{1,3}){3})\) at ([0-9A-Fa-f:]+) on (\S+)")
ARP_NOTE = ("ARP shows which MAC holds an IP, not whether a unit is plugged straight into the ISP gateway or into a "
            "switch behind it: for that, someone has to look at the cables")


def run_command(argv: list) -> str:
    """stdout of a fixed argv (never through a shell), '' when the program is missing, fails or runs over 5 s.
    Replaced in tests."""
    import subprocess
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                           universal_newlines=True, timeout=5, env=dict(os.environ, LC_ALL="C"))
    except (OSError, subprocess.SubprocessError, ValueError):
        return ""
    return p.stdout if p.returncode == 0 else ""


def _gateway_router(ip: str, timeout: float) -> Router:
    """The gateway, for its public init_info only (plain HTTP). Replaced in tests."""
    return Router("http://%s" % ip, timeout)


def _ipv4(text) -> str | None:
    try:
        return str(ipaddress.IPv4Address((text or "").strip()))
    except ValueError:
        return None


def _bsd() -> bool:
    return PLATFORM == "darwin" or "bsd" in PLATFORM


def _gateway(iface) -> tuple:
    """(gateway IPv4, interface) of the default route, or of the route on `iface`; (None, iface) when none is found.
    macOS: `route -n get default` (with an interface: `ipconfig getoption IF router`, else `route -n get -ifscope IF
    default`); Linux: `ip -4 route show default [dev IF]`."""
    if _bsd():
        if iface:
            gw = _ipv4(run_command(["ipconfig", "getoption", iface, "router"]))
            if gw:
                return gw, iface
        fields = {}
        for line in run_command(["route", "-n", "get"] + (["-ifscope", iface] if iface else []) +
                                ["default"]).splitlines():
            k, sep, v = line.partition(":")
            if sep:
                fields.setdefault(k.strip(), v.strip())
        return _ipv4(fields.get("gateway")), _iface_name(fields.get("interface")) or iface
    for line in run_command(["ip", "-4", "route", "show", "default"] + (["dev", iface] if iface else [])).splitlines():
        via, dev = re.search(r"\bvia\s+(\S+)", line), re.search(r"\bdev\s+(\S+)", line)
        if via and _ipv4(via.group(1)):
            return _ipv4(via.group(1)), _iface_name(dev.group(1) if dev else None) or iface
    return None, iface


def _iface_name(text):
    """`text` when it looks like an interface name (it goes into the argv of `arp` / `ip`), else None."""
    return text if text and _IFACE.fullmatch(text) else None


def _arp_table(iface=None, ip=None) -> list:
    """[{ip, mac, iface}] from this host's ARP table (macOS / BSD `arp -an` or `arp -n IP`, Linux `ip -4 neigh show`),
    without incomplete, broadcast and multicast entries."""
    rows = []
    if _bsd():
        for line in run_command(["arp", "-n", ip] if ip else ["arp", "-an"] + (["-i", iface] if iface else [])
                                ).splitlines():
            m = _ARP_BSD.search(line)
            if m:
                rows.append(m.groups())
    else:
        for line in run_command(["ip", "-4", "neigh", "show"] + ([ip] if ip else []) +
                                (["dev", iface] if iface else [])).splitlines():
            ll, dev = re.search(r"\blladdr\s+(\S+)", line), re.search(r"\bdev\s+(\S+)", line)
            if ll and line.split():
                rows.append((line.split()[0], ll.group(1), dev.group(1) if dev else iface))
    out = []
    for a, mac, dev in rows:
        a, mac = _ipv4(a), C._mac_norm(mac)
        if a and mac and not int(mac[:2], 16) & 1 and (ip is None or a == ip):
            out.append({"ip": a, "mac": mac, "iface": dev})
    return out


def _short_vendor(mac: str) -> str:
    v = vendor(mac)
    return v["vendor"] or ("private MAC" if is_private_mac(mac) else "?")


def where(r: Router, args) -> tuple:
    if not (_bsd() or PLATFORM.startswith("linux")):
        raise UsageError("where reads the route and ARP tables with macOS / BSD or Linux commands, not on %s"
                         % PLATFORM)
    iface = args.iface
    if iface is not None and not _IFACE.fullmatch(iface):
        raise UsageError("--iface must be an interface name such as en0 or eth0")
    labels = client.load_labels()
    gw, dev = _gateway(iface)
    data = {"platform": PLATFORM, "gateway": None, "xiaomi": None, "unit": None, "error": None}
    lines = []
    if gw is None:
        data["error"] = "no default gateway found%s" % (" on %s" % iface if iface else "")
        if not args.arp:
            raise RouterError(data["error"])
        lines.append("gateway:  " + data["error"])
    else:
        g = _gateway_router(gw, min(r.timeout, GATEWAY_TIMEOUT))
        g.host_header = r.host_header
        try:  # public init_info only: no session token is ever sent to the gateway
            info = C._clean(g.public("xqsystem/init_info"))
            why = None if info.get("hardware") or info.get("romversion") else "init_info has no hardware or firmware"
        except RouterError as e:
            info, why = {}, str(e)
        neigh = _arp_table(dev, gw)  # after the HTTP request, which fills the ARP cache
        mac = neigh[0]["mac"] if neigh else None
        reg = next((n for n, e in client.load_registry().items() if urllib.parse.urlsplit(e["url"]).hostname == gw),
                   None)
        data["gateway"] = {"ip": gw, "iface": dev, "mac": mac, "label": C._label_of(labels, mac),
                           "vendor": vendor(mac)["guess"] if mac else None, "registry_name": reg}
        data["xiaomi"] = why is None
        lines.append("gateway:  %s%s, %s%s%s" % (gw, " on %s" % dev if dev else "",
                                                 "MAC %s" % mac if mac else "MAC not in the ARP table",
                                                 " (label %s)" % data["gateway"]["label"]
                                                 if data["gateway"]["label"] else "",
                                                 ", routers.json: %s" % reg if reg else ""))
        if why is None:
            inited = C._int(info.get("inited"))
            u = data["unit"] = {"label": data["gateway"]["label"], "lan_mac": mac, "name": _opt(info.get("routername")),
                                "model": _opt(info.get("displayName") or info.get("model")),
                                "hardware": _opt(info.get("hardware")), "firmware": _opt(info.get("romversion")),
                                "country": _opt(info.get("countrycode")),
                                "inited": None if inited is None else inited == 1, "factory": inited == 0,
                                "host_header": g.host_header}
            lines += ["unit:     %s%s, firmware %s, country %s%s" % (
                          u["model"] or "Xiaomi router", " (%s)" % u["hardware"] if u["hardware"] else "",
                          u["firmware"] or "?", u["country"] or "?", ", name %s" % u["name"] if u["name"] else ""),
                      "state:    %s" % ("FACTORY (inited 0): not set up; its setup Wi-Fi is open" if u["factory"] else
                                        "set up (inited 1)" if u["inited"] else "not reported")]
        else:
            data["error"] = "not a Xiaomi router (no MiWiFi init_info: %s)" % why
            lines.append("unit:     %s; MAC vendor: %s" % (data["error"], vendor(mac)["guess"] if mac else
                                                          "unknown (no MAC)"))
        from . import netid
        kind, note = ("xiaomi", "a Xiaomi unit") if why is None else \
            netid.classify(gw, vendor(mac)["vendor"] if mac else None)
        data["gateway"].update(kind=kind, kind_note=note)
        if why is not None:
            lines.append("kind:     " + note)
        if getattr(args, "probe", False):
            data["probe"] = netid.probe(gw, min(r.timeout, netid.PROBE_TIMEOUT))
            lines += netid.probe_lines(data["probe"])
    if args.arp:
        table = _arp_table(dev if iface else None)
        for e in table:
            e.update(label=C._label_of(labels, e["mac"]), xiaomi=O.is_xiaomi(e["mac"]),
                     vendor=vendor(e["mac"])["vendor"], private_mac=is_private_mac(e["mac"]), gateway=e["ip"] == gw)
        table.sort(key=lambda e: (ipaddress.IPv4Address(e["ip"]), e["iface"] or ""))
        data["arp"], data["arp_note"] = table, ARP_NOTE
        fmt = "%-15s %-17s %-7s %-6s %-*s %s"
        w = max([5] + [len(e["label"] or "") for e in table])
        lines += ["", "ARP table of this host (%d entr%s):" % (len(table), "y" if len(table) == 1 else "ies"),
                  fmt % ("IP", "MAC", "IFACE", "XIAOMI", w, "LABEL", "VENDOR")]
        lines += [fmt % (e["ip"], e["mac"], (e["iface"] or "-")[:7], "yes" if e["xiaomi"] else "-",
                         w, e["label"] or "-", _short_vendor(e["mac"]) + ("  (gateway)" if e["gateway"] else ""))
                  for e in table]
        lines.append("note: " + ARP_NOTE)
    return lines, data, 0
