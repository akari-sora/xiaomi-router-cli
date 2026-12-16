"""`audit`: a read-only check of the router's security posture and exposure, `audit fix` (composes writes the CLI
already has), and `audit --notify-url-file F` / `--watch` (post to a webhook when something new turns up).

It checks posture and exposure: what is on, what is open, who is on the network, what firmware is installed. It does
not detect attacks, and the Wi-Fi chip item is a table lookup by hardware code, never a probe of the Wi-Fi
authentication. Every item is PASS, WARN, FAIL or SKIP (a read failed, or the table has no row: never a PASS).
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import types
import urllib.error
import urllib.request

from . import admin, client, commands as C
from .errors import AuthRequired, RouterError, Unreachable, UsageError
from .setup import secret_file

ITEMS = ("wifi_chip", "firmware", "upnp", "port_forwards", "wifi_security", "unknown_devices", "wan")
FIXABLE = ("upnp", "unknown_devices")
SLEEP = time.sleep  # replaced in tests
RANK = {"PASS": 0, "SKIP": 1, "WARN": 2, "FAIL": 3}

# --- the chip table: only rows with a source -------------------------------------------------------------------------
# wifi_gen is the Wi-Fi generation of the radios (6 = Wi-Fi 6, 7 = Wi-Fi 7). Add rows only with a source you can open;
# a hardware code that is not here is SKIP. Local rows go in <config dir>/chips.json (same fields) and win over these.
# The RD15 page lists RD16 and RN06 with the same SoC and radio in its related-models section.
_BE3600 = "https://techinfodepot.shoutwiki.com/wiki/Xiaomi_Router_BE3600_2.5G_(RD15)"
_BE3600_CHIPS = "IPQ5312 (2.4 GHz radio inside the SoC) + QCN6402 (5/6 GHz radio)"
CHIPS = {
    "RD15": {"model": "Xiaomi Router BE3600 2.5G", "vendor": "Qualcomm", "wifi_gen": 7, "chips": _BE3600_CHIPS,
             "source": _BE3600, "retrieved": "2026-12-15"},
    "RD16": {"model": "Xiaomi Router BE3600 (Gigabit)", "vendor": "Qualcomm", "wifi_gen": 7, "chips": _BE3600_CHIPS,
             "source": _BE3600, "retrieved": "2026-12-15"},
    "RN06": {"model": "Xiaomi Router BE3600 (Global)", "vendor": "Qualcomm", "wifi_gen": 7, "chips": _BE3600_CHIPS,
             "source": _BE3600, "retrieved": "2026-12-15"},
}
CHIP_FIELDS = ("vendor", "wifi_gen", "chips", "source", "retrieved")
MTK_HINT = ("MediaTek Wi-Fi driver (mt_wifi): flaws reported in December 2026 are fixed only by a firmware update; "
            "Wi-Fi settings (WPS off, WPA3, PMF) were reported not to mitigate them; run `firmware check` and install "
            "updates.")


def chips_path() -> str:
    return os.path.join(client.config_dir(), "chips.json")


def chip_table() -> tuple:
    """(rows by hardware code, notes): the built-in rows plus the valid rows of chips.json (each needs vendor, wifi_gen
    as a number, chips, an http(s) source and retrieved; a bad row is ignored and named in the notes)."""
    rows, notes = {k: dict(v, origin="built-in") for k, v in CHIPS.items()}, []
    try:
        with open(chips_path(), encoding="utf-8") as f:
            local = json.load(f)
    except OSError:
        return rows, notes
    except ValueError:
        return rows, ["chips.json is not valid JSON: ignored"]
    if not isinstance(local, dict):
        return rows, ["chips.json is not an object: ignored"]
    for code, row in local.items():
        ok = isinstance(row, dict) and all(isinstance(row.get(k), str) and row[k].strip() for k in CHIP_FIELDS
                                           if k != "wifi_gen") \
            and type(row.get("wifi_gen")) is int and row["source"].startswith(("http://", "https://"))
        if ok:
            rows[str(code).upper()] = dict(row, origin="chips.json")
        else:
            notes.append("chips.json row %s ignored (needs %s; source an http(s) URL)" % (code, ", ".join(CHIP_FIELDS)))
    return rows, notes


# --- items -------------------------------------------------------------------------------------------------------------

def _item(name: str, status: str, title: str, hint: str, evidence=None) -> dict:
    return {"id": name, "status": status, "title": title, "hint": hint, "evidence": evidence if evidence is not None
            else []}


def _skip(name: str, why) -> dict:
    return _item(name, "SKIP", "not checked: %s" % why, "the read failed; run it again, or `login` if it says so")


def _worst(statuses) -> str:
    return max(statuses, key=RANK.get) if statuses else "SKIP"


def _units(r, ns) -> tuple:
    """([{name, ip, role, hardware, version}], main mode, complete): topo_graph (no login), else init_info alone; then
    `complete` is False (the satellites were not read)."""
    info = r.public("xqsystem/init_info")
    try:
        nodes = C._topo_nodes(r.public("misystem/topo_graph"))
    except RouterError as e:
        if isinstance(e, Unreachable):
            raise
        nodes = []
    complete = bool(nodes)
    if not nodes:
        nodes = [{"name": C._str(info.get("routername")) or "main router", "ip": "", "role": "main",
                  "hardware": C._str(info.get("hardware")), "version": None, "mode": None}]
    out = [{"name": n["name"], "ip": n["ip"], "role": n["role"], "hardware": (n["hardware"] or "").upper(),
            "version": n["version"] or (C._str(info.get("romversion")) if n["role"] == "main" else None)}
           for n in nodes]
    return out, nodes[0].get("mode"), complete


def _chip_item(units: list, complete: bool = True) -> dict:
    table, notes = chip_table()
    rows, statuses = [], []
    for u in units:
        row = table.get(u["hardware"])
        if not u["hardware"]:
            st, why = "SKIP", "no hardware code reported"
        elif row is None:
            st, why = "SKIP", "hardware code %s is not in the table (no row with a source)" % u["hardware"]
        elif "mediatek" in row["vendor"].lower():
            st, why = "WARN", "MediaTek Wi-Fi %s (%s)%s" % (row["wifi_gen"], row["chips"], "" if row["wifi_gen"] <= 6 else
                                                           "; a Wi-Fi 7 unit may be less exposed if hostapd handles "
                                                           "authentication, which this lookup cannot tell")
        else:
            st, why = "PASS", "%s (%s)" % (row["vendor"], row["chips"])
        statuses.append(st)
        rows.append({"unit": u["name"], "role": u["role"], "hardware": u["hardware"] or None, "status": st,
                     "vendor": row["vendor"] if row else None, "chips": row["chips"] if row else None,
                     "wifi_gen": row["wifi_gen"] if row else None, "source": row["source"] if row else None,
                     "retrieved": row["retrieved"] if row else None, "note": why})
    if not complete:
        statuses.append("SKIP")  # a satellite may be any model: never a PASS for units not read
        notes.append("satellites not read (misystem/topo_graph failed): only the main unit was looked up")
    status = _worst(statuses)
    hint = {"WARN": MTK_HINT, "SKIP": "a lookup by hardware code: add a row with a source to chips.json (see the README) "
                                      "to cover this model; settings cannot be checked for this",
            "PASS": "a lookup by hardware code, not a probe: it says which vendor's Wi-Fi chip the table lists"}[status] \
        if status in ("WARN", "SKIP", "PASS") else ""
    title = {"WARN": "a unit has a MediaTek Wi-Fi chip", "SKIP": "Wi-Fi chip not known for every unit",
             "PASS": "no MediaTek Wi-Fi chip in the table"}[status]
    return _item("wifi_chip", status, title, hint, rows + [{"note": n} for n in notes])


def _firmware_item(r, units: list, ns) -> dict:
    d = admin.firmware(r, ns)[1]
    avail = d["update_available"]
    ev = [{"unit": u["name"], "role": u["role"], "installed": u["version"],
           "latest": d["version"] if u["role"] == "main" else None,
           "update_available": avail if u["role"] == "main" else None,
           "note": None if u["role"] == "main" else "the router answers the update check for the main unit only"}
          for u in units]
    if avail:
        return _item("firmware", "WARN", "a firmware update is available (%s)" % d["version"],
                     "install it on the router's page (Settings > Status); this tool never upgrades", ev)
    if avail is False:
        return _item("firmware", "PASS", "main unit firmware is current", "", ev)
    return _item("firmware", "SKIP", "the router did not say whether an update exists",
                 "check the router's page (Settings > Status)", ev)


def _upnp_item(r) -> dict:
    ep = "xqsystem/upnp"
    d = r.call(ep)
    state = C._int(d.get("status"))
    if state is None:
        return _item("upnp", "SKIP", "the router did not report the UPnP state", "run `upnp status`")
    u = {"enabled": state == 1, "mappings": C._clean(C._items(d, "list", ep))}
    if not u["enabled"]:
        return _item("upnp", "PASS", "UPnP is off", "")
    n = len(u["mappings"])
    return _item("upnp", "WARN", "UPnP is on: %d mapping(s) opened by LAN devices" % n,
                 "any LAN device can open WAN ports while it is on; turn it off with `audit fix --only upnp` "
                 "(or `upnp off`) unless something needs it", u["mappings"])


def _pf_item(r) -> dict:
    rules = C._pf_list(r)["rules"]
    if not rules:
        return _item("port_forwards", "PASS", "no port forwarding rules", "")
    return _item("port_forwards", "WARN", "%d port forwarding rule(s) expose LAN hosts" % len(rules),
                 "keep only the rules you need; a tunnel or VPN exposes less (`portfwd rm`)",
                 [dict(x, text=C._pf_short(x)) for x in rules])


def _enc(enc) -> tuple:
    """A judgement of one network's `encryption` (OpenWrt-style names: none, wep-*, psk (WPA), psk2 (WPA2), sae (WPA3),
    mixed-psk / psk-mixed / psk+psk2 (WPA and WPA2), sae-mixed / psk2+sae (WPA2 and WPA3))."""
    e = C._str(enc).strip().lower()
    raw = set(re.split(r"[+\-_/ ]+", e))
    toks = raw - {"", "ccmp", "tkip", "aes", "gcmp"}
    if not e:
        return "SKIP", "encryption not reported"
    if e in ("none", "open"):
        return "FAIL", "open network: no password"
    if e.startswith("wep"):
        return "FAIL", "WEP is broken"
    # `psk` alone is WPA (OpenWrt); next to a wpa2 / wpa3 name (display style, "WPA2-PSK") it only names the method
    wpa1 = toks & {"wpa", "wpa1"} or ("psk" in toks and not toks & {"wpa2", "wpa3"}) or \
        ("mixed" in toks and not toks & {"sae", "wpa3"})
    if wpa1:
        if toks & {"psk2", "wpa2", "mixed"}:
            return "WARN", "WPA / WPA2 mixed (%s): lets legacy WPA clients in" % e
        return "WARN", "WPA only (%s): legacy" % e
    if "tkip" in raw and toks & {"psk2", "wpa2", "sae", "wpa3"}:
        return "WARN", "TKIP cipher allowed (%s): legacy" % e
    if toks & {"sae", "wpa3"}:
        return "PASS", "WPA3 (%s)" % e
    if toks & {"psk2", "wpa2"}:
        return "PASS", "WPA2 (%s)" % e
    return "SKIP", "unrecognised encryption %r" % e


def _wifi_item(r, ns) -> dict:
    nets = C.wifi(r, types.SimpleNamespace(action="show"))[1]["networks"]
    ev, statuses = [], []
    for w in nets:
        if w["enabled"] is False:
            continue
        st, why = _enc(w["encryption"])
        statuses.append(st)
        ev.append({"ifname": w["ifname"], "ssid": w["ssid"], "band": w["band"], "encryption": w["encryption"],
                   "status": st, "note": why})
    ev.append({"note": "WPS: not read (no endpoint the CLI reads reports it)"})
    if not nets:
        return _item("wifi_security", "SKIP", "the router reported no Wi-Fi networks", "run `wifi`", ev)
    if not statuses:
        return _item("wifi_security", "PASS", "no Wi-Fi network is on", "", ev)
    status = _worst(statuses)
    title = {"FAIL": "a Wi-Fi network has no password or broken encryption", "WARN": "legacy Wi-Fi encryption allowed",
             "SKIP": "Wi-Fi encryption not recognised", "PASS": "Wi-Fi encryption is WPA2 or better"}[status]
    hint = {"FAIL": "set a password: `wifi set --password-file F` (every Wi-Fi client drops)",
            "WARN": "choose WPA2 or WPA3 only on the router's Wi-Fi page if no old device needs WPA",
            "SKIP": "read `wifi` and judge the encryption value", "PASS": ""}[status]
    return _item("wifi_security", status, title, hint, ev)


def unknown_devices(r) -> list:
    """Devices online that are neither labelled (this machine) nor reserved on the router; mesh nodes excluded. A
    device list without any device (not even the router's own entries) is an unexpected reply."""
    devs = C._snapshot(r)[0]
    if not devs:
        raise RouterError("misystem/devicelist: no devices reported")
    reserved = {C._mac_norm(x["mac"]) for x in C._dhcp_list(r)}
    out = []
    for d in devs:
        mac = C._mac_norm(d["mac"]) or d["mac"]
        if d["is_ap"] or d["online"] == 0 or d["label"] or mac in reserved:
            continue
        out.append({"mac": mac, "name": d["name"], "vendor": d["vendor"], "node": d["node"], "ips": d["ips"],
                    "connection": d["connection"]})
    return out


def _unknown_item(r) -> dict:
    unk = unknown_devices(r)
    if not unk:
        return _item("unknown_devices", "PASS", "every online device is labelled or reserved", "")
    return _item("unknown_devices", "WARN", "%d online device(s) not labelled or reserved" % len(unk),
                 "mark each device you know: `label MAC NAME` (this machine only) or `dhcp add MAC IP --name NAME` "
                 "(on the router); block one you do not know: `audit fix --only unknown_devices --block MAC`", unk)


def _wan_item(r, mode) -> dict:
    if mode not in (None, 0):
        return _item("wan", "SKIP", "not a router-mode unit (mode %s)" % mode, "the WAN port role applies to a router")
    ps = C._ps_wan(r)
    try:
        wtype = (C.wan(r, types.SimpleNamespace(action="show"))[1]["type"] or "").lower() or None
    except RouterError as e:
        if isinstance(e, (AuthRequired, Unreachable)):
            raise
        wtype = None
    ev = [{"port_mode": ps["mode_name"], "wan_type": wtype}]
    if ps["mode"] is None:
        return _item("wan", "SKIP", "the router did not report the WAN port role", "run `wan port`", ev)
    if ps["mode"] == 2 and wtype == "static":
        return _item("wan", "WARN", "WAN port auto-sensing on a static-IP line",
                     "auto-sensing once bridged an ISP segment into a LAN; fix the WAN port: `wan port fixed N`", ev)
    if ps["mode"] == 2 and wtype is None:
        return _item("wan", "SKIP", "auto-sensing is on, but the WAN type could not be read", "run `wan`", ev)
    return _item("wan", "PASS", "WAN port role: %s" % (ps["mode_name"] or "?"), "", ev)


def run_audit(r, args) -> dict:
    """The report: every item, in ITEMS order. A failed read is that item's SKIP; AuthRequired and Unreachable go up."""
    ns = types.SimpleNamespace(action="check")
    units, mode, complete = [], None, False
    try:
        units, mode, complete = _units(r, ns)
    except RouterError as e:
        if isinstance(e, Unreachable):
            raise
    checks = {"wifi_chip": lambda: _chip_item(units, complete) if units else _skip("wifi_chip", "no unit list"),
              "firmware": lambda: _firmware_item(r, units, ns), "upnp": lambda: _upnp_item(r),
              "port_forwards": lambda: _pf_item(r), "wifi_security": lambda: _wifi_item(r, ns),
              "unknown_devices": lambda: _unknown_item(r), "wan": lambda: _wan_item(r, mode)}
    items = []
    for name in ITEMS:
        try:
            items.append(checks[name]())
        except RouterError as e:
            if isinstance(e, (AuthRequired, Unreachable)):
                raise
            items.append(_skip(name, e))
    count = {s.lower(): sum(1 for i in items if i["status"] == s) for s in RANK}
    return {"router": r.url, "status": _worst([i["status"] for i in items]), "summary": count, "items": items,
            "scope": "posture and exposure only: not an attack detector; the wifi_chip item is a lookup, not a probe"}


def _lines(rep: dict) -> list:
    out = []
    for i in rep["items"]:
        out.append("%-4s %-16s %s" % (i["status"], i["id"], i["title"]))
        for e in i["evidence"][:12]:
            out.append("       - " + _ev_text(e))
        if len(i["evidence"]) > 12:
            out.append("       - ... %d more (see --json)" % (len(i["evidence"]) - 12))
        if i["hint"]:
            out.append("       hint: " + i["hint"])
    s = rep["summary"]
    out.append("%d pass, %d warn, %d fail, %d skip. %s" % (s["pass"], s["warn"], s["fail"], s["skip"], rep["scope"]))
    return out


def _ev_text(e: dict) -> str:
    if "text" in e:
        return e["text"]
    if "mac" in e:
        return "%s  %s  %s%s" % (e["mac"], e.get("vendor") or "-", e.get("name") or "-",
                                  "  (%s)" % e["node"] if e.get("node") else "")
    if "unit" in e or "ifname" in e:
        return "  ".join(C._str(e[k]) for k in ("unit", "ifname", "ssid", "hardware", "installed", "status", "note")
                         if e.get(k))
    return "  ".join("%s=%s" % (k, C._str(v)) for k, v in e.items() if v is not None and not isinstance(v, (dict, list)))


# --- audit fix -----------------------------------------------------------------------------------------------------------

def _sub(args, **kw):
    d = dict(vars(args))
    d.update(kw)
    return types.SimpleNamespace(**d)


def _fix_args(args) -> tuple:
    """(--only items, --block MACs), checked before anything is read."""
    only = [x.strip() for x in (args.only or "").split(",") if x.strip()]
    bad = [x for x in only if x not in ITEMS]
    if bad:
        raise UsageError("--only: unknown item(s) %s (items: %s)" % (", ".join(bad), ", ".join(ITEMS)))
    block = [C._mac(m) for m in args.block or []]
    if block and only and "unknown_devices" not in only:
        raise UsageError("--block belongs to the unknown_devices item")
    return only, block


def fix(r, args, only: list, block: list) -> tuple:
    """Plan the writes the audit can compose, show every one of them (each a dry run: reads only, so a write that
    would be refused is refused here, before anything is sent), confirm once, then send them one by one, stopping at
    the first that fails or is not verified, and audit again."""
    rep = run_audit(r, args)
    want = set(only) or set(FIXABLE)
    by = {i["id"]: i for i in rep["items"]}
    notes = ["wifi_chip: no setting fixes it; update the firmware (`firmware check`)"] if "wifi_chip" in want or not only \
        else []
    for x in only:
        if x not in FIXABLE and x != "wifi_chip":
            notes.append("%s: nothing to fix automatically (this command never changes it)" % x)
    actions = []  # (label, runner)
    if "upnp" in want and by["upnp"]["status"] == "WARN":
        actions.append(("upnp off", lambda a: C.upnp(r, _sub(a, action="off"))))
    if "unknown_devices" in want:
        unk = {d["mac"] for d in by["unknown_devices"]["evidence"] if "mac" in d}
        for mac in block:
            if mac not in unk:
                raise UsageError("%s is not an unknown device now (online, not labelled, not reserved); nothing sent" % mac)
            actions.append(("block %s" % mac, lambda a, m=mac: admin._mac_filter(r, _sub(a, words=[m]), m, allow=False)))
        if not block and unk:
            notes.append("unknown_devices: blocks only the devices you name: `audit fix --block MAC` (%d unknown now)"
                         % len(unk))
    data = {"router": r.url, "plan": [a[0] for a in actions], "applied": False, "verified": None, "notes": notes}
    lines = ["plan: " + (", ".join(a[0] for a in actions) or "nothing to change")] + ["note: " + n for n in notes]
    if not actions:
        return lines, data, 0
    results = []
    for label, run in actions:  # the pre-flight: every sub-plan, nothing sent
        sub = run(_sub(args, dry_run=True, yes=False))
        results.append({"action": label, "plan": sub[1].get("plan")})
        lines += ["  " + x for x in sub[0] if x != "dry run: nothing sent"]
    if getattr(args, "dry_run", False):
        data.update(dry_run=True, results=results)
        return lines + ["dry run: nothing sent"], data, 0
    c = C._confirm(args, lines)
    if c:
        data["error"] = "confirmation needed: add --yes to apply (or --dry-run to only see the plan)" if c == 3 else \
            "not confirmed; nothing sent"
        return lines + [data["error"]], data, c
    results, rc, verdicts = [], 0, []
    for label, run in actions:
        try:
            sub_lines, sub_data, sub_rc = run(_sub(args, dry_run=False, yes=True))
        except RouterError as e:  # raised before this action's request (a write that fails after sending returns)
            results.append({"action": label, "applied": False, "verified": False, "error": str(e)})
            lines.append("  %s: not sent: %s" % (label, e))
            verdicts.append(False)
            rc = e.exit_code or 1
            break
        results.append({"action": label, "applied": sub_data.get("applied"), "verified": sub_data.get("verified"),
                        "check": sub_data.get("check"), "error": sub_data.get("error")})
        lines += ["  %s: %s" % (label, x) for x in sub_lines if not x.startswith(("plan: ", "  "))] or \
            ["  %s: %s" % (label, "done" if sub_rc == 0 else "failed")]
        data["applied"] = data["applied"] or bool(sub_data.get("applied"))
        verdicts.append(sub_data.get("verified") if sub_rc == 0 else False)
        if sub_rc or sub_data.get("verified") is False:
            rc = sub_rc or 1
            break
    left = [a[0] for a in actions[len(results):]]
    if left:
        lines.append("stopped: not sent: " + ", ".join(left))
    data.update(results=results, not_sent=left,
                verified=False if False in verdicts or left else (None if None in verdicts else True))
    try:
        after = run_audit(r, args)
    except RouterError as e:
        data["after"] = None
        lines.append("after: the audit could not run again (%s)" % e)
        return lines, data, rc
    data["after"] = {i["id"]: i["status"] for i in after["items"] if i["id"] in FIXABLE}
    lines.append("after: " + ", ".join("%s %s" % (k, v) for k, v in data["after"].items()))
    return lines, data, rc


# --- notify / watch ----------------------------------------------------------------------------------------------------

def state_path() -> str:
    return os.path.join(client.config_dir(), "audit-state.json")


def _load_state() -> dict:
    try:
        with open(state_path(), encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return {}
    routers = d.get("routers") if isinstance(d, dict) else None
    return {"routers": {k: v for k, v in routers.items() if isinstance(v, dict)}} if isinstance(routers, dict) else {}


def notify_url(args) -> str | None:
    """The webhook URL, from --notify-url-file (mode 600: a webhook URL usually carries a token, so never argv)."""
    path = getattr(args, "notify_url_file", None)
    if not path:
        return None
    url = secret_file(path, "--notify-url-file", 10, 2048)
    if not url.startswith(("http://", "https://")) or re.search(r"[\x00-\x20\x7f]", url):
        raise UsageError("--notify-url-file %s: needs one http(s) URL without spaces" % path)
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):  # a redirected POST would go out as a GET without the body: refuse it
        return None


def post(url: str, payload: dict, timeout: float = 10.0) -> None:
    """POST JSON to a webhook, no redirects. The URL may carry a token: no error text ever includes it."""
    req = urllib.request.Request(url, json.dumps(payload).encode(), {"Content-Type": "application/json",
                                                                      "User-Agent": "xiaomi-router-audit"})
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=timeout) as resp:
            resp.read(1024)
    except urllib.error.HTTPError as e:
        raise RouterError("webhook answered HTTP %d" % e.code)
    except Exception as e:  # URLError, OSError, http.client.HTTPException (InvalidURL repeats the path), ValueError
        raise RouterError("webhook not reached (%s)" % type(e).__name__)


def notify_once(r, url: str, rep: dict) -> list:
    """Compare `rep` with the saved state (mode 600, per router) and post what is new: an unknown device, an item that
    turned FAIL. The first run only records the baseline; an item that is SKIP now keeps its last known state. The
    state moves only after a post succeeded."""
    st = _load_state()
    prev = (st.get("routers") or {}).get(r.url)
    by = {i["id"]: i for i in rep["items"]}
    unk_read = by["unknown_devices"]["status"] != "SKIP"
    unk = {d["mac"]: d for d in by["unknown_devices"]["evidence"] if "mac" in d} if unk_read else {}
    prev_unk = prev.get("unknown") if prev else None
    prev_unk = prev_unk if isinstance(prev_unk, list) else None
    prev_fail = prev.get("fail") if prev and isinstance(prev.get("fail"), list) else []
    fails = sorted({i["id"] for i in rep["items"] if i["status"] == "FAIL"} |
                   {x for x in prev_fail if by.get(x, {}).get("status") == "SKIP"})
    msgs = []
    if prev is None:
        msgs.append("baseline recorded: %s, %d FAIL item(s); nothing posted" % (
            "%d unknown device(s)" % len(unk) if unk_read else "unknown devices not read", len(fails)))
    else:
        new_dev = [d for m, d in sorted(unk.items()) if m not in prev_unk] if unk_read and prev_unk is not None else []
        new_fail = [by[x] for x in fails if x not in prev_fail]
        if new_dev or new_fail:
            payload = {"event": "xiaomi-router-audit", "router": r.url, "time": int(time.time()),
                       "new_unknown_devices": [{k: d.get(k) for k in ("mac", "vendor", "name", "node")}
                                               for d in new_dev],
                       "new_fail": [{"id": i["id"], "title": i["title"], "hint": i["hint"]} for i in new_fail],
                       "summary": rep["summary"]}
            post(url, payload)
            msgs.append("posted: %d new unknown device(s), %d new FAIL item(s)" % (len(new_dev), len(new_fail)))
        else:
            msgs.append("nothing new")
        if unk_read and prev_unk is None:
            msgs.append("unknown devices: baseline recorded")
    routers = dict(st.get("routers") or {})
    routers[r.url] = {"unknown": sorted(unk) if unk_read else prev_unk, "fail": fails, "time": int(time.time())}
    client._write_private(state_path(), json.dumps({"routers": routers}, indent=2, sort_keys=True) + "\n")
    return msgs


def audit(r, args) -> tuple:
    if args.action == "fix":
        if args.notify_url_file or args.watch is not None:
            raise UsageError("--notify-url-file and --watch belong to `audit` without `fix`")
        only, block = _fix_args(args)
        return fix(r, args, only, block)
    if args.only or args.block:
        raise UsageError("--only and --block belong to `audit fix`")
    if args.watch is not None and args.watch < 10:
        raise UsageError("--watch SECONDS must be 10 or more")
    if args.watch is not None and not args.notify_url_file:
        raise UsageError("--watch needs --notify-url-file (the webhook)")
    url = notify_url(args)
    if args.watch is not None:
        return _watch(r, args, url)
    rep = run_audit(r, args)
    lines = _lines(rep)
    if url:
        msgs = notify_once(r, url, rep)
        rep["notify"] = msgs
        lines += ["notify: " + m for m in msgs]
    return lines, rep, 1 if rep["summary"]["fail"] else 0


def _watch(r, args, url: str) -> tuple:
    """Run the audit every --watch seconds until interrupted (exit 130); one line per run (JSON with --json). A failed
    run or post is reported on stderr and tried again next time; an expired session ends it (exit 4: it never logs in
    again by itself). The first run fails fast (a wrong router is an error, not something to wait for); a wrong URL
    shows only when a post is due, and is then retried like any failed post."""
    first = True
    while True:
        try:
            rep = run_audit(r, args)
            msgs = notify_once(r, url, rep)
            if getattr(args, "json", False):
                print(json.dumps({"time": int(time.time()), "status": rep["status"], "summary": rep["summary"],
                                  "notify": msgs}), flush=True)
            else:
                print("%s audit %s: %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), rep["status"], "; ".join(msgs)),
                      flush=True)
        except AuthRequired:
            raise
        except (RouterError, OSError) as e:
            if first:
                raise
            print("audit: %s (will try again)" % (e if isinstance(e, RouterError) else type(e).__name__),
                  file=sys.stderr, flush=True)
        first = False
        SLEEP(args.watch)
