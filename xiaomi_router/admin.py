"""Router features added in 0.5.0: a read-only API passthrough (`api`), a masked support snapshot (`diag export`), the
firmware check, the LED, blocking a device's internet access, Wi-Fi settings (`wifi set`), the admin password (plan
only), a settings backup (`config backup`), bandwidth and QoS.

The calls come from the router's own settings pages (RN06 firmware 2.0.83), read as saved page code; where the saved
window did not show a field, the plan says it is inferred (docs/API-NOTES.md, "0.5.0 endpoints"). Every write goes
through `commands._write`: plan, --dry-run / confirm, apply, read back. Replies reach the output only through
`mask_secrets` or allowlisted fields.
"""

from __future__ import annotations

import json
import os
import re
import time

from . import __version__, commands as C
from .client import Router
from .errors import AuthRequired, RouterError, Unreachable, UsageError

PAGE = "from the router's own page (firmware 2.0.83: %s)"
INFERRED = "from the router's own page (firmware 2.0.83: %s), partly inferred: %s"

# --- masking ----------------------------------------------------------------------------------------------------------

SECRET_KEY = re.compile(r"(?i)pass|pwd|psk|key|token|secret|serial|imei|username|^sn$")
SERIAL_ID = re.compile(r"^\d{3,}/\S+$")  # init_info `id` (NNNNN/XXXXXXXX): the unit's serial number
MASK_NOTE = ("values under keys matching pass, pwd, psk, key, token, secret, serial, imei, username or sn, an `id` in "
             "serial-number form, session tokens and long hex strings are replaced by ***")


def mask_secrets(v):
    """`v` with every value under a key that names a secret replaced by "***" (an empty value stays empty: it says
    "not set"), `id` values in serial-number form masked, session tokens and long hex strings in text masked
    (commands.mask) and control characters replaced; nested objects and lists too."""
    if isinstance(v, dict):
        out = {}
        for k, x in v.items():
            ks = C._clean(str(k))
            if SECRET_KEY.search(ks) and x not in (None, "", [], {}):
                out[ks] = "***"
            elif ks == "id" and isinstance(x, str) and SERIAL_ID.match(x):
                out[ks] = "***"
            else:
                out[ks] = mask_secrets(x)
        return out
    if isinstance(v, list):
        return [mask_secrets(x) for x in v]
    if isinstance(v, str):
        return C._clean(C.mask(v))
    return v


def _new_file(path: str, body: bytes) -> None:
    """Write `body` to a new file (mode 600; an existing file or symlink is refused, never replaced)."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise UsageError("%s already exists; give a new file name" % path)
    except OSError as e:
        raise UsageError("%s: %s" % (path, e.strerror or "cannot be created"))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        os.remove(path)
        raise


def _check_new(path: str) -> None:
    if os.path.lexists(path):
        raise UsageError("%s already exists; give a new file name" % path)
    d = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(d):
        raise UsageError("%s: the directory %s does not exist" % (path, d))


def _dry(lines: list, plan: dict) -> tuple:
    return lines + ["dry run: nothing sent"], {"plan": plan, "applied": False, "verified": None, "dry_run": True}, 0


# --- api: read-only passthrough -----------------------------------------------------------------------------------------

API_DENY = ("set_", "add_", "del", "delete", "remove", "reboot", "reset", "shutdown", "upgrade", "upload", "restore",
            "flash", "apply", "start", "stop", "switch", "bind", "unbind", "edit", "manually_add", "c_backup",
            "c_download", "_test", "active", "request",
            # also refused here: a login attempt counts towards the lockout; the rest act or change something
            "login", "logout", "_opt", "r_ip_conflict", "reload", "save", "speed", "sys_log", "qos_mode", "qos_limits",
            "effect_light")
API_ENDS = re.compile(r"_(up|down|on|off)$")  # wifi_up, wifi_down, dmz_off ...
# The endpoints `api` sends without --i-know-this-is-read-only: each a read, with the parameters it may take (any
# other parameter is refused: on this firmware some reads change things when given one, e.g. misystem/led on=0).
# Sources: what the CLI itself reads, the read calls in the saved 2.0.83 page code (home, setting/upgrade,
# setting/wifi, setting/safe, prosetting/qos) and the wizard's read-only calls (init.js, 2.0.61).
API_READS = {
    # read by the CLI
    "xqsystem/init_info": (), "misystem/topo_graph": (), "misystem/status": (), "misystem/newstatus": (),
    "misystem/devicelist": ("mlo",), "xqnetwork/pppoe_status": (), "xqnetwork/wan_info": (),
    "xqnetwork/get_wan_status": (), "xqnetwork/wan_link": (), "xqnetwork/lan_info": (), "xqnetwork/lan_dhcp": (),
    "xqnetwork/wifi_detail_all": (), "xqnetwork/wifi_list": (), "xqnetwork/macbind_info": (),
    "xqsystem/portforward": ("ftype",), "xqnetwork/portforward": ("ftype",), "xqsystem/upnp": (),
    "xqsystem/check_rom_update": (), "misystem/qos_info": (), "xqnetwork/get_addnode_status": (),
    "xqnetwork/check_wan_type": (), "misystem/pppoe_status": (), "xqsystem/country_code": (),
    "misystem/get_ps_service": ("service",), "misystem/get_ps_map": (),  # `wan port`, `ports` (2.0.61, read live)
    # read by the router's own pages (saved 2.0.83 code) or its wizard (init.js 2.0.61)
    "xqnetwork/wifi_macfilter_info": (), "misystem/web_access_info": (), "xqsystem/get_location": (),
    "misystem/sys_time": (), "misystem/router_name": (), "misystem/router_info": (), "misystem/feature_info": ()}
OVERRIDE = "--i-know-this-is-read-only"
ENDPOINT_RE = re.compile(r"[a-z][a-z0-9_]{0,31}/[A-Za-z0-9_]{1,64}")
PARAM_RE = re.compile(r"([A-Za-z0-9_]{1,64})=(.{0,256})", re.S)


def api_refusal(endpoint: str, params=(), override: bool = False) -> str | None:
    """Why `api` does not send `endpoint` with `params` (their names), or None. Known reads (API_READS) go with the
    parameters listed for them only. Anything else only with `override` and no parameters, and never when the method
    name holds a verb that changes the router or acts (API_DENY, substrings, case-insensitive): this firmware also
    writes through GET requests whose names say nothing (misystem/led, qos_mode, set_lan_ip ...)."""
    params = set(params)
    if endpoint in API_READS:
        extra = sorted(params - set(API_READS[endpoint]))
        if extra:
            return "%s takes %s here, not %s" % (endpoint, ", ".join(API_READS[endpoint]) or "no parameters",
                                                ", ".join(extra))
        return None
    method = endpoint.split("/", 1)[1].lower()
    verb = next((v for v in API_DENY if v in method), None) or (API_ENDS.search(method) or [None])[0]
    if verb:
        return "%s looks like a call that changes the router or acts (%r)" % (endpoint, verb.strip("_"))
    if not override:
        return ("%s is not on the list of known read endpoints; when you know it only reads, add %s (then without "
                "parameters)" % (endpoint, OVERRIDE))
    if params:
        return "%s is not a known read endpoint: with %s it is sent without parameters only" % (endpoint, OVERRIDE)
    return None


def api(r: Router, args) -> tuple:
    ep = (args.endpoint or "").strip().strip("/")
    if not ENDPOINT_RE.fullmatch(ep):
        raise UsageError("ENDPOINT must look like misystem/newstatus (MODULE/METHOD)")
    params = {}
    for kv in args.params or []:
        m = PARAM_RE.fullmatch(kv)
        if not m or any(not c.isprintable() for c in m.group(2)):
            raise UsageError("parameters are KEY=VALUE (KEY letters, digits, _; VALUE printable, at most 256)")
        params[m.group(1)] = m.group(2)
    override = bool(getattr(args, "i_know_this_is_read_only", False))
    why = api_refusal(ep, params, override)
    if why:
        raise UsageError("refused: %s; `api` only reads, nothing was sent. Use the command made for it (see "
                         "`xiaomi-router --help`)" % why)
    reply = r.call(ep, query=params or None)
    shown = mask_secrets({k: v for k, v in reply.items() if k != "code"})
    data = {"router": r.url, "endpoint": ep, "params": params, "reply": shown, "masked": MASK_NOTE,
            "known_read": ep in API_READS}
    return json.dumps(shown, indent=2, ensure_ascii=False, sort_keys=True).splitlines(), data, 0


# --- diag export ---------------------------------------------------------------------------------------------------------

def _diag_reads(r: Router) -> list:
    """(label, read) for the fixed list of read endpoints a support snapshot holds."""
    pub = lambda ep: (ep, lambda: r.public(ep))
    get = lambda ep, q=None: (ep + ("?" + "&".join("%s=%s" % kv for kv in q.items()) if q else ""),
                              lambda: r.call(ep, query=q))
    return [pub("xqsystem/init_info"), pub("misystem/topo_graph"), get("misystem/newstatus"), get("misystem/status"),
            get("xqnetwork/get_wan_status"), get("xqnetwork/wan_link"), get("xqnetwork/pppoe_status"),
            get("xqnetwork/lan_info"), get("xqnetwork/lan_dhcp"), get("misystem/devicelist", {"mlo": 1}),
            get("xqnetwork/wifi_detail_all"), get(C._dhcp_mod(r) + "/macbind_info"),
            get(C._pf_mod(r) + "/portforward", {"ftype": 1}), get(C._pf_mod(r) + "/portforward", {"ftype": 2}),
            get("xqsystem/upnp"), get("misystem/qos_info"), get("xqsystem/check_rom_update")]


def diag(r: Router, args) -> tuple:
    path = args.file
    _check_new(path)
    reads = _diag_reads(r)
    plan = {"summary": "write a masked snapshot of %d read-only endpoints to %s (mode 600)" % (len(reads), path),
            "requests": ["GET " + label for label, _ in reads], "note": "masked: " + MASK_NOTE}
    lines = ["plan: " + plan["summary"]] + ["  " + x for x in plan["requests"]]
    if getattr(args, "dry_run", False):
        lines, data, rc = _dry(lines, plan)
        return [x.replace("nothing sent", "nothing sent, nothing written") for x in lines], data, rc
    out, errors = {}, []
    for label, read in reads:
        try:
            out[label] = mask_secrets(read())
        except RouterError as e:
            if isinstance(e, (AuthRequired, Unreachable)):
                raise
            out[label] = {"error": str(e)}
            errors.append(label)
    doc = {"tool": "xiaomi-router-cli %s" % __version__, "time": time.strftime("%Y-%m-%d %H:%M:%S %z"),
           "router": r.url, "masked": MASK_NOTE, "replies": out}
    body = (json.dumps(doc, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    _new_file(path, body)
    lines = ["wrote %s (%d bytes, mode 600): %d endpoint(s)%s; secrets masked" % (
        path, len(body), len(reads), ", %d answered with an error (%s)" % (len(errors), ", ".join(errors))
        if errors else "")]
    return lines, {"router": r.url, "file": path, "bytes": len(body), "endpoints": [x for x, _ in reads],
                   "errors": errors, "applied": True, "verified": True, "masked": MASK_NOTE}, 0


# --- firmware check ------------------------------------------------------------------------------------------------------

def firmware(r: Router, args) -> tuple:
    info = r.public("xqsystem/init_info")
    reply = r.call("xqsystem/check_rom_update")
    shown = mask_secrets({k: v for k, v in reply.items() if k != "code"})
    need = C._int(reply.get("needUpdate"))
    installed = C._str(info.get("romversion")) or None
    latest = C._str(reply.get("version")) or None
    avail = {1: True, 0: False}.get(need)
    size = C._str(reply.get("size") or reply.get("filesize")) or None
    lines = ["installed: %s" % (installed or "?"),
             "update:    %s" % ("AVAILABLE: %s%s" % (latest or "?", " (%s)" % size if size else "") if avail else
                                "none (latest %s)" % (latest or installed or "?") if avail is False else
                                "not reported (no needUpdate in the reply)"),
             "note:      install it on the router's page (Settings > Status); this tool does not upgrade"]
    return lines, {"router": r.url, "installed": installed, "update_available": avail,
                   "version": latest if avail else None, "reply": shown,
                   "source": PAGE % "web/setting/upgrade, $.getJSON"}, 0


# --- LED -------------------------------------------------------------------------------------------------------------------

LED_SOURCE = INFERRED % ("web/setting/upgrade", "the page shows misystem/led and ethled's field `on` (0 / 1); "
                         "led's own fields, the method and the state read are outside the saved code (sent as GET "
                         "with `on`, state from `status`, as for ethled)")


def _led_state(r: Router):
    v = C._int(r.call("misystem/led").get("status"))
    return {1: True, 0: False}.get(v)


def led(r: Router, args) -> tuple:
    action = args.action or "status"
    cur = _led_state(r)
    word = {True: "on", False: "off", None: "not reported"}
    if action == "status":
        return ["LED: %s" % word[cur]], {"router": r.url, "led": cur, "source": LED_SOURCE}, 0
    want = action == "on"
    if cur is want:
        return (["the LED is already %s; nothing sent" % action],
                {"router": r.url, "plan": None, "applied": False, "verified": True, "led": want}, 0)
    plan = {"unit": C._target(r), "summary": "turn the router's LED %s" % action,
            "requests": ["GET misystem/led on=%d" % want], "note": LED_SOURCE}

    def apply():
        r.call("misystem/led", query={"on": 1 if want else 0})

    def verify():
        now = _led_state(r)
        return (None, "applied; the router does not report the LED state") if now is None else \
            (now is want, "the router reports the LED %s" % word[now])
    return C._write(args, plan, apply, verify)


# --- block / unblock (internet access of one device) ----------------------------------------------------------------------

BLOCK_SOURCE = INFERRED % ("web/home, devices:kick_out / add_back: $.ajax GET",
                           "the page sends `mac` and a key named by the device row (`data.type`), 0 to block and 1 to "
                           "allow; that key is taken to be `wan` (internet access) and the state is read from the "
                           "device list's `authority.wan`")
BLOCK_NOTE = ("the device keeps its Wi-Fi / LAN connection and its address; only its internet access changes. " +
              BLOCK_SOURCE)


def _access(r: Router) -> tuple:
    """([{mac, name, ips, internet, is_ap}], caller MAC) from the device list; `internet` from `authority.wan`
    (True / False / None when not reported)."""
    ep = "misystem/devicelist"
    reply = r.call(ep, query={"mlo": 1})
    out = []
    for d in C._items(reply, "list", ep):
        auth = d.get("authority") if isinstance(d.get("authority"), dict) else {}
        wan = C._int(auth.get("wan"))
        out.append({"mac": C._mac_norm(d.get("mac")) or C._str(d.get("mac")), "raw_mac": C._str(d.get("mac")),
                    "name": C._str(d.get("name") or d.get("oname") or d.get("mac")),
                    "ips": [C._str(x.get("ip")) for x in d.get("ip") or [] if isinstance(x, dict) and x.get("ip")]
                    if isinstance(d.get("ip"), list) else [],
                    "internet": {1: True, 0: False}.get(wan), "is_ap": C._int(d.get("isap"), 0) != 0})
    return out, C._mac_norm(reply.get("mac"))


def block(r: Router, args) -> tuple:
    words = list(getattr(args, "words", None) or [])
    if words in ([], ["list"]):
        devs, _ = _access(r)
        known = [d for d in devs if d["internet"] is not None]
        shown = [{k: d[k] for k in ("mac", "name", "ips")} for d in devs if d["internet"] is False]
        lines = ["%-17s %-15s %s" % (d["mac"], ",".join(d["ips"]) or "-", d["name"]) for d in shown] or \
            ["no device in the device list is blocked" if known else
             "the device list does not report internet access (authority.wan)"]
        lines.append("note: from the device list; a blocked device that is offline may not be listed")
        return lines, {"router": r.url, "blocked": shown, "reported": bool(known), "source": BLOCK_SOURCE}, 0
    if len(words) != 1:
        raise UsageError("usage: block MAC | block list")
    return _mac_filter(r, args, C._mac(words[0]), allow=False)


def unblock(r: Router, args) -> tuple:
    return _mac_filter(r, args, C._mac(args.mac), allow=True)


def _mac_filter(r: Router, args, mac: str, allow: bool) -> tuple:
    devs, caller = _access(r)
    if not allow:
        if caller and mac == caller:
            raise UsageError("%s is this host's own MAC (the device list says so): blocking it cuts this host off "
                             "the internet; nothing sent" % mac)
        own = C._main_mac(r)
        if mac == own or any(d["is_ap"] and d["mac"] == mac for d in devs):
            raise UsageError("%s is the router or a mesh node; nothing sent" % mac)
    dev = next((d for d in devs if d["mac"] == mac), None)
    if dev and dev["internet"] is allow:
        return (["%s (%s) is already %s; nothing sent" % (mac, dev["name"], "allowed" if allow else "blocked")],
                {"router": r.url, "plan": None, "applied": False, "verified": True, "mac": mac}, 0)
    form = {"mac": dev["raw_mac"] if dev and dev["raw_mac"] else mac, "wan": 1 if allow else 0}
    plan = {"unit": C._target(r),
            "summary": "%s internet access for %s%s" % (
                "allow" if allow else "block", mac, " (%s)" % dev["name"] if dev else " (not in the device list now)"),
            "requests": ["GET xqsystem/set_mac_filter mac=%s wan=%d" % (form["mac"], form["wan"])], "note": BLOCK_NOTE}
    before = {d["mac"]: d["internet"] for d in devs if d["mac"] != mac}

    def apply():
        r.call("xqsystem/set_mac_filter", query=form)

    def verify():
        now, _ = _access(r)
        d = next((x for x in now if x["mac"] == mac), None)
        if d is None:
            return None, "applied; %s is not in the device list now (offline), so it was not read back" % mac
        if d["internet"] is None:
            return None, "applied; the device list does not report internet access (authority.wan)"
        changed = [x["mac"] for x in now if x["mac"] in before and x["internet"] != before[x["mac"]]]
        if d["internet"] is not allow:
            return False, "the device list still shows %s %s" % (mac, "blocked" if allow else "allowed")
        if changed:
            return False, "%s is %s, but the access of %s changed too" % (mac, "allowed" if allow else "blocked",
                                                                        ", ".join(changed[:3]))
        return True, "the device list shows %s %s" % (mac, "allowed" if allow else "blocked")
    return C._write(args, plan, apply, verify)


# --- wifi set ----------------------------------------------------------------------------------------------------------------

WIFI_KEYS = ("on", "ssid", "encryption", "channel", "bandwidth", "hidden", "txpwr", "pwd")
RADIOS = {"wl1": 1, "wl0": 2, "wl2": 3}  # Xiaomi's interface names: wl1 2.4 GHz, wl0 5 GHz, wl2 a second 5 GHz radio
BAND_NAME = {1: "2.4G", 2: "5G", 3: "5G-2"}
WIFI_TIMEOUT = 50.0  # the page's own timeout for set_all_wifi (50000 ms)
PWD_UNSAFE = set("&<>\"'%\\")  # the page passes passwords through $.pwddecode (not read): keep only plain ones
WIFI_SOURCE = INFERRED % ("web/setting/wifi, wifiSubmitHandler and the band-steering switch: $.ajax POST "
                          "xqnetwork/set_all_wifi, user_confirm and need_confirm", "the page lines that build band 1 "
                          "and band 2 were not read: the fields follow band 3 (on3, ssid3, encryption3, channel3, "
                          "bandwidth3, hidden3, txpwr3, pwd3) and are checked against this router's page before "
                          "anything is sent; radios by interface name (wl1 2.4 GHz, wl0 5 GHz)")


def _radios(reply: dict) -> dict:
    """{1: entry, 2: entry, [3: entry]} of wifi_detail_all by interface name, each band checked against its channel."""
    ep = "xqnetwork/wifi_detail_all"
    radios = {}
    for w in C._items(reply, "info", ep):
        n = RADIOS.get(C._str(w.get("ifname")))
        if n and n not in radios:
            radios[n] = w
    if 1 not in radios or 2 not in radios:
        raise RouterError("%s does not list wl1 (2.4 GHz) and wl0 (5 GHz); this router's radios are not the ones this "
                          "command knows; nothing sent" % ep)
    for n, w in radios.items():
        ch = _live(w, "channel")
        if C._int(ch) and (C._int(ch) <= 14) != (n == 1):
            raise RouterError("%s: %s reports channel %s, not a %s channel; nothing sent" % (
                ep, C._str(w.get("ifname")), ch, BAND_NAME[n]))
    return radios


def _live(w: dict, key: str):
    ci = w.get("channelInfo") if isinstance(w.get("channelInfo"), dict) else {}
    return ci.get(key)


def _page_wifi_keys(r: Router) -> list:
    """The key sets of the requestData objects the router's own Wi-Fi page sends to set_all_wifi (those with ssid1)."""
    html = r.page("setting/wifi")
    if "xqnetwork/set_all_wifi" not in set(C._API_REF.findall(html)):
        raise RouterError("the router's own page web/setting/wifi does not use xqnetwork/set_all_wifi (this firmware's "
                          "page differs from the one this call was read from); nothing was sent")
    sets = [set(re.findall(r"(?:^|[{,])\s*([A-Za-z_]\w*)\s*:", "{" + b))
            for b in re.findall(r"requestData\s*=\s*\{([^{}]*)\}", html)]
    return [s for s in sets if "ssid1" in s]


def _caller_link(r: Router):
    """This host's link to the router as the device list shows it ("wired", "5G", ...), or None when not listed."""
    ep = "misystem/devicelist"
    reply = r.call(ep, query={"mlo": 1})
    caller = C._mac_norm(reply.get("mac"))
    entry = next((d for d in C._items(reply, "list", ep) if caller and C._mac_norm(d.get("mac")) == caller), None)
    if entry is None:
        return None
    names, _ = C._type_names(r)
    return names.get(C._int(entry.get("type")), C._str(entry.get("type")) or None)


def wifi_set(r: Router, args) -> tuple:
    from . import setup
    if args.ssid is None and args.password_file is None and args.hidden is None:
        raise UsageError("wifi set needs --ssid, --password-file or --hidden")
    if args.ssid is not None:
        setup.check_ssid(args.ssid, "--ssid")
    info = r.public("xqsystem/init_info")
    new_pw = None
    if args.password_file:
        new_pw = setup.secret_file(args.password_file, "the Wi-Fi password file", 8, 63)
        setup.check_wifi_password(new_pw, C._int(info.get("wifi_complexPwd")) == 1, "the Wi-Fi password")
    ep = "xqnetwork/wifi_detail_all"
    reply = r.call(ep)
    radios = _radios(reply)
    if C._int(reply.get("bsd")) not in (0, 1):
        raise RouterError("%s reports no band steering state (bsd); the request depends on it; nothing sent" % ep)
    bsd = C._int(reply.get("bsd")) == 1
    band = args.band or "all"
    if bsd and band != "all":
        raise UsageError("band steering is on (one network for 2.4 and 5 GHz): use --band all")
    targets = sorted(radios) if band == "all" else [1] if band == "2g" else [n for n in radios if n >= 2]
    sends = [1] if bsd else sorted(radios)
    # the page's own request fields: refuse unless this router's page sends exactly these (band 3 may be absent)
    form, shown, notes = {"bsd": 1 if bsd else 0}, ["bsd=%d" % (1 if bsd else 0)], []
    for n in sends:
        w = radios[n]
        missing = [k for k in ("status", "ssid", "encryption", "hidden", "txpwr") if C._str(w.get(k)) == ""] + \
            [k for k in ("channel", "bandwidth") if C._str(w.get(k)) == "" and C._str(_live(w, k)) == ""]
        if missing:
            raise RouterError("%s: %s reports no %s, so it cannot be sent back as it is; nothing sent" % (
                ep, C._str(w.get("ifname")), ", ".join(missing)))
        change = n in targets or bsd
        enc = C._str(w.get("encryption"))
        pwd = C._str(w.get("password"))
        if change and new_pw is not None:
            if enc.lower() in ("none", "open", ""):
                raise UsageError("the %s network is open (encryption %s): a password also needs an encryption, which "
                                 "this command does not set; nothing sent" % (BAND_NAME[n], enc or "none"))
            pwd, pwd_shown = new_pw, "<new, from %s>" % args.password_file
        else:
            if enc.lower() not in ("none", "open", "") and not pwd:
                raise UsageError("the router does not report the %s password, so it cannot be kept: give "
                                 "--password-file; nothing sent" % BAND_NAME[n])
            if PWD_UNSAFE & set(pwd):
                raise UsageError("the current %s password has a character (& < > quotes %% \\) the router's page "
                                 "decodes before sending ($.pwddecode, not read), so it is not sent back as it is: "
                                 "give --password-file; nothing sent" % BAND_NAME[n])
            pwd_shown = "<kept as the router reports it>" if pwd else ""
        channel, bandwidth = w.get("channel"), w.get("bandwidth")
        if C._str(channel) == "":
            channel = _live(w, "channel")
            notes.append("%s: the router reports no configured channel, so the live channel %s is sent: automatic "
                         "channel selection may end" % (BAND_NAME[n], C._str(channel)))
        if C._str(bandwidth) == "":
            bandwidth = _live(w, "bandwidth")
        vals = {"on": C._str(w.get("status")), "ssid": args.ssid if change and args.ssid is not None else
                C._str(w.get("ssid")), "encryption": enc, "channel": C._str(channel), "bandwidth": C._str(bandwidth),
                "hidden": ({"on": "1", "off": "0"}[args.hidden] if change and args.hidden else C._str(w.get("hidden"))),
                "txpwr": C._str(w.get("txpwr")), "pwd": pwd}
        for k in WIFI_KEYS:
            form["%s%d" % (k, n)] = vals[k]
            shown.append("%s%d=%s" % (k, n, pwd_shown if k == "pwd" else vals[k]))
    if not bsd:
        form["user_confirm"] = 0
        shown.append("user_confirm=0")
    page_sets = _page_wifi_keys(r)
    refs = [s for s in page_sets if ("ssid2" in s) != bsd and (not bsd or "bsd" in s)]
    optional = set() if 3 in radios else {"%s3" % k for k in WIFI_KEYS}
    mine = set(form)
    fits = [s for s in refs if not mine - s and not (s - mine - optional)]
    if not fits:
        diff = ("; ".join("the page sends %s, this command %s" % (
            ", ".join(sorted(s - mine - optional)) or "nothing more", ", ".join(sorted(mine - s)) or "nothing more")
            for s in refs[:2]) if refs else "no set_all_wifi request found in the page code")
        raise RouterError("the router's own Wi-Fi page builds set_all_wifi with other fields than this command (%s); "
                          "nothing was sent" % diff)
    link = None
    try:
        link = _caller_link(r)
    except RouterError as e:
        if isinstance(e, (AuthRequired, Unreachable)):
            raise
    on_wifi = link is not None and link.rstrip("?") not in ("wired", "mesh")
    if on_wifi and not args.from_wifi:
        raise UsageError("this host is on this router's Wi-Fi (%s, as the device list shows it): the change drops it "
                         "mid-way and the read-back fails. Run it from a wired host, or add --from-wifi; nothing "
                         "sent" % link)
    changes = ", ".join(x for x in ("SSID %s" % args.ssid if args.ssid is not None else "",
                                    "a new password" if new_pw is not None else "",
                                    "hidden %s" % args.hidden if args.hidden else "") if x)
    plan = {"unit": C._target(r),
            "summary": "set %s on the %s Wi-Fi%s" % (changes, "/".join(BAND_NAME[n] for n in targets),
                                                     " (band steering: one network)" if bsd else ""),
            "requests": ["POST xqnetwork/set_all_wifi " + " ".join(shown)],
            "note": "WARNING: every Wi-Fi client of this router and of its mesh satellites drops and has to rejoin%s; "
                    "the Wi-Fi restarts (about a minute, longer on a DFS channel: when the router asks to confirm "
                    "that wait (need_confirm), the same request goes again with user_confirm=1, as the page does). "
                    "%s. Everything not given is sent as the router reports it. %s%s" % (
                        " with the new name / password" if args.ssid is not None or new_pw is not None else "",
                        "This host is on this router's Wi-Fi (--from-wifi): expect to lose the connection" if on_wifi
                        else "This host's link: %s" % (link or "not in the device list (unknown)"), WIFI_SOURCE,
                        "".join(". " + x for x in notes))}
    pw_changed = new_pw is not None
    new_pw = None
    before = {C._str(w.get("ifname")): w for w in C._items(reply, "info", ep)}
    ours = [C._str(w.get("ifname")) for w in radios.values()]

    def apply():
        try:
            rep = r.call("xqnetwork/set_all_wifi", form=form, timeout=WIFI_TIMEOUT)
            res = {"answered": True, "cac_time": C._int(rep.get("cac_time"))}
            if C._int(rep.get("need_confirm")) == 1 and "user_confirm" in form:
                res["need_confirm"] = True
                rep = r.call("xqnetwork/set_all_wifi", form=dict(form, user_confirm=1), timeout=WIFI_TIMEOUT)
                res["cac_time"] = C._int(rep.get("cac_time"))
        except Unreachable:
            return {"answered": False}
        return res

    def read():
        by = {C._str(w.get("ifname")): w for w in C._items(r.call(ep), "info", ep)}
        bad = []
        for n in sorted(radios):
            w, k = by.get(C._str(radios[n].get("ifname"))) or {}, str(1 if bsd else n)
            want = {"ssid": form["ssid" + k], "hidden": form["hidden" + k], "password": form["pwd" + k]}
            if not bsd or n == 1:  # with band steering the other radios follow band 1's name, password, hidden flag
                want.update(encryption=form["encryption" + k], status=form["on" + k])
            for key, v in want.items():
                if C._str(w.get(key)) != C._str(v):
                    bad.append("%s %s" % (BAND_NAME[n], "password differs" if key == "password" else
                                          "%s is %s, not %s" % (key, C._str(w.get(key)) or "-", C._str(v))))
        for name, w in before.items():  # the guest network and anything else this call does not set: unchanged
            if name not in ours and any(C._str(w.get(x)) != C._str((by.get(name) or {}).get(x))
                                        for x in ("ssid", "password", "encryption", "status", "hidden")):
                bad.append("%s changed too" % (name or "a network"))
        if bad:
            return False, "the router reports: " + "; ".join(bad)
        return True, "the router reports %s on %s; other networks unchanged" % (
            ", ".join(x for x in ("SSID %s" % args.ssid if args.ssid is not None else "",
                                  "the new password (not shown)" if pw_changed else "",
                                  "hidden %s" % args.hidden if args.hidden else "") if x),
            "/".join(BAND_NAME[n] for n in targets))
    return C._write(args, plan, apply, lambda: C._settled(read, True))


# --- admin password (plan only) ------------------------------------------------------------------------------------------

ADMIN_NOTE = ("NOT SENT: the router's own page (web/setting/safe, firmware 2.0.83, $('#setRouterPwd') submit) builds "
              "oldPwd, newPwd, newPwd256 and nonce in code outside the saved page window (it ends at their "
              "declarations), and the method is not shown either, so this command only plans. A wrong oldPwd may count "
              "as a failed login (the router locks the login after repeated failures). Change the password on the "
              "router's page (Settings > Security), then store the new one where `login` reads it "
              "(~/.config/xiaomi-router/routers/<host>.password, mode 600)")


def admin_password(r: Router, args) -> tuple:
    from . import setup
    if not args.new_password_file:
        raise UsageError("admin-password set needs --new-password-file FILE (mode 600)")
    pw = setup.secret_file(args.new_password_file, "the new admin password file", 1, 64)
    setup.check_admin_password(pw)
    pw = None
    plan = {"summary": "change the admin password of %s (plan only: not sent by this version)" % r.url,
            "requests": ["[NOT SENT] xqsystem/set_name_password oldPwd=<built from the current admin password> "
                         "newPwd=<the new password, encrypted> newPwd256=<the new password, encrypted> nonce=<made "
                         "when sent>"],
            "note": ADMIN_NOTE}
    lines = ["plan: " + plan["summary"]] + ["  " + x for x in plan["requests"]] + ["  note: " + ADMIN_NOTE]
    if getattr(args, "dry_run", False):
        return _dry(lines, plan)
    err = ("refused: this version does not send xqsystem/set_name_password (its request build is not known; see the "
           "note); nothing sent")
    return lines + [err], {"plan": plan, "applied": False, "verified": None, "error": err}, 1


# --- config backup -----------------------------------------------------------------------------------------------------------

FILE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")  # RN06 2.0.83 names it 2026-01-02--03:04:05.tar.gz
BACKUP_SOURCE = PAGE % "web/setting/upgrade, config:backup: $.getJSON misystem/c_backup keys=<the checked data-key " \
                       "values, comma-separated>, then misystem/c_download/<reply file>"


def _backup_keys(html: str) -> list:
    """The data-key values of the page's backup list (its #selectBackupList template), in page order."""
    m = re.search(r"""id=["']selectBackupList["'][^>]*>(.*?)</script>""", html, re.S)
    return list(dict.fromkeys(re.findall(r"""data-key=["']([A-Za-z0-9_]{1,64})["']""", m.group(1)))) if m else []


def config(r: Router, args) -> tuple:
    path = args.file
    _check_new(path)
    html = r.page("setting/upgrade")
    missing = [ep for ep in ("misystem/c_backup", "misystem/c_download") if ep not in set(C._API_REF.findall(html))]
    if missing:
        raise RouterError("the router's own page web/setting/upgrade does not use %s; nothing was sent" %
                          ", ".join(missing))
    offered = _backup_keys(html)
    if not offered:
        raise RouterError("the router's page offers no backup items (no data-key in its backup list); nothing sent")
    keys = [k.strip() for k in args.keys.split(",") if k.strip()] if args.keys else offered
    unknown = [k for k in keys if k not in offered]
    if unknown or not keys:
        raise UsageError("--keys: %s not offered by the router's page (it offers: %s)" % (
            ", ".join(unknown) or "none given", ", ".join(offered)))
    plan = {"unit": C._target(r),
            "summary": "back up the router's settings (%s) to %s (mode 600)" % (", ".join(keys), path),
            "requests": ["GET misystem/c_backup keys=%s" % ",".join(keys), "GET misystem/c_download/<file the reply "
                                                                           "names>"],
            "note": "the backup holds the router's secrets (Wi-Fi and other passwords): keep the file private. " +
                    BACKUP_SOURCE}
    lines = ["plan: " + plan["summary"], "  TARGET UNIT: " + plan["unit"]] + ["  " + x for x in plan["requests"]]
    if getattr(args, "dry_run", False):
        return _dry(lines, plan)
    ok = C._confirm(args, lines)  # c_backup makes the router write a file holding its passwords: confirmed, as in MCP
    if ok is not None:
        error = "confirmation needed: add --yes to apply (or --dry-run to only see the plan)" if ok == 3 else \
            "not confirmed; nothing sent"
        return lines + [error], {"plan": plan, "applied": False, "verified": None, "error": error}, ok
    rep = r.call("misystem/c_backup", query={"keys": ",".join(keys)})
    name = C._str(rep.get("file"))
    if not FILE_RE.fullmatch(name) or ".." in name:
        raise RouterError("misystem/c_backup: unexpected reply (the file name is missing or not a plain name)")
    body = r.download("misystem/c_download/" + name)
    if not body:
        raise RouterError("misystem/c_download: the file is empty; nothing saved")
    _new_file(path, body)
    return lines + ["saved %s (%d bytes, mode 600); never share it: it holds the router's passwords" % (path, len(body))], \
        {"router": r.url, "file": path, "bytes": len(body), "keys": keys, "applied": True, "verified": True,
         "source": BACKUP_SOURCE}, 0


# --- bandwidth -------------------------------------------------------------------------------------------------------------

BW_TIMEOUT = 120.0  # a speed test runs for tens of seconds
BW_FIELDS = ("download", "upload", "bandwidth", "bandwidth2", "downspeed", "upspeed")
BW_SOURCE = INFERRED % ("web/home: $.ajax POST misystem/bandwidth_test new=1 (download), POST xqnetdetect/netupspeed "
                        "(upload)", "the function that runs both and the reply fields of the test are outside the "
                        "saved code; the replies' download / upload / bandwidth / bandwidth2 are shown as the router "
                        "sends them (the page shows download in KB/s)")


def _mbit(v) -> str:
    """A rate in bytes per second as bits: Mbit/s, or kbit/s below 1 Mbit/s."""
    if v is None:
        return "?"
    return "%.1f Mbit/s" % (v * 8 / 1e6) if v * 8 >= 1e6 else "%d kbit/s" % round(v * 8 / 1e3)


def bandwidth(r: Router, args) -> tuple:
    if (args.action or "show") == "test":
        return _bandwidth_test(r, args)
    ep = "misystem/status"
    wan = C._obj(r.call(ep), "wan", ep)
    down, up = C._int(wan.get("downspeed")), C._int(wan.get("upspeed"))
    data = {"router": r.url, "down_bytes_s": down, "up_bytes_s": up,
            "max_down_bytes_s": C._int(wan.get("maxdownloadspeed")), "max_up_bytes_s": C._int(wan.get("maxuploadspeed")),
            "source": "misystem/status wan.downspeed / upspeed (bytes per second, the traffic now)"}
    lines = ["now:      down %s, up %s (traffic through the WAN at this moment)" % (_mbit(down), _mbit(up))]
    if data["max_down_bytes_s"] or data["max_up_bytes_s"]:
        lines.append("peak:     down %s, up %s" % (_mbit(data["max_down_bytes_s"]), _mbit(data["max_up_bytes_s"])))
    lines.append("line speed: `xiaomi-router bandwidth test` (saturates the line)")
    return lines, data, 0


def _bandwidth_test(r: Router, args) -> tuple:
    plan = {"unit": C._target(r), "summary": "run the router's speed test (download, then upload)",
            "requests": ["POST misystem/bandwidth_test new=1", "POST xqnetdetect/netupspeed"],
            "note": "WARNING: the test saturates the internet line for up to a minute: calls, games and downloads "
                    "through the router suffer meanwhile. " + BW_SOURCE}

    def pick(rep):
        return {k: C._str(rep.get(k)) for k in BW_FIELDS if rep.get(k) not in (None, "")}
    res = {}

    def apply():
        res["download_test"] = pick(r.call("misystem/bandwidth_test", form={"new": 1}, timeout=BW_TIMEOUT))
        res["upload_test"] = pick(r.call("xqnetdetect/netupspeed", form={}, timeout=BW_TIMEOUT))
        return dict(res)

    def verify():
        text = "; ".join("%s: %s" % (k.replace("_", " "), ", ".join("%s %s" % kv for kv in v.items()) or "no numbers")
                         for k, v in res.items())
        return (True if all(res.values()) else None), "the router answered: " + text
    return C._write(args, plan, apply, verify)


# --- QoS -------------------------------------------------------------------------------------------------------------------

def qos(r: Router, args) -> tuple:
    ep = "misystem/qos_info"
    rep = r.call(ep)
    st = C._obj(rep, "status", ep)
    on, mode = C._int(st.get("on")), C._int(st.get("mode"))
    band = rep.get("band") if isinstance(rep.get("band"), dict) else {}
    items = rep.get("list") if isinstance(rep.get("list"), list) else None
    data = {"router": r.url, "enabled": {1: True, 0: False}.get(on), "mode": mode,
            "band": {k: C._str(band.get(k)) for k in ("upload", "download") if band.get(k) not in (None, "")} or None,
            "devices": len(items) if items is not None else None,
            "source": PAGE % "prosetting/qos, qosStatus: $.getJSON misystem/qos_info; status.on, status.mode"}
    lines = ["QoS:      %s, mode %s" % ({True: "on", False: "off", None: "not reported"}[data["enabled"]],
                                        mode if mode is not None else "?")]
    if data["band"]:
        lines.append("band:     up %s, down %s (as the router reports them)" % (data["band"].get("upload", "?"),
                                                                             data["band"].get("download", "?")))
    if items is not None:
        lines.append("devices:  %d entr%s in the QoS list" % (len(items), "y" if len(items) == 1 else "ies"))
    return lines, data, 0
