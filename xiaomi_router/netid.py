"""Identify the network around this host, whatever the router or ISP: the gateway fingerprint of `where --probe` (HTTP
title and Server header, UPnP description) and its kind (Xiaomi unit, another home router, an ISP-side router),
`listen` (a passive layer-2 survey with tcpdump), `scan` (mDNS and SSDP responders on the LAN) and `modem` (well-known
modem management addresses).

Read-only: nothing here logs in anywhere or sends a credential. Programs run only with a fixed argv, never through a
shell (`run_capture`, discover.run_command); the network is reached only through `http_get` and `udp_query`. Tests
replace all of them, and `is_root`.
"""

from __future__ import annotations

import html
import http.client
import ipaddress
import os
import re
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.parse

from . import __version__, client, commands as C, discover as D, oui as O
from .errors import RouterError, UsageError

UA = "xiaomi-router-cli/%s" % __version__
PROBE_MAX = 64 << 10  # bytes read from a page or a UPnP description
PROBE_TIMEOUT = 3.0


def _clip(v, n: int = 120):
    v = " ".join(C._clean(str(v)).split()) if v is not None else ""
    return v[:n] or None


def _why(e) -> str:
    if isinstance(e, socket.timeout):
        return "no answer (timed out)"
    if isinstance(e, ConnectionRefusedError):
        return "connection refused"
    return _clip("%s: %s" % (type(e).__name__, e), 100)


# --- network access (replaced in tests) ---------------------------------------------------------------------------------

def http_get(host: str, port: int, path: str, timeout: float) -> tuple:
    """(status, {lower-case header: value}, body up to PROBE_MAX bytes) of one plain HTTP GET: no credentials, no
    cookies, no proxy, no redirect followed. Raises OSError / HTTPException."""
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": UA, "Accept": "*/*", "Connection": "close"})
        resp = conn.getresponse()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read(PROBE_MAX)
    finally:
        conn.close()


def udp_query(dest: str, port: int, payload: bytes, wait: float, multicast: bool = False) -> list:
    """[(source IP, datagram)] answering one datagram sent to dest:port, collected for `wait` seconds (at most 512).
    Multicast leaves with TTL 1 (this link only)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if multicast:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        s.bind(("", 0))
        s.sendto(payload, (dest, port))
        out, deadline = [], time.monotonic() + wait
        while len(out) < 512:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            s.settimeout(left)
            try:
                data, addr = s.recvfrom(9000)
            except socket.timeout:
                break
            out.append((addr[0], data))
        return out
    finally:
        s.close()


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def run_capture(argv: list, seconds: float, on_line) -> tuple:
    """Run `argv` (fixed, no shell) for `seconds`, then stop it (SIGTERM); every stdout line goes to `on_line` as it
    comes, so what was read before the stop is kept. (exit status, stderr text)."""
    if not shutil.which(argv[0]):
        raise RouterError("%s is not installed (it reads the frames on the interface)" % argv[0])
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                         universal_newlines=True, errors="replace", env=dict(os.environ, LC_ALL="C"))
    timer = threading.Timer(seconds, p.terminate)
    timer.start()
    try:
        for line in p.stdout:
            on_line(line)
        err = p.stderr.read(64 << 10)
        p.wait(timeout=15)
    except subprocess.TimeoutExpired:
        p.kill()
        err = ""
    finally:
        timer.cancel()
        if p.poll() is None:
            p.kill()
    return p.returncode, err


# --- the gateway: kind and fingerprint ---------------------------------------------------------------------------------

CARRIER = re.compile(r"(?i)ericsson|redback|juniper|nokia|alcatel|lucent")  # carrier routers / BRAS / BNG
MIXED = re.compile(r"(?i)huawei|\bzte\b|cisco")  # carrier routers and ISP-supplied home gateways
# a gateway outside these is on the ISP's address space (a public address, or CGNAT 100.64.0.0/10)
HOME_NETS = [ipaddress.ip_network(x) for x in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
                                                "127.0.0.0/8")]
BRIDGED = ("this host is on the ISP's own segment, so the ISP line is bridged: the modem (if there is one) is a "
           "layer-2 device that ARP cannot see (`xiaomi-router modem` tells how to reach its management page)")


def classify(gw_ip: str, vendor) -> tuple:
    """(kind, text) for a gateway that is not a Xiaomi unit: "isp-router", "isp-or-home-gateway", "home-router" or
    "unknown", from its MAC vendor and whether its address is public."""
    try:
        addr = ipaddress.ip_address(gw_ip)
        public = not any(addr in n for n in HOME_NETS)
    except ValueError:
        public = False
    v = vendor or ""
    if CARRIER.search(v):
        return "isp-router", "an ISP-side router (%s makes carrier routers): %s" % (v, BRIDGED)
    if MIXED.search(v) and public:
        return "isp-router", "an ISP-side router (%s, at an ISP address): %s" % (v, BRIDGED)
    if not v and public:
        return "isp-router", "an ISP-side router (an ISP gateway address, vendor unknown): %s" % BRIDGED
    if MIXED.search(v):
        return ("isp-or-home-gateway", "an ISP-supplied home gateway or an ISP-side router (%s makes both; its "
                                       "address is private, so most likely the ISP's home gateway)" % v)
    if v:
        return "home-router", "another home router (%s)" % v
    return "unknown", "a router of unknown vendor (`xiaomi-router oui update` loads the full IEEE registry)"


def _title(body: bytes):
    m = re.search(rb"<title[^>]*>(.*?)</title>", body or b"", re.I | re.S)
    return _clip(html.unescape(m.group(1).decode("utf-8", "replace"))) if m else None


def http_probe(ip: str, timeout: float, port: int = 80) -> dict:
    """GET / on the gateway: status, Server header, page title. A redirect is followed (twice at most) only to plain
    HTTP on the same address; any other is reported, not followed. Nothing else is sent."""
    out = {"url": "http://%s/" % ip, "status": None, "server": None, "title": None, "redirect": None, "error": None}
    path = "/"
    for hop in range(3):
        try:
            status, headers, body = http_get(ip, port, path, timeout)
        except (OSError, http.client.HTTPException, ValueError) as e:
            out["error"] = _why(e)
            return out
        out.update(status=status, server=_clip(headers.get("server")) or out["server"],
                   title=_title(body) or out["title"])
        loc = headers.get("location")
        if not (300 <= status < 400 and loc):
            return out
        u = urllib.parse.urljoin("http://%s:%d%s" % (ip, port, path), loc.strip())
        p = urllib.parse.urlsplit(u)
        out["redirect"] = _clip(u, 200)
        if p.scheme != "http" or p.hostname != ip or hop == 2:
            return out
        port, path = p.port or 80, (p.path or "/") + ("?" + p.query if p.query else "")
    return out


M_SEARCH = 'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: %d\r\nST: %s\r\n\r\n'
DESC_FIELDS = (("friendlyName", "friendly_name"), ("manufacturer", "manufacturer"), ("modelName", "model_name"),
               ("modelNumber", "model_number"), ("modelDescription", "model_description"))


def _headers(data: bytes) -> dict:
    out = {}
    for line in data.decode("utf-8", "replace").split("\r\n")[1:]:
        k, sep, v = line.partition(":")
        if sep and k.strip():
            out.setdefault(k.strip().lower(), v.strip())
    return out


def _description(ip: str, url: str, timeout: float) -> dict:
    """friendlyName, manufacturer, modelName, modelNumber, modelDescription of a UPnP description at `url`, fetched only
    when it is plain HTTP on `ip` itself (else {"error": ...})."""
    p = urllib.parse.urlsplit(url)
    if p.scheme != "http" or p.hostname != ip:
        return {"error": "not fetched: the description is not on %s itself" % ip}
    try:
        status, _, body = http_get(ip, p.port or 80, (p.path or "/") + ("?" + p.query if p.query else ""), timeout)
    except (OSError, http.client.HTTPException, ValueError) as e:
        return {"error": _why(e)}
    if status != 200:
        return {"error": "HTTP %d" % status}
    text = body.decode("utf-8", "replace")
    out = {}
    for tag, key in DESC_FIELDS:
        m = re.search(r"<%s>([^<]{0,200})</%s>" % (tag, tag), text)
        if m and _clip(html.unescape(m.group(1))):
            out[key] = _clip(html.unescape(m.group(1)))
    return out


def ssdp_probe(ip: str, timeout: float) -> dict:
    """A unicast M-SEARCH to the gateway's UDP 1900, and its UPnP description when LOCATION is on the gateway itself."""
    out = {"answered": False, "server": None, "location": None, "description": None, "error": None}
    try:
        replies = udp_query(ip, 1900, (M_SEARCH % (1, "upnp:rootdevice")).encode(), min(timeout, 2.0))
    except OSError as e:
        out["error"] = _why(e)
        return out
    for src, data in replies:
        if src != ip:
            continue
        h = _headers(data)
        out["answered"] = True
        out["server"] = out["server"] or _clip(h.get("server"))
        if h.get("location") and not out["location"]:
            out["location"] = _clip(h["location"], 200)
            out["description"] = _description(ip, h["location"], timeout)
    return out


def probe(ip: str, timeout: float) -> dict:
    return {"http": http_probe(ip, timeout), "upnp": ssdp_probe(ip, timeout)}


def probe_lines(p: dict) -> list:
    h, u = p["http"], p["upnp"]
    web = ("HTTP %s%s%s%s" % (h["status"], ", Server %s" % h["server"] if h["server"] else "",
                              ", title \"%s\"" % h["title"] if h["title"] else "",
                              ", redirects to %s" % h["redirect"] if h["redirect"] else "")
           if h["status"] is not None else "no web page on port 80 (%s)" % h["error"])
    d = u["description"] or {}
    upnp = ("answers%s%s" % (", Server %s" % u["server"] if u["server"] else "",
                             ": " + ", ".join("%s %s" % (k.replace("_", " "), v) for k, v in d.items() if k != "error")
                             if any(k != "error" for k in d) else " (description: %s)" % d["error"] if d.get("error")
                             else "") if u["answered"] else "no answer to M-SEARCH" + (" (%s)" % u["error"] if u["error"]
                                                                                      else ""))
    return ["web:      " + web, "UPnP:     " + upnp]


# --- listen: a passive layer-2 survey ------------------------------------------------------------------------------------

LISTEN_MAX = 600
_HEAD = re.compile(r"^(?:\d\d:\d\d:\d\d\.\d+ |\d+\.\d+ )?((?:[0-9a-f]{2}:){5}[0-9a-f]{2}) > "
                   r"((?:[0-9a-f]{2}:){5}[0-9a-f]{2})?,? ?(.*)$")
_IP4 = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\.(\d{1,5}) > (\d{1,3}(?:\.\d{1,3}){3})\.(\d{1,5}):")


class Survey:
    """What each source MAC sent, from `tcpdump -nn -e -l -v` text (a frame is a header line and the indented lines
    after it)."""

    def __init__(self):
        self.macs = {}
        self.frames = 0
        self._cur = None

    def feed(self, line: str) -> None:
        line = line.rstrip("\r\n")
        if _HEAD.match(line):
            self._flush()
            self._cur = [line]
        elif self._cur is not None and line[:1] in (" ", "\t"):
            if len(self._cur) < 200:
                self._cur.append(line)

    def close(self) -> None:
        self._flush()

    def _rec(self, mac: str) -> dict:
        return self.macs.setdefault(mac, {"mac": mac, "frames": 0, "kinds": set(), "ips": set(), "ethertypes": {},
                                          "unknown_ethertypes": {}, "vlans": set(), "lldp": {}, "cdp": {}, "stp": {},
                                          "dhcp": {}, "pppoe": {}, "arp": {"announces": set(), "asks": 0},
                                          "mdns_names": set()})

    def _flush(self) -> None:
        if not self._cur:
            return
        lines, self._cur = self._cur, None
        m = _HEAD.match(lines[0])
        src = C._mac_norm(m.group(1))
        text = " ".join(x.strip() for x in lines)
        self.frames += 1
        if src is None:
            return
        rec = self._rec(src)
        rec["frames"] += 1
        for name, et in re.findall(r"ethertype (\S+) \((0x[0-9a-f]{4})\)", text):
            if name == "Unknown":
                rec["unknown_ethertypes"][et] = rec["unknown_ethertypes"].get(et, 0) + 1
            elif et != "0x8100":
                rec["ethertypes"][et] = rec["ethertypes"].get(et, 0) + 1
        rec["vlans"].update(int(v) for v in re.findall(r"\bvlan (\d{1,4}),", text))
        if "ethertype LLDP" in text:
            rec["kinds"].add("lldp")
            cur = None
            for x in lines:
                x = x.strip()
                if x.startswith("Chassis ID TLV"):
                    cur = "chassis_id"
                elif x.startswith("Port ID TLV"):
                    cur = "port_id"
                elif x.startswith("Subtype") and cur and ": " in x:
                    rec["lldp"][cur] = _clip(x.split(": ", 1)[1], 80)
                    cur = None
                elif x.startswith("System Name TLV") and ": " in x:
                    rec["lldp"]["system_name"] = _clip(x.split(": ", 1)[1], 80)
                elif x.startswith("Port Description TLV") and ": " in x:
                    rec["lldp"]["port_description"] = _clip(x.split(": ", 1)[1], 80)
                elif x.startswith("System Description TLV") and ": " in x:
                    rec["lldp"]["system_description"] = _clip(x.split(": ", 1)[1], 120)
            short = re.search(r"LLDP, length \d+: (.+)$", lines[0])
            if short and "system_name" not in rec["lldp"]:
                rec["lldp"]["system_name"] = _clip(short.group(1), 80)
        if "CDPv" in text:
            rec["kinds"].add("cdp")
            for key, tlv in (("device_id", "Device-ID"), ("port_id", "Port-ID"), ("platform", "Platform")):
                v = re.search(r"%s (?:\(0x0\d\), value length: \d+ bytes: )?'([^']*)'" % tlv, text)
                if v:
                    rec["cdp"][key] = _clip(v.group(1), 80)
        if re.search(r"\bSTP 802\.1|dsap STP", text):
            rec["kinds"].add("stp")
            for key, pat in (("bridge_id", r"bridge-id ([0-9a-f]{4}\.(?:[0-9a-f]{2}:){5}[0-9a-f]{2})"),
                             ("root_id", r"root-id ([0-9a-f]{4}\.(?:[0-9a-f]{2}:){5}[0-9a-f]{2})"),
                             ("root_path_cost", r"root-pathcost (\d+)")):
                v = re.search(pat, text)
                if v:
                    rec["stp"][key] = v.group(1)
        if "BOOTP/DHCP, Request" in text:
            rec["kinds"].add("dhcp-client")
            d = rec["dhcp"]
            d["requests"] = d.get("requests", 0) + 1
            for key, pat in (("message", r"DHCP-Message \(53\), length 1: (\w+)"),
                             ("hostname", r'Hostname \(12\), length \d+: "([^"]*)"'),
                             ("vendor_class", r'Vendor-Class \(60\), length \d+: "([^"]*)"')):
                v = re.search(pat, text)
                if v:
                    d[key] = _clip(v.group(1), 80)
        if "BOOTP/DHCP, Reply" in text:
            rec["kinds"].add("dhcp-server")
        pp = re.search(r"PPPoE (PAD[IORST])", text)
        if pp:
            rec["kinds"].add("pppoe-server" if pp.group(1) in ("PADO", "PADS") else "pppoe-client")
            rec["pppoe"].setdefault("codes", set()).add(pp.group(1))
            ac = re.search(r'\[AC-Name "([^"]*)"\]', text)
            if ac:
                rec["pppoe"]["ac_name"] = _clip(ac.group(1), 80)
        if "ethertype ARP" in text:
            rec["kinds"].add("arp")
            ann = re.search(r"Announcement (?:who-has )?(\d{1,3}(?:\.\d{1,3}){3})", text)
            ask = re.search(r"Request who-has (\S+) tell (\d{1,3}(?:\.\d{1,3}){3})", text)
            rep = re.search(r"Reply (\d{1,3}(?:\.\d{1,3}){3}) is-at", text)
            if ann or (ask and ask.group(1) == ask.group(2)):
                ip = ann.group(1) if ann else ask.group(2)
                rec["arp"]["announces"].add(ip)
                rec["ips"].add(ip)
            elif ask:
                rec["arp"]["asks"] += 1
                rec["ips"].add(ask.group(2))
            if rep:
                rec["ips"].add(rep.group(1))
        if "router advertisement" in text:
            rec["kinds"].add("ipv6-router")
        if re.search(r"ctrl 0x[0-9a-f]{2}: Unnumbered, xid", text):
            rec["kinds"].add("llc-xid")
        ip = _IP4.search(text)
        if ip:
            if ip.group(1) != "0.0.0.0":
                rec["ips"].add(ip.group(1))
            ports = {ip.group(2), ip.group(4)}
            if "1900" in ports and ip.group(3) == "239.255.255.250":
                rec["kinds"].add("ssdp")
            if "5353" in ports:
                rec["kinds"].add("mdns")
                rec["mdns_names"].update(n.rstrip(".,") for n in re.findall(r"PTR (\S+)", text)[:5])

    def result(self, seconds: float, labels: dict) -> list:
        out = []
        for rec in sorted(self.macs.values(), key=lambda x: (-x["frames"], x["mac"])):
            hit = O.lookup(rec["mac"])
            r = {"mac": rec["mac"], "vendor": hit["vendor"], "private_mac": hit["local"],
                 "xiaomi": O.is_xiaomi(rec["mac"]), "label": C._label_of(labels, rec["mac"]), "frames": rec["frames"],
                 "kinds": sorted(rec["kinds"]), "ips": sorted(rec["ips"], key=lambda a: tuple(int(x) for x in a.split("."))),
                 "ethertypes": dict(sorted(rec["ethertypes"].items())), "vlans": sorted(rec["vlans"]),
                 "unknown_ethertypes": [{"ethertype": et, "frames": n, "per_s": round(n / seconds, 2)}
                                        for et, n in sorted(rec["unknown_ethertypes"].items())]}
            for k in ("lldp", "cdp", "stp", "dhcp"):
                if rec[k]:
                    r[k] = dict(rec[k])
            if rec["pppoe"]:
                r["pppoe"] = dict(rec["pppoe"], codes=sorted(rec["pppoe"].get("codes", ())))
            if rec["arp"]["announces"]:
                r["arp_announces"] = sorted(rec["arp"]["announces"])
            if rec["mdns_names"]:
                r["mdns_names"] = sorted(rec["mdns_names"])[:5]
            r["notes"] = _notes(r)
            out.append(r)
        return out


def _notes(r: dict) -> list:
    k, notes = set(r["kinds"]), []
    if "pppoe-server" in k:
        notes.append("a PPPoE access concentrator: the ISP side%s" % (" (AC-Name %s)" % r["pppoe"]["ac_name"]
                                                                       if r.get("pppoe", {}).get("ac_name") else ""))
    if "pppoe-client" in k:
        notes.append("dials PPPoE: a router's WAN port")
    if "dhcp-client" in k:
        notes.append("asks for an address by DHCP: " + (
            "a Xiaomi unit's port on DHCP, likely an unconfigured (factory) unit or one whose WAN is set to DHCP"
            if r["xiaomi"] else "a router WAN port left on DHCP (e.g. an unconfigured router) or an IoT device"))
    if "dhcp-server" in k:
        notes.append("answers DHCP: a DHCP server")
    if k & {"lldp", "cdp"}:
        notes.append("announces itself with %s: a managed switch or router" % "/".join(
            x.upper() for x in ("lldp", "cdp") if x in k))
    if "stp" in k:
        notes.append("sends spanning-tree BPDUs: a bridge or switch%s" % (
            " (root bridge %s)" % r["stp"]["root_id"] if r.get("stp", {}).get("root_id") else ""))
    if "ipv6-router" in k:
        notes.append("sends IPv6 router advertisements: a router")
    for u in r["unknown_ethertypes"]:
        notes.append("ethertype %s at %s frame(s)/s: not IP, a vendor protocol (often a switch or modem "
                     "keepalive)" % (u["ethertype"], u["per_s"]))
    if "llc-xid" in k:
        notes.append("802.3 LLC XID frames: usually a client device announcing itself after it joins a network "
                     "(e.g. a Wi-Fi client bridged onto this segment)")
    if r.get("arp_announces"):
        notes.append("announces %s (gratuitous ARP)" % ", ".join(r["arp_announces"][:3]))
    return notes


def _self_command() -> str:
    a0 = sys.argv[0] if sys.argv else ""
    if os.path.basename(a0) in ("xiaomi-router", "xr") and os.path.exists(a0):
        return os.path.abspath(a0)
    return shutil.which("xiaomi-router") or "xiaomi-router"


def listen(r, args) -> tuple:
    seconds = args.seconds
    if not 1 <= seconds <= LISTEN_MAX:
        raise UsageError("--seconds must be 1 to %d" % LISTEN_MAX)
    iface = args.iface or D._gateway(None)[1]
    if not iface or not D._IFACE.fullmatch(iface):
        raise UsageError("--iface must be an interface name such as en0 or eth0 (no default route to take it from)"
                         if not iface else "--iface must be an interface name such as en0 or eth0")
    argv = ["tcpdump", "-nn", "-e", "-l", "-v", "-i", iface]
    if not is_root():
        cmd = " ".join(shlex.quote(x) for x in ["sudo", "env", "XIAOMI_ROUTER_CONFIG_DIR=" + client.config_dir(),
                                                 _self_command()] + (["--json"] if getattr(args, "json", False) else [])
                       + ["listen", "--iface", iface, "--seconds", str(seconds)])
        raise UsageError("listen needs root: tcpdump opens %s to read every frame. Run:\n  %s\n(the config dir is "
                         "passed so your labels are used; it only reads, nothing is sent)" % (iface, cmd))
    survey = Survey()
    rc, err = run_capture(argv, seconds, survey.feed)
    survey.close()
    if survey.frames == 0 and rc not in (0, None, -15, 143):
        raise RouterError("tcpdump failed (exit %s): %s" % (rc, _clip((err or "").strip().splitlines()[-1:] or [""])))
    labels = client.load_labels()
    found = survey.result(seconds, labels)
    data = {"iface": iface, "seconds": seconds, "argv": argv, "frames": survey.frames, "sources": found}
    lines = ["listened on %s for %d s: %d frame(s) from %d MAC(s) (%s)" % (iface, seconds, survey.frames, len(found),
                                                                          " ".join(argv))]
    for x in found:
        who = x["label"] and "[%s] " % x["label"] or ""
        lines.append("%s  %s%s  %d frame(s)  %s%s" % (
            x["mac"], who, x["vendor"] or ("private MAC" if x["private_mac"] else "vendor ?"), x["frames"],
            ", ".join(x["kinds"]) or "-", "  IP %s" % ", ".join(x["ips"][:4]) if x["ips"] else ""))
        if x.get("lldp"):
            lines.append("    LLDP: " + ", ".join("%s %s" % (k.replace("_", " "), v) for k, v in x["lldp"].items()))
        if x.get("cdp"):
            lines.append("    CDP: " + ", ".join("%s %s" % (k.replace("_", " "), v) for k, v in x["cdp"].items()))
        if x.get("dhcp"):
            lines.append("    DHCP: " + ", ".join("%s %s" % (k.replace("_", " "), v) for k, v in x["dhcp"].items()))
        if x["vlans"]:
            lines.append("    VLAN: " + ", ".join(str(v) for v in x["vlans"]))
        lines += ["    - " + n for n in x["notes"]]
    if not found:
        lines.append("no frames: nothing was sent on %s while listening (or the interface is down)" % iface)
    return lines, data, 0


# --- scan: mDNS and SSDP responders on the LAN ------------------------------------------------------------------------

MDNS_TYPES = ("_services._dns-sd._udp.local", "_http._tcp.local", "_ipp._tcp.local", "_printer._tcp.local",
              "_pdl-datastream._tcp.local", "_airplay._tcp.local", "_raop._tcp.local", "_googlecast._tcp.local",
              "_hap._tcp.local", "_smb._tcp.local", "_afpovertcp._tcp.local", "_ssh._tcp.local",
              "_device-info._tcp.local", "_companion-link._tcp.local", "_spotify-connect._tcp.local",
              "_sonos._tcp.local", "_miio._udp.local", "_workstation._tcp.local")
TXT_MODEL = ("md", "model", "usb_MDL", "ty", "am", "rpMd")
TXT_VENDOR = ("manufacturer", "usb_MFG", "mfg")
DESC_MAX = 10  # UPnP descriptions fetched per scan


def dns_query(names) -> bytes:
    """One DNS message asking PTR for every name in `names` (id 0, as mDNS sends it)."""
    q = b"".join(b"".join(bytes([len(p)]) + p.encode("ascii") for p in n.split(".") if p) + b"\0" +
                 struct.pack("!HH", 12, 1) for n in names)
    return struct.pack("!6H", 0, 0, len(names), 0, 0, 0) + q


def _dns_name(data: bytes, off: int) -> tuple:
    labels, end, hops = [], None, 0
    while True:
        n = data[off]
        if n == 0:
            off += 1
            break
        if n & 0xC0 == 0xC0:
            if end is None:
                end = off + 2
            off = ((n & 0x3F) << 8) | data[off + 1]
            hops += 1
            if hops > 30:
                raise ValueError("name loop")
            continue
        if n & 0xC0:
            raise ValueError("bad label")
        labels.append(data[off + 1:off + 1 + n].decode("utf-8", "replace"))
        off += 1 + n
        if len(labels) > 64:
            raise ValueError("name too long")
    return ".".join(labels), (end if end is not None else off)


def dns_parse(data: bytes) -> list:
    """[{name, type ("PTR", "SRV", "TXT", "A"), value}] of the answer, authority and additional records of a DNS
    message (other types skipped); a malformed message gives the records read before the fault."""
    out = []
    try:
        qd, an, ns, ar = struct.unpack("!4H", data[4:12])
        off = 12
        for _ in range(qd):
            off = _dns_name(data, off)[1] + 4
        for _ in range(min(an + ns + ar, 500)):
            name, off = _dns_name(data, off)
            typ, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            rd, start = data[off:off + rdlen], off
            off += rdlen
            if len(rd) != rdlen:
                break
            if typ == 12:
                out.append({"name": name, "type": "PTR", "value": _dns_name(data, start)[0]})
            elif typ == 33 and rdlen >= 7:
                out.append({"name": name, "type": "SRV", "value": {"port": struct.unpack("!H", rd[4:6])[0],
                                                                   "target": _dns_name(data, start + 6)[0]}})
            elif typ == 16:
                kv, i = {}, 0
                while i < len(rd):
                    s = rd[i + 1:i + 1 + rd[i]].decode("utf-8", "replace")
                    i += 1 + rd[i]
                    k, _, v = s.partition("=")
                    if k:
                        kv.setdefault(k, v)
                out.append({"name": name, "type": "TXT", "value": kv})
            elif typ == 1 and rdlen == 4:
                out.append({"name": name, "type": "A", "value": socket.inet_ntoa(rd)})
    except (struct.error, ValueError, IndexError):
        pass
    return out


def _entry(found: dict, ip: str) -> dict:
    return found.setdefault(ip, {"ip": ip, "mac": None, "vendor": None, "label": None, "name": None, "model": None,
                                 "found_by": set(), "services": set(), "hosts": set(), "txt": {}, "ssdp": None})


def _mdns_merge(found: dict, src: str, records: list, types: set) -> None:
    e = _entry(found, src)
    e["found_by"].add("mdns")
    for rec in records:
        name, v = rec["name"], rec["value"]
        if rec["type"] == "PTR" and name.lower() == "_services._dns-sd._udp.local":
            types.add(v)
        elif rec["type"] == "PTR":
            e["services"].add(_clip(name, 60))
            label = v[:-len(name) - 1] if v.endswith("." + name) else v.split(".")[0]
            e["name"] = e["name"] or _clip(label, 60)
        elif rec["type"] == "SRV":
            e["hosts"].add(_clip(v["target"], 80))
        elif rec["type"] == "TXT":
            for k, x in v.items():
                if k in ("fn",) + TXT_MODEL + TXT_VENDOR and x:
                    e["txt"].setdefault(k, _clip(x, 80))
        elif rec["type"] == "A":
            e["hosts"].add(_clip(name, 80))


def scan(r, args) -> tuple:
    wait = args.wait
    if not 0.5 <= wait <= 15:
        raise UsageError("--wait must be 0.5 to 15 seconds")
    found, types, errors = {}, set(), []
    try:
        for src, data in udp_query("224.0.0.251", 5353, dns_query(MDNS_TYPES), wait, multicast=True):
            _mdns_merge(found, src, dns_parse(data), types)
        more = sorted(t for t in types if t not in MDNS_TYPES and re.fullmatch(r"_[A-Za-z0-9-]+\._(tcp|udp)\.local",
                                                                                 t))[:20]
        if more:
            for src, data in udp_query("224.0.0.251", 5353, dns_query(more), wait / 2, multicast=True):
                _mdns_merge(found, src, dns_parse(data), set())
    except OSError as e:
        errors.append("mDNS: %s" % _why(e))
    try:
        for src, data in udp_query("239.255.255.250", 1900, (M_SEARCH % (2, "ssdp:all")).encode(), wait,
                                   multicast=True):
            h = _headers(data)
            e = _entry(found, src)
            e["found_by"].add("ssdp")
            s = e["ssdp"] = e["ssdp"] or {"server": None, "location": None, "types": set(), "description": None}
            s["server"] = s["server"] or _clip(h.get("server"))
            s["location"] = s["location"] or _clip(h.get("location"), 200)
            if h.get("st"):
                s["types"].add(_clip(h["st"], 80))
    except OSError as e:
        errors.append("SSDP: %s" % _why(e))
    fetched = 0
    for e in found.values():
        s = e["ssdp"]
        if s and s["location"] and fetched < DESC_MAX:
            fetched += 1
            s["description"] = _description(e["ip"], s["location"], 1.5)
    labels, out = client.load_labels(), []
    for ip in sorted(found, key=lambda a: tuple(int(x) for x in a.split(".")) if re.fullmatch(r"[\d.]+", a) else (999,)):
        e = found[ip]
        neigh = D._arp_table(ip=ip) if D._ipv4(ip) else []
        e["mac"] = neigh[0]["mac"] if neigh else None
        d = (e["ssdp"] or {}).get("description") or {}
        e["name"] = e["txt"].get("fn") or d.get("friendly_name") or e["name"] or next(
            (h.split(".")[0] for h in sorted(e["hosts"])), None)
        e["model"] = next((e["txt"][k] for k in TXT_MODEL if e["txt"].get(k)), None) or d.get("model_name")
        e["vendor"] = next((e["txt"][k] for k in TXT_VENDOR if e["txt"].get(k)), None) or d.get("manufacturer") or \
            (O.vendor_name(e["mac"]) if e["mac"] else None)
        e["label"] = C._label_of(labels, e["mac"])
        e["found_by"] = sorted(e["found_by"])
        e["services"], e["hosts"] = sorted(e["services"]), sorted(e["hosts"])
        if e["ssdp"]:
            e["ssdp"]["types"] = sorted(e["ssdp"]["types"])
        out.append(e)
    fmt = "%-15s %-17s %-8s %-18s %-24s %-18s %s"
    lines = [fmt % ("IP", "MAC", "LABEL", "VENDOR", "NAME", "MODEL", "FOUND BY")] + [
        fmt % (e["ip"], e["mac"] or "-", (e["label"] or "-")[:8], (e["vendor"] or "-")[:18], (e["name"] or "-")[:24],
               (e["model"] or "-")[:18], "+".join(e["found_by"])) for e in out]
    if not out:
        lines = ["no mDNS or SSDP responder answered within %.1f s" % wait]
    lines += ["error: " + x for x in errors]
    lines.append("note: one mDNS query and one SSDP M-SEARCH on this host's LAN (multicast, TTL 1); a device that "
                 "does not speak either is not listed (`where --arp`, `devices`)")
    return lines, {"responders": out, "errors": errors, "wait_s": wait}, 0


# --- modem: well-known management addresses -----------------------------------------------------------------------------

MODEM_ADDRS = ("192.168.100.1", "192.168.1.1", "192.168.0.1", "10.0.0.138", "192.168.1.254")
MODEM_TIMEOUT = 2.0  # an address this host has a direct route to
QUICK_TIMEOUT = 0.6  # one that would go through the default gateway: only a quick answer counts
ALIAS = ("192.168.100.100", "255.255.255.0", 24)  # a temporary host address for the usual 192.168.100.1 modem subnet


def _route(ip: str) -> dict:
    """{"gateway": next hop or None, "iface": interface or None, "found": bool} of this host's route to `ip`."""
    if D._bsd():
        fields = {}
        for line in D.run_command(["route", "-n", "get", ip]).splitlines():
            k, sep, v = line.partition(":")
            if sep:
                fields.setdefault(k.strip(), v.strip())
        return {"gateway": D._ipv4(fields.get("gateway")), "iface": D._iface_name(fields.get("interface")),
                "found": bool(fields.get("interface") or fields.get("gateway"))}
    text = D.run_command(["ip", "-4", "route", "get", ip])
    via, dev = re.search(r"\bvia\s+(\S+)", text), re.search(r"\bdev\s+(\S+)", text)
    return {"gateway": D._ipv4(via.group(1)) if via else None, "iface": D._iface_name(dev.group(1)) if dev else None,
            "found": bool(via or dev)}


def modem(r, args) -> tuple:
    if not (D._bsd() or D.PLATFORM.startswith("linux")):
        raise UsageError("modem reads the route table with macOS / BSD or Linux commands, not on %s" % D.PLATFORM)
    if args.iface is not None and not D._IFACE.fullmatch(args.iface):
        raise UsageError("--iface must be an interface name such as en0 or eth0")
    gw, dev = D._gateway(args.iface)
    iface = args.iface or dev or ("en0" if D._bsd() else "eth0")
    rows = []
    for ip in MODEM_ADDRS:
        rt = _route(ip)
        direct = rt["found"] and not rt["gateway"]
        timeout = MODEM_TIMEOUT if direct or ip == gw else QUICK_TIMEOUT
        h = http_probe(ip, timeout)
        rows.append({"ip": ip, "route": ("direct on %s" % rt["iface"]) if direct else ("via %s" % rt["gateway"])
                     if rt["gateway"] else "no route", "is_gateway": ip == gw, "timeout_s": timeout,
                     "answered": h["status"] is not None, "status": h["status"], "title": h["title"],
                     "server": h["server"], "error": h["error"]})
    a_ip, a_mask, a_len = ALIAS
    cmds = {"macos": {"add": "sudo ifconfig %s alias %s %s" % (iface, a_ip, a_mask),
                      "remove": "sudo ifconfig %s -alias %s" % (iface, a_ip)},
            "linux": {"add": "sudo ip addr add %s/%d dev %s" % (a_ip, a_len, iface),
                      "remove": "sudo ip addr del %s/%d dev %s" % (a_ip, a_len, iface)}}
    lines = ["%-15s %-22s %s" % ("ADDRESS", "ROUTE", "ANSWER")]
    for x in rows:
        ans = ("HTTP %s%s%s" % (x["status"], ", Server %s" % x["server"] if x["server"] else "",
                                ", title \"%s\"" % x["title"] if x["title"] else "")
               if x["answered"] else "no answer within %.1f s" % x["timeout_s"])
        lines.append("%-15s %-22s %s%s" % (x["ip"], x["route"][:22], ans,
                                           "  (this host's default gateway, not a separate modem)"
                                           if x["is_gateway"] else ""))
    note = ("A bridged modem keeps its own management address (often 192.168.100.1) on the cable between it and the "
            "router; from this LAN that address goes through the router and is usually not answered. To reach it, "
            "connect this host to that segment (a free modem port, or a switch between modem and router), add a "
            "temporary address in the modem's subnet, open http://192.168.100.1/, then remove the address. Not run "
            "by this tool:")
    lines += ["", note, "  macOS:  %s" % cmds["macos"]["add"], "          %s" % cmds["macos"]["remove"],
              "  Linux:  %s" % cmds["linux"]["add"], "          %s" % cmds["linux"]["remove"]]
    return lines, {"iface": iface, "gateway": gw, "addresses": rows, "alias_commands": cmds, "note": note}, 0
