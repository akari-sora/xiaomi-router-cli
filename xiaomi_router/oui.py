"""MAC vendors: the IEEE registries (MA-L, MA-M, MA-S) as a local cache, with a small built-in table when there is none.

`oui update` downloads the three CSV files from standards-oui.ieee.org (HTTPS with normal certificate verification,
redirects to HTTPS only, a size cap per file) and writes a compact cache, one `PREFIX<TAB>organization` line per
assignment (PREFIX: 6, 7 or 9 hex digits), to ~/.config/xiaomi-router/cache/oui.tsv. `lookup` takes the longest prefix
that matches (an MA-S block inside an MA-M inside an MA-L). Every vendor guess in the CLI goes through here.
"""

from __future__ import annotations

import csv
import io
import os
import re
import time
import urllib.error
import urllib.request

from . import __version__, client
from .errors import RouterError, UsageError

SOURCES = (("MA-L", "https://standards-oui.ieee.org/oui/oui.csv", 6),
           ("MA-M", "https://standards-oui.ieee.org/oui28/mam.csv", 7),
           ("MA-S", "https://standards-oui.ieee.org/oui36/oui36.csv", 9))
MAX_FILE = 16 << 20  # bytes per registry file (oui.csv is about 4 MiB)
TIMEOUT = 60.0

# A small built-in table, used only without the cache: Xiaomi (the units this tool manages), a few devices common on a
# LAN, and carrier-router vendors that show up as an ISP-side gateway. A guess, never proof.
XIAOMI_OUI = {"44:F7:70", "28:6C:07", "34:CE:00", "64:09:80", "78:11:DC", "7C:49:EB", "F8:A4:5F", "50:64:2B"}
BUILTIN = dict.fromkeys(XIAOMI_OUI, "Xiaomi")
BUILTIN.update({"00:11:32": "Synology", "3C:07:54": "Apple", "F0:18:98": "Apple", "A4:83:E7": "Apple",
                "00:1C:B3": "Apple", "00:25:00": "Apple", "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
                "00:30:88": "Ericsson", "00:00:0C": "Cisco Systems", "00:E0:FC": "Huawei Technologies",
                "00:05:85": "Juniper Networks"})


def cache_path() -> str:
    return os.path.join(client.config_dir(), "cache", "oui.tsv")


def _hex(mac) -> str | None:
    """The 12 hex digits of a MAC (any of AA:BB:.., AA-BB-.., aabb.ccdd.eeff, 2:0:0:..), or None."""
    text = str(mac or "").strip()
    parts = re.split(r"[:-]", text)
    if len(parts) == 6 and all(re.fullmatch(r"[0-9A-Fa-f]{1,2}", p) for p in parts):
        return "".join(p.zfill(2) for p in parts).upper()
    flat = text.replace(".", "")
    return flat.upper() if re.fullmatch(r"[0-9A-Fa-f]{12}", flat) else None


_DB = {"key": None, "map": None}


def load() -> dict | None:
    """{PREFIX: organization} from the cache (read once per file version), or None when there is none."""
    path = cache_path()
    try:
        st = os.stat(path)
    except OSError:
        return None
    key = (path, st.st_mtime, st.st_size)
    if _DB["key"] != key:
        db = {}
        try:
            with open(path, encoding="utf-8") as f:
                for line in f:
                    if line.startswith("#"):
                        continue
                    prefix, sep, name = line.rstrip("\n").partition("\t")
                    if sep and re.fullmatch(r"[0-9A-F]{6}|[0-9A-F]{7}|[0-9A-F]{9}", prefix):
                        db[prefix] = name
        except (OSError, UnicodeDecodeError):
            db = {}
        _DB.update(key=key, map=db or None)
    return _DB["map"]


def lookup(mac) -> dict:
    """{"mac", "vendor", "prefix", "registry", "source", "local", "multicast"} for a MAC. `local`: a locally administered
    address (random / virtual: its prefix says nothing about a vendor, `vendor` is None); `multicast`: a group
    address. `source`: "ieee" (the cache) or "built-in" (the small table)."""
    h = _hex(mac)
    if h is None:
        raise UsageError("%r is not a MAC address (six octets, like 02:00:00:00:00:01)" % mac)
    first = int(h[:2], 16)
    out = {"mac": ":".join(h[i:i + 2] for i in range(0, 12, 2)), "vendor": None, "prefix": None, "registry": None,
           "source": None, "local": bool(first & 2), "multicast": bool(first & 1)}
    db = load()
    out["source"] = "ieee" if db else "built-in"
    if out["local"]:
        return out
    if db:
        for n, reg in ((9, "MA-S"), (7, "MA-M"), (6, "MA-L")):
            if h[:n] in db:
                out.update(vendor=db[h[:n]], prefix=h[:n], registry=reg)
                break
        return out
    oui = ":".join(h[i:i + 2] for i in (0, 2, 4))
    if oui in BUILTIN:
        out.update(vendor=BUILTIN[oui], prefix=h[:6], registry="MA-L")
    return out


def vendor_name(mac) -> str | None:
    """The vendor of a MAC (None for a locally administered, unknown or invalid MAC)."""
    try:
        return lookup(mac)["vendor"]
    except UsageError:
        return None


def is_xiaomi(mac) -> bool:
    h = _hex(mac)
    if h is None:
        return False
    return ":".join(h[i:i + 2] for i in (0, 2, 4)) in XIAOMI_OUI or bool(re.search(r"(?i)xiaomi",
                                                                                   vendor_name(mac) or ""))


# --- update ---------------------------------------------------------------------------------------------------------------

class _HttpsOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not newurl.lower().startswith("https://"):
            raise RouterError("refused a redirect off HTTPS while downloading the IEEE registry")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str, cap: int) -> bytes:
    """GET `url` over HTTPS (default certificate checks), at most `cap` bytes. Replaced in tests."""
    opener = urllib.request.build_opener(_HttpsOnly())
    req = urllib.request.Request(url, headers={"User-Agent": "xiaomi-router-cli/%s" % __version__})
    try:
        with opener.open(req, timeout=TIMEOUT) as r:
            body = r.read(cap + 1)
    except (urllib.error.URLError, OSError) as e:
        raise RouterError("%s: %s" % (url, getattr(e, "reason", e)))
    if len(body) > cap:
        raise RouterError("%s: larger than %d MiB; not used" % (url, cap >> 20))
    return body


def parse(body: bytes, registry: str, digits: int) -> dict:
    """{PREFIX: organization} from one IEEE CSV file (header Registry,Assignment,Organization Name,...)."""
    rows = csv.reader(io.StringIO(body.decode("utf-8-sig", "replace")))
    head = [h.strip().lower() for h in next(rows, [])[:3]]
    if head != ["registry", "assignment", "organization name"]:
        raise RouterError("the %s file is not the IEEE registry CSV (header %s)" % (registry, ",".join(head)[:80]))
    out = {}
    for row in rows:
        if len(row) < 3 or row[0].strip() != registry:
            continue
        prefix = row[1].strip().upper()
        name = " ".join("".join(c if c.isprintable() else " " for c in row[2]).split())[:80]
        if re.fullmatch(r"[0-9A-F]{%d}" % digits, prefix) and name:
            out[prefix] = name
    return out


def update(r, args) -> tuple:
    plan = {"summary": "download the IEEE MAC registries and write %s" % cache_path(),
            "requests": ["GET %s (at most %d MiB)" % (url, MAX_FILE >> 20) for _, url, _ in SOURCES]}
    if getattr(args, "dry_run", False):
        return (["plan: " + plan["summary"]] + ["  " + x for x in plan["requests"]] + ["dry run: nothing downloaded"],
                {"plan": plan, "applied": False, "verified": None, "dry_run": True}, 0)
    merged, counts = {}, {}
    for reg, url, digits in SOURCES:
        part = parse(fetch(url, MAX_FILE), reg, digits)
        if not part:
            raise RouterError("%s: no %s assignment in the file; the cache was not changed" % (url, reg))
        counts[reg] = len(part)
        merged.update(part)
    text = "# IEEE MA-L / MA-M / MA-S, %s, %s\n" % (time.strftime("%Y-%m-%d"), " ".join(
        "%s %d" % kv for kv in counts.items())) + "".join("%s\t%s\n" % kv for kv in sorted(merged.items()))
    client._write_private(cache_path(), text)
    ok = (load() or {}) == merged
    lines = ["wrote %s: %s" % (cache_path(), ", ".join("%s %d" % kv for kv in counts.items())),
             "vendor lookups (where, whois, devices, units, listen, scan, oui) use it from now on"]
    return lines, {"file": cache_path(), "counts": counts, "entries": len(merged), "applied": True, "verified": ok,
                   "sources": [url for _, url, _ in SOURCES]}, 0 if ok else 1


def oui_command(r, args) -> tuple:
    words = list(getattr(args, "words", None) or [])
    if words == ["update"]:
        return update(r, args)
    if len(words) != 1:
        raise UsageError("usage: oui MAC | oui update")
    hit = lookup(words[0])
    flags = [x for x, on in (("locally administered (random or virtual: no vendor)", hit["local"]),
                             ("multicast (a group address)", hit["multicast"])) if on]
    lines = ["%s  %s%s" % (hit["mac"], hit["vendor"] or ("-" if hit["local"] else "unknown vendor"),
                           "  (%s %s)" % (hit["registry"], hit["prefix"]) if hit["prefix"] else "")]
    lines += ["  " + f for f in flags]
    lines.append("  source: %s" % ("the IEEE registry cache %s" % cache_path() if hit["source"] == "ieee" else
                                   "the small built-in table (`xiaomi-router oui update` loads the IEEE registry)"))
    return lines, hit, 0
