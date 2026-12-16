"""`track`: how often a device starts a new connection (a reconnect, or a roam to another mesh node or band: the router
restarts its connection timer on both), from that timer; `probe`: whether and how long the device drops off the LAN,
from this host's ARP table (root). Both read only."""
from __future__ import annotations

import ipaddress
import re
import shlex
import socket
import statistics
import sys
import time

from . import commands as C
from . import discover as D
from . import netid
from .client import Router
from .errors import AuthRequired, RouterError, UsageError

SLEEP = time.sleep  # replaced in tests
NOW = time.time
TOLERANCE_S = 5  # the connection start a poll implies may move this much without being a new connection
MAX_TARGETS = 8
PARENT_NOTE = ("the router restarts a device's connection timer on a reconnect and on a roam to another node or band "
               "alike; `probe IP` (root) tells them apart (a roam keeps answering ARP). The mesh node and the band a "
               "client is listed under (devicelist `parent` and `type`) change between reads even for a client that "
               "stays put on one radio, so they are counted (links_seen), not reported as roaming")


def _clock(t: float) -> str:
    return time.strftime("%H:%M:%S", time.localtime(t))


def _span(seconds: float) -> str:
    s = int(round(seconds))
    m, s = divmod(s, 60)
    h, m = divmod(m, 60)
    return ("%dh%02dm%02ds" % (h, m, s)) if h else ("%dm%02ds" % (m, s)) if m else "%ds" % s


def _matcher(target: str):
    """A row test for one target: a MAC or an IP exactly, else part of the name (as `watch` takes it)."""
    if re.fullmatch(r"(?i)([0-9a-f]{2}[:-]){5}[0-9a-f]{2}", target):
        mac = C._mac_parts(C._mac(target))
        return lambda d: C._mac_parts(d["mac"]) == mac
    low = target.lower()
    return lambda d: low in [x.lower() for x in d["ips"]] or low in d["name"].lower()


def _mac_key(mac: str):
    """A hashable key for one MAC, None when it does not parse (such rows are never merged)."""
    parts = C._mac_parts(mac)
    return tuple(parts) if parts else None


def _rows(r: Router, names: dict) -> list:
    ep = "misystem/devicelist"
    out = []
    for d in C._items(r.call(ep, query={"mlo": 1}), "list", ep):
        if not C._int(d.get("online"), 1) or C._int(d.get("isap"), 0):
            continue
        ips = [x for x in d.get("ip") or [] if isinstance(x, dict)] if isinstance(d.get("ip"), list) else []
        stats = d.get("statistics") if isinstance(d.get("statistics"), dict) else {}
        first = ips[0] if ips else {}
        t = C._int(d.get("type"))
        out.append({"name": C._str(d.get("name") or d.get("oname") or d.get("mac")), "mac": C._str(d.get("mac")),
                    "ips": [C._str(x.get("ip")) for x in ips if x.get("ip")],
                    "online_s": C._int(stats.get("online", first.get("online"))),
                    "link": names.get(t, C._str(t) or None)})
    return out


def period(intervals: list) -> dict | None:
    """{"seconds", "regular", "within_s", "close", "of"} for the gaps between new connections: the median, and whether
    most gaps (60 % or more, at least 3 gaps) sit within max(3 s, 5 %) of it ("close" of "of"). None with no gap."""
    if not intervals:
        return None
    m = statistics.median(intervals)
    tol = max(3.0, 0.05 * m)
    close = sum(1 for x in intervals if abs(x - m) <= tol)
    return {"seconds": round(m), "regular": len(intervals) >= 3 and close >= 0.6 * len(intervals),
            "within_s": round(tol), "close": close, "of": len(intervals)}


def _verdict(dev: dict, t_end: float) -> str:
    if dev["first_seen"] is None:
        return "never seen on the network" + (" (the name matched more than one device at least once)"
                                              if dev["ambiguous"] else "")
    if not dev["timed"]:
        text = "the device list reports no connection timer for it, so new connections cannot be told (only gone / back)"
    else:
        text = "%d new connection(s)" % len(dev["reconnects"]) + (
            " (%d read(s) without a timer)" % dev["untimed"] if dev["untimed"] else "")
    p = dev["period"]
    if p and p["regular"]:
        text += (", every ~%d s (%d of %d gaps within %d s): a fixed period points to a timer (a steering or "
                 "roaming scan, a key rekey, a keep-alive timeout, the client's driver), not to signal strength"
                 % (p["seconds"], p["close"], p["of"], p["within_s"]))
    elif p and p["of"] < 3:
        text += ", gaps %s: too few to call a period" % ", ".join("%d s" % g for g in dev["gaps"])
    elif p:
        text += ", median gap %d s, irregular" % p["seconds"]
    if len(dev["links"]) > 1:
        text += "; listed as %s (the list's band flips, see the note)" % ", ".join(
            "%s %dx" % kv for kv in sorted(dev["links"].items(), key=lambda kv: -kv[1]))
    if dev["gone"]:
        text += "; off the list %d time(s), %s in all%s" % (len(dev["gone"]), _span(sum(
            (g["until"] or t_end) - g["since"] for g in dev["gone"])), ", still off at the end" if
            dev["gone"][-1]["until"] is None else "")
    return text


def track(r: Router, args) -> tuple:
    """Poll the device list every --every seconds for --for seconds (Ctrl-C stops early and still reports). A
    device's connection start is the time the request went out minus its online seconds; when that start moves
    forward by more than TOLERANCE_S the device has a new connection (a reconnect or a roam). A name that matches more
    than one device is refused at the first read; once seen, a target is pinned to that MAC. Prints each event to
    stderr as it happens (not with --json; stdout carries only the result, so the MCP channel stays clean). Exit 1
    when no target was ever seen."""
    targets = list(dict.fromkeys(args.targets))
    if not 1 <= len(targets) <= MAX_TARGETS:
        raise UsageError("give 1 to %d devices (IP, MAC or part of the name)" % MAX_TARGETS)
    if not 10 <= args.duration <= 86400:
        raise UsageError("--for must be 10 to 86400 seconds")
    if not 5 <= args.every <= 3600 or args.every > args.duration:
        raise UsageError("--every must be 5 to 3600 seconds and no longer than --for")
    live = not getattr(args, "json", False)
    names, _ = C._type_names(r)
    devs = [{"target": t, "match": _matcher(t), "pinned": False, "name": None, "mac": None, "ips": [], "link": None,
             "first_seen": None, "connected_since": None, "start": None, "present": None, "reconnects": [],
             "gone": [], "links": {}, "timed": 0, "untimed": 0, "ambiguous": False, "_last": None} for t in targets]
    events, polls, failed, stopped = [], 0, 0, False

    def emit(t: float, dev: dict, text: str, kind: str, **extra):
        ev = dict({"time": int(t), "device": dev["name"] or dev["target"], "mac": dev["mac"], "event": kind,
                   "text": text}, **extra)
        events.append(ev)
        if live:
            print("%s  %s  %s" % (_clock(t), (dev["name"] or dev["target"])[:24], text), file=sys.stderr, flush=True)

    def new_connection(t: float, dev: dict, start: float, link, how: str):
        prev = dev["reconnects"][-1]["time"] if dev["reconnects"] else dev["connected_since"]
        gap = None if prev is None else int(round(start - prev))
        dev["reconnects"].append({"time": int(start), "after_s": gap})
        emit(t, dev, "%s at %s on %s (a reconnect or a roam%s)" % (
            how, _clock(start), link or "?", "" if prev is None else "; the one before lasted at most %s" %
            _span(start - prev)), "reconnect", after_s=gap)

    t0 = NOW()
    if live:
        print("tracking %s every %d s for %s (Ctrl-C stops early)" % (", ".join(targets), args.every,
                                                                      _span(args.duration)), file=sys.stderr, flush=True)
    try:
        while True:
            t = NOW()  # when the request goes out: the router counts online seconds up to about then
            try:
                rows = _rows(r, names)
                polls += 1
            except RouterError as e:
                if isinstance(e, AuthRequired) or not polls:
                    raise  # never logs in again by itself; the first read fails fast (a wrong router is an error)
                failed += 1  # the router busy or restarting: keep going
                rows = None
            for dev in devs if rows is not None else []:
                hits = list({_mac_key(d["mac"]) or id(d): d for d in rows if dev["match"](d)}.values())  # per MAC
                if len(hits) > 1:
                    if polls == 1:
                        raise UsageError("%r matches %d devices: %s; give one MAC or IP" % (
                            dev["target"], len(hits), ", ".join("%s (%s)" % (d["name"], d["mac"]) for d in hits)))
                    if not dev["ambiguous"]:
                        emit(t, dev, "matches %d devices now (%s); skipped until one" % (
                            len(hits), ", ".join(d["mac"] for d in hits)), "ambiguous")
                    dev["ambiguous"] = True
                    continue
                hit = hits[0] if hits else None
                if hit is None:
                    if dev["present"]:
                        dev["gone"].append({"since": dev["_last"], "until": None})
                        emit(t, dev, "gone from the device list (last seen %s)" % _clock(dev["_last"]), "gone")
                    dev["present"] = False if dev["first_seen"] is not None else None
                    continue
                mac = C._mac_parts(hit["mac"])
                if not dev["pinned"] and mac is not None:  # from now on this MAC only (a name can match others later)
                    dev.update(match=lambda d, mac=mac: C._mac_parts(d["mac"]) == mac, pinned=True)
                timer = hit["online_s"]
                start = None if timer is None else t - timer
                dev.update(name=hit["name"], mac=hit["mac"], ips=hit["ips"])
                if dev["first_seen"] is None:
                    dev.update(first_seen=int(t), connected_since=None if start is None else int(start),
                               link=hit["link"])
                    emit(t, dev, "%s on %s, %s" % (",".join(hit["ips"]) or "-", hit["link"] or "?", (
                        "connected since %s (%s before tracking)" % (_clock(start), _span(t - start)))
                        if start is not None else "no connection timer in the device list"), "seen")
                elif dev["present"] is False:
                    gap = dev["gone"][-1]
                    gap["until"] = int(t)
                    if start is not None and dev["start"] is not None and start - dev["start"] > TOLERANCE_S:
                        new_connection(t, dev, start, hit["link"], "back with a new connection")
                        dev["start"] = start
                    else:
                        emit(t, dev, "back in the device list (%s, off since %s)" % (
                            "same connection" if start is not None and dev["start"] is not None else
                            "no connection timer", _clock(gap["since"])), "back")
                elif start is not None and dev["start"] is not None and start - dev["start"] > TOLERANCE_S:
                    new_connection(t, dev, start, hit["link"], "new connection")
                    dev["start"] = start
                if start is None:
                    dev["untimed"] += 1
                else:
                    dev["timed"] += 1
                    if dev["connected_since"] is None:  # the timer shows up only now: the connection's start
                        dev["connected_since"] = int(start)
                    # within one connection keep the latest start seen: a read the router answered late gives an
                    # earlier start, and following it down would make the next normal read look like a jump
                    dev["start"] = start if dev["start"] is None else max(dev["start"], start)
                key = hit["link"] or "?"
                dev["links"][key] = dev["links"].get(key, 0) + 1  # counted, not reported: the list flips it too
                dev.update(present=True, link=hit["link"], _last=int(t))
            left = args.duration - (NOW() - t0)
            if left <= 0:
                break
            SLEEP(min(args.every, left))
    except KeyboardInterrupt:
        stopped = True
    t_end = NOW()
    out_devs, lines = [], []
    for dev in devs:
        dev["gaps"] = [x["after_s"] for x in dev["reconnects"] if x["after_s"] is not None and x["after_s"] > 0]
        dev["period"] = period(dev["gaps"])
        verdict = _verdict(dev, t_end)
        out_devs.append({"target": dev["target"], "name": dev["name"], "mac": dev["mac"], "ips": dev["ips"],
                         "link": dev["link"], "first_seen": dev["first_seen"],
                         "connected_since": dev["connected_since"], "reconnects": dev["reconnects"],
                         "gaps_s": dev["gaps"], "period": dev["period"], "gone": dev["gone"],
                         "links_seen": dev["links"], "no_timer": dev["first_seen"] is not None and not dev["timed"],
                         "reads_without_timer": dev["untimed"], "ambiguous": dev["ambiguous"],
                         "present_at_end": bool(dev["present"]), "summary": verdict})
        lines.append("%s%s: %s" % (dev["name"] or dev["target"], " (%s)" % dev["mac"] if dev["mac"] else "", verdict))
    head = "tracked %s in %d poll(s)%s%s" % (_span(t_end - t0), polls, ", %d failed" % failed if failed else "",
                                             ", stopped early" if stopped else "")
    lines = [head] + lines + ["note: " + PARENT_NOTE,
                              "next: track a second client on the same node alongside (one client or all of them?) "
                              "and run `probe IP` (root) at the same time (a drop or a roam?)"]
    seen = any(d["first_seen"] is not None for d in devs)
    data = {"router": r.url, "for_s": args.duration, "every_s": args.every, "polls": polls, "failed_polls": failed,
            "stopped_early": stopped, "elapsed_s": int(round(t_end - t0)), "devices": out_devs, "events": events,
            "note": PARENT_NOTE}
    if not seen:
        data["error"] = "no target was seen on the network"
    return lines, data, 0 if seen else 1


# --- probe: link-level reachability from this host's ARP table (root) ------------------------------------------------

_ARP_MAC = r"(([0-9a-f]{1,2}:){5}[0-9a-f]{1,2})"


def poke(ip: str) -> None:
    """One UDP datagram to the discard port: the kernel asks ARP for `ip` first. Replaced in tests."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.sendto(b"", (ip, 9))
    except OSError:
        pass
    finally:
        s.close()


def _route(ip: str) -> tuple:
    """(interface, on_link, local) for `ip` from the routing table: macOS `route -n get`, Linux `ip route get`."""
    if D.PLATFORM == "darwin":
        out = D.run_command(["route", "-n", "get", ip])
        m = re.search(r"^\s*interface:\s*(\S+)", out, re.M)
        iface = m.group(1) if m else None
        return iface, not re.search(r"^\s*gateway:", out, re.M), (iface or "").startswith("lo")
    out = D.run_command(["ip", "route", "get", ip])
    m = re.search(r"\bdev\s+(\S+)", out)
    iface = m.group(1) if m else None
    return iface, " via " not in out, out.lstrip().startswith("local ") or (iface or "") == "lo"


def _arp_entry(ip: str, iface: str) -> tuple:
    """(MAC or None, permanent) of the current ARP entry for `ip` on `iface`."""
    if D.PLATFORM == "darwin":
        out = D.run_command(["arp", "-an", "-i", iface])
        line = next((ln for ln in out.splitlines() if "(%s)" % ip in ln), "")
        m = re.search(r"\(%s\) at %s" % (re.escape(ip), _ARP_MAC), line, re.I)
        return (C._mac_norm(m.group(1)) if m else None), "permanent" in line
    out = D.run_command(["ip", "neigh", "show", ip, "dev", iface])
    m = None if re.search(r"FAILED|INCOMPLETE", out) else re.search(r"lladdr %s" % _ARP_MAC, out, re.I)
    return (C._mac_norm(m.group(1)) if m else None), "PERMANENT" in out


def _arp_state(ip: str, iface: str):
    """The MAC that answers ARP for `ip` on `iface` now, None when nothing answers, "unknown" when the old entry could
    not be cleared (a stale entry must not read as an answer; on macOS a delete that printed "deleted" and an entry
    right after is a fresh answer). The entry is cleared, ARP asked, and the table read after
    0.4 s and, while still empty, asked and read again after 0.6 s and 1.0 s more (a Wi-Fi client in power save
    answers late; only about 2 s of silence counts as no answer)."""
    out = D.run_command(["arp", "-d", ip, "ifscope", iface] if D.PLATFORM == "darwin"
                        else ["ip", "neigh", "del", ip, "dev", iface])
    mac = _arp_entry(ip, iface)[0]
    if mac:  # macOS says "deleted": the entry is back already because the host answered this host's own traffic
        return mac if D.PLATFORM == "darwin" and "deleted" in out else "unknown"
    for wait in (0.4, 0.6, 1.0):
        poke(ip)
        SLEEP(wait)
        mac = _arp_entry(ip, iface)[0]
        if mac:
            return mac
    return None


def probe(r, args) -> tuple:
    """Clear and re-ask ARP for one LAN address about once a second for --for seconds: when it stops answering and
    for how long (from the first silent try to the first answer again). Needs root (clearing an ARP entry); sends
    nothing but ARP and one empty UDP datagram per try; reads no router and writes no file."""
    try:
        ip = str(ipaddress.IPv4Address(args.ip))
    except ValueError:
        raise UsageError("probe takes one IPv4 address on this host's LAN")
    if not 10 <= args.duration <= 86400:
        raise UsageError("--for must be 10 to 86400 seconds")
    if D.PLATFORM not in ("darwin", "linux"):
        raise UsageError("probe runs on macOS and Linux")
    if ipaddress.IPv4Address(ip).is_loopback or ipaddress.IPv4Address(ip).is_multicast:
        raise UsageError("%s is not one host on the LAN" % ip)
    if not netid.is_root():
        cmd = " ".join(shlex.quote(x) for x in ["sudo", netid._self_command()] +
                       (["--json"] if getattr(args, "json", False) else []) +
                       ["probe", ip, "--for", str(int(args.duration))])
        raise UsageError("probe needs root to clear the ARP entry before each try. Run:\n  %s\n(it reads no router "
                         "and writes no file; it sends only ARP and an empty UDP datagram to port 9)" % cmd)
    iface, on_link, local = _route(ip)
    if local:
        raise UsageError("%s is this host's own address: nothing to probe" % ip)
    if not iface or not D._IFACE.fullmatch(iface):
        raise UsageError("no route to %s on this host" % ip)
    if not on_link:
        raise UsageError("%s is not on this host's LAN segment (reached through a gateway): ARP cannot see it" % ip)
    if _arp_entry(ip, iface)[1]:
        raise UsageError("the ARP entry for %s on %s is permanent (set by hand): probe would delete it; nothing done"
                         % (ip, iface))
    live = not getattr(args, "json", False)
    t0 = NOW()
    tries, unknown, macs, outages, down_since, stopped = 0, 0, [], [], None, False
    if live:
        print("probing %s on %s for %s (Ctrl-C stops early)" % (ip, iface, _span(args.duration)), file=sys.stderr,
              flush=True)
    try:
        while NOW() - t0 < args.duration:
            t = NOW()  # when this try starts
            mac = _arp_state(ip, iface)
            tries += 1
            if mac == "unknown":
                unknown += 1
            elif mac:
                if mac not in macs:
                    macs.append(mac)
                    if live:
                        print("%s  answers as %s%s" % (_clock(t), mac, "  (ANOTHER MAC: two hosts on one address?)"
                                                       if len(macs) > 1 else ""), file=sys.stderr, flush=True)
                if down_since is not None:
                    outages.append({"since": int(down_since), "until": int(t), "seconds": round(t - down_since, 1)})
                    if live:
                        print("%s  answers again after %s" % (_clock(t), _span(t - down_since)), file=sys.stderr,
                              flush=True)
                    down_since = None
            elif down_since is None:
                down_since = t
                if live:
                    print("%s  no answer" % _clock(t), file=sys.stderr, flush=True)
            SLEEP(max(0.0, 1.0 - (NOW() - t)))
    except KeyboardInterrupt:
        stopped = True
    t_end = NOW()
    if down_since is not None:
        outages.append({"since": int(down_since), "until": None, "seconds": round(t_end - down_since, 1)})
    longest = max((o["seconds"] for o in outages), default=0)
    spacing = (t_end - t0) / tries if tries else 0
    text = ("%s: %d drop(s) in %s (%d tries, %.1f s apart on average%s)" % (
        ip, len(outages), _span(t_end - t0), tries, spacing, ", %d unknown" % unknown if unknown else "") +
        (", longest %s, %s in all" % (_span(longest), _span(sum(o["seconds"] for o in outages)))
         if outages else ": a drop shorter than about 2 s does not show") +
        (", stopped early" if stopped else ""))
    lines = [text] + ["  %s - %s  %s" % (_clock(o["since"]), _clock(o["until"]) if o["until"] else "end",
                                         _span(o["seconds"])) for o in outages]
    if len(macs) > 1:
        lines.append("more than one MAC answered for %s: %s" % (ip, ", ".join(macs)))
    data = {"ip": ip, "iface": iface, "for_s": args.duration, "elapsed_s": int(round(t_end - t0)), "tries": tries,
            "unknown_tries": unknown, "spacing_s": round(spacing, 2), "macs": macs, "outages": outages,
            "longest_s": longest, "stopped_early": stopped}
    return lines, data, 0 if tries else 1
