"""Offline checks of `track` (new connections from the router's connection timer, against the fake router with a
fake clock) and `probe` (ARP reachability with every program, the root check and the UDP poke replaced). Nothing
reaches a real router or network, and no program runs."""
import json
import os

import _env
from _env import run
from fakerouter import PASSWORD, FakeRouter

from xiaomi_router import client, discover, netid, track


def jj(argv, **kw):
    rc, out, err = run(["--json"] + argv, **kw)
    assert "Traceback" not in err, err
    return rc, (json.loads(out) if out.strip() else None), out, err


def forbid(*a, **k):
    raise AssertionError("a real program or network call was attempted: %r" % (a,))


discover.run_command = forbid
track.poke = forbid
netid.is_root = lambda: False
_env.reset_config()
F = FakeRouter().start()
R = ["--router", F.url]
pw = client.password_path(F.url)
os.makedirs(os.path.dirname(pw), mode=0o700, exist_ok=True)
with open(pw, "w") as f:
    f.write(PASSWORD)
os.chmod(pw, 0o600)


class Clock:
    """track.NOW / track.SLEEP: time moves only when the command sleeps; `on_sleep(now)` changes the router's rows."""
    def __init__(self, t=1_000_000.0, on_sleep=None, stop_after=None):
        self.t, self.on_sleep, self.sleeps, self.stop_after = t, on_sleep, 0, stop_after

    def now(self):
        return self.t

    def sleep(self, s):
        self.sleeps += 1
        if self.stop_after is not None and self.sleeps >= self.stop_after:
            raise KeyboardInterrupt
        self.t += s
        if self.on_sleep:
            self.on_sleep(self.t)


def install(clock):
    track.NOW, track.SLEEP = clock.now, clock.sleep


T0 = 1_000_000.0
DESK = {"mac": "02:00:00:00:00:40", "oname": "desk-pc", "name": "", "isap": 0, "parent": "", "online": 1, "type": 3,
        "ip": [{"ip": "192.168.31.40", "active": 1, "online": "30", "downspeed": "0", "upspeed": "0"}],
        "statistics": {"online": "30", "downspeed": "0", "upspeed": "0"}}
starts = [T0 - 30]  # the desk PC starts a new connection every 180 s (a timer); calm-pc stays connected


def desk_rows(t):
    while t - starts[-1] >= 180:
        starts.append(starts[-1] + 180)
    row = json.loads(json.dumps(DESK))
    row["statistics"]["online"] = row["ip"][0]["online"] = str(int(t - starts[-1]))
    calm = json.loads(json.dumps(DESK))  # a second client on the same node that stays connected (the control)
    calm.update(mac="02:00:00:00:00:41", oname="calm-pc")
    calm["ip"][0]["ip"] = "192.168.31.41"
    calm["statistics"]["online"] = calm["ip"][0]["online"] = str(int(t - (T0 - 3600)))
    F.extra_devices = [row, calm]


desk_rows(T0)
clock = Clock(T0, desk_rows)
install(clock)
rc, d, out, err = jj(R + ["track", "desk-pc", "192.168.31.41", "02:00:00:00:00:99", "--for", "800", "--every", "10"])
assert rc == 0 and d["polls"] == 81 and not d["stopped_early"] and d["failed_polls"] == 0, (rc, err, d)
desk, calm, missing = d["devices"]
assert desk["name"] == "desk-pc" and desk["link"] == "5G" and desk["connected_since"] == int(T0 - 30), desk
assert [x["time"] for x in desk["reconnects"]] == [int(T0 + 150 + 180 * i) for i in range(4)], desk["reconnects"]
assert desk["gaps_s"] == [180, 180, 180, 180] and desk["period"]["seconds"] == 180 and desk["period"]["regular"]
assert "every ~180 s" in desk["summary"] and "timer" in desk["summary"], desk["summary"]
assert calm["reconnects"] == [] and calm["period"] is None and calm["connected_since"] == int(T0 - 3600), calm
assert missing["first_seen"] is None and missing["summary"] == "never seen on the network", missing
assert [e["event"] for e in d["events"]].count("reconnect") == 4 and "roam" in d["note"], d["events"]
assert desk["links_seen"] == {"5G": 81} and "listed as" not in desk["summary"], desk
assert F.writes() == []
# the text form prints events as they happen, then the summary and what to try next
starts[:] = [T0 - 30]
desk_rows(T0)
install(Clock(T0, desk_rows))
rc, out, err = run(R + ["track", "desk-pc", "--for", "400", "--every", "10"])
assert rc == 0 and err.startswith("tracking desk-pc every 10 s for 6m40s"), err  # events live on stderr
assert err.count("new connection at") == 2 and "a reconnect or a roam" in err and "new connection" not in out.split(
    "\n")[0], (out, err)
assert "desk-pc (02:00:00:00:00:40): 2 new connection(s), gaps 180 s, 180 s: too few to call a period" in out, out
assert "probe IP" in out
rc, out, err = run(R + ["--json", "track", "desk-pc", "--for", "20"])
assert rc == 0 and json.loads(out)["polls"] == 3 and "tracking" not in err, err  # --json: nothing live

# the list's band flips between reads (seen live for a client that stays on one radio): counted, not an event
flip = {"n": 0}


def flipping(t):
    flip["n"] += 1
    desk_rows(t)
    F.extra_devices[0]["type"] = 2 if flip["n"] % 2 else 3


starts[:] = [T0 - 30]
desk_rows(T0)
install(Clock(T0, flipping))
rc, d, out, err = jj(R + ["track", "desk-pc", "--for", "60", "--every", "10"])
dev = d["devices"][0]
assert rc == 0 and dev["links_seen"] == {"5G": 4, "2.4G": 3} and [e["event"] for e in d["events"]] == ["seen"], d
assert "listed as 5G 4x, 2.4G 3x" in dev["summary"], dev["summary"]

# gone from the list and back; Ctrl-C ends it early and still reports
seq = {"n": 0}


def blink(t):
    seq["n"] += 1
    desk_rows(t)
    if seq["n"] in (3, 4):
        F.extra_devices = F.extra_devices[1:]


starts[:] = [T0 - 30]
desk_rows(T0)
install(Clock(T0, blink, stop_after=8))
rc, d, out, err = jj(R + ["track", "02:00:00:00:00:40", "--for", "600", "--every", "10"])
dev = d["devices"][0]
assert rc == 0 and d["stopped_early"] and d["polls"] == 8, d
assert [e["event"] for e in d["events"]] == ["seen", "gone", "back"], d["events"]
assert len(dev["gone"]) == 1 and dev["gone"][0]["until"] == int(T0 + 50) and dev["present_at_end"], dev
assert "off the list 1 time(s)" in dev["summary"] and dev["reconnects"] == [], dev  # same timer: a list glitch (M2)

# a failed read after the first is counted and tracking goes on; the first read fails fast; no new login
starts[:] = [T0 - 30]
desk_rows(T0)
install(Clock(T0, lambda t: (desk_rows(t), setattr(F, "drop", 1) if t == T0 + 20 else None)))
rc, d, out, err = jj(R + ["track", "desk-pc", "--for", "60", "--every", "10", "--timeout", "2"])
assert rc == 0 and d["failed_polls"] == 1 and d["polls"] == 6, (rc, err, d)
F.expire()  # expired at the start: the one login of the run; expired again mid-run: no second login, exit 4
n_login = F.login_attempts
starts[:] = [T0 - 30]
desk_rows(T0)
install(Clock(T0, lambda t: (desk_rows(t), F.expire() if t == T0 + 20 else None)))
rc, out, err = run(R + ["--no-input", "track", "desk-pc", "--for", "60"])
assert rc == 4 and F.login_attempts == n_login + 1 and "tracking desk-pc" in err and "new connection" not in err, err
assert run(R + ["login"], tty=True, password=PASSWORD)[0] == 0
# usage
for argv in (["track"], ["track", "x", "--every", "3"], ["track", "x", "--for", "5"],
             ["track", "x", "--for", "20", "--every", "30"], ["track"] + ["d%d" % i for i in range(9)]):
    rc, out, err = run(R + argv)
    assert rc == 2, (argv, rc, err)

# review fixes: each of these used to give a false "new connection" or a wrong summary
# a row with no connection timer: never a new connection, said so (H1)
plain = {"mac": "02:00:00:00:00:42", "oname": "tv-box", "name": "", "isap": 0, "parent": "", "online": 1, "type": 2,
         "ip": [{"ip": "192.168.31.42", "active": 1}]}
F.extra_devices = [plain]
install(Clock(T0, lambda t: None))
rc, d, out, err = jj(R + ["track", "tv-box", "--for", "60", "--every", "10"])
dev = d["devices"][0]
assert rc == 0 and dev["reconnects"] == [] and dev["no_timer"] and "no connection timer" in dev["summary"], dev
# a name that matches two devices: refused at the first read, naming both (H2)
twin = json.loads(json.dumps(plain))
twin.update(mac="02:00:00:00:00:43", oname="tv-box-2")
F.extra_devices = [plain, twin]
install(Clock(T0))
rc, out, err = run(R + ["track", "tv-box", "--for", "60"])
assert rc == 2 and "matches 2 devices" in err and "02:00:00:00:00:42" in err and "02:00:00:00:00:43" in err, err
# once seen, a target stays on its MAC: a second device matching the name later changes nothing
starts[:] = [T0 - 30]
desk_rows(T0)


def with_twin(t):
    desk_rows(t)
    if t >= T0 + 30:
        other = json.loads(json.dumps(F.extra_devices[0]))
        other.update(mac="02:00:00:00:00:44", oname="desk-pc-2")
        other["statistics"]["online"] = other["ip"][0]["online"] = "5"
        F.extra_devices.insert(0, other)


install(Clock(T0, with_twin))
rc, d, out, err = jj(R + ["track", "desk-pc", "--for", "100", "--every", "10"])
dev = d["devices"][0]
assert rc == 0 and dev["mac"] == "02:00:00:00:00:40" and dev["reconnects"] == [] and not dev["ambiguous"], dev
# a slow reply (6 s) is not a new connection: the start counts from when the request went out (M1)
starts[:] = [T0 - 30]
desk_rows(T0)
slow_clock = Clock(T0, desk_rows)
install(slow_clock)
orig_rows = track._rows


def slow_rows(r, names):
    out = orig_rows(r, names)
    slow_clock.t += 6
    return out


track._rows = slow_rows
rc, d, out, err = jj(R + ["track", "desk-pc", "--for", "100", "--every", "10"])
track._rows = orig_rows
assert rc == 0 and d["devices"][0]["reconnects"] == [], d["devices"][0]
# gone and still gone at the end: the time off counts to the end (M3); never seen: exit 1 (L2)
starts[:] = [T0 - 30]
desk_rows(T0)
install(Clock(T0, lambda t: desk_rows(t) if t < T0 + 30 else F.extra_devices.clear()))
rc, d, out, err = jj(R + ["track", "desk-pc", "--for", "120", "--every", "10"])
dev = d["devices"][0]
assert rc == 0 and dev["gone"][0]["until"] is None and "still off at the end" in dev["summary"], dev
assert "1m30s in all" in dev["summary"] or "1m40s in all" in dev["summary"], dev["summary"]
install(Clock(T0))
rc, d, out, err = jj(R + ["track", "no-such-device", "--for", "20"])
assert rc == 1 and d["error"] == "no target was seen on the network", d

# a timer that shows up only after the first read, then a reconnect: no crash, the gap counts from it (R1)
starts[:] = [T0 - 30]
desk_rows(T0)
first = json.loads(json.dumps(F.extra_devices[0]))
del first["statistics"]["online"], first["ip"][0]["online"]
F.extra_devices = [first]
install(Clock(T0, desk_rows))
rc, d, out, err = jj(R + ["track", "desk-pc", "--for", "400", "--every", "10"])
dev = d["devices"][0]
assert rc == 0 and dev["connected_since"] == int(T0 - 30) and len(dev["reconnects"]) == 2, (err, dev)
assert dev["reconnects"][0]["after_s"] == 180 and dev["reads_without_timer"] == 1 and not dev["no_timer"], dev
assert "(1 read(s) without a timer)" in dev["summary"], dev["summary"]
# the router answers one read late (it counted 6 s late): no new connection after it (R2)
starts[:] = [T0 - 30]
desk_rows(T0)
lag = {"n": 0}


def late_once(t):
    desk_rows(t)
    lag["n"] += 1
    if lag["n"] == 3:  # this read's timer is 6 s ahead: the router read it 6 s after the request went out
        row = F.extra_devices[0]
        row["statistics"]["online"] = row["ip"][0]["online"] = str(int(row["statistics"]["online"]) + 6)


install(Clock(T0, late_once))
rc, d, out, err = jj(R + ["track", "desk-pc", "--for", "100", "--every", "10"])
assert rc == 0 and d["devices"][0]["reconnects"] == [], d["devices"][0]
# back in the list with an earlier start: not a new connection (R2)
starts[:] = [T0 - 30]
desk_rows(T0)
seq2 = {"n": 0}


def back_earlier(t):
    seq2["n"] += 1
    desk_rows(t)
    if seq2["n"] == 2:
        F.extra_devices = F.extra_devices[1:]
    elif seq2["n"] == 3:
        row = F.extra_devices[0]
        row["statistics"]["online"] = row["ip"][0]["online"] = str(int(row["statistics"]["online"]) + 400)


install(Clock(T0, back_earlier))
rc, d, out, err = jj(R + ["track", "desk-pc", "--for", "60", "--every", "10"])
assert rc == 0 and d["devices"][0]["reconnects"] == [] and [e["event"] for e in d["events"]][:3] == [
    "seen", "gone", "back"], d
# the same MAC twice in one read is one device; a first match without a MAC is not pinned (R5, R6)
starts[:] = [T0 - 30]
desk_rows(T0)
install(Clock(T0, lambda t: (desk_rows(t), F.extra_devices.append(json.loads(json.dumps(F.extra_devices[0]))))))
F.extra_devices.append(json.loads(json.dumps(F.extra_devices[0])))
rc, d, out, err = jj(R + ["track", "02:00:00:00:00:40", "--for", "30", "--every", "10"])
assert rc == 0 and d["devices"][0]["mac"] == "02:00:00:00:00:40" and not d["devices"][0]["ambiguous"], (err, d)

# two rows without a MAC are two devices: a name matching both is still refused
nomac = [dict(plain, mac="", oname="phone-a"), dict(plain, mac="", oname="phone-b")]
F.extra_devices = nomac
install(Clock(T0))
rc, out, err = run(R + ["track", "phone-", "--for", "20"])
assert rc == 2 and "matches 2 devices" in err, err

# --- probe ---------------------------------------------------------------------------------------------------------------
rc, out, err = run(["probe", "192.168.31.40", "--for", "30"])
assert rc == 2 and "probe needs root" in err and "sudo " in err and "probe 192.168.31.40 --for 30" in err, err
for argv, text in ((["probe", "300.1.1.1"], "one IPv4 address"), (["probe", "192.168.31.40", "--for", "3"], "--for"),
                   (["--via", "jump", "probe", "192.168.31.40"], "runs on this host"),
                   (["--expect-router-id", "x", "probe", "192.168.31.40"], "does not talk to one")):
    rc, out, err = run(argv)
    assert rc == 2 and text in err, (argv, err)
netid.is_root = lambda: True
track.poke = lambda ip: None


def fake_programs(answers, route="   route to: 192.168.31.40\n  interface: en0\n", linux=False, stale=False,
                  permanent=False, relearned=False):
    """run_command for one probe: the route; ARP clears (recorded); the table read right after a clear shows no
    entry (or, with `stale`, the old one still there); every other read after a poke takes the next answer."""
    calls, state = [], {"cleared": False}

    def line(mac, perm=False):
        if linux:
            return ("192.168.31.40 dev eth0 lladdr %s %s\n" % (mac, "PERMANENT" if perm else "REACHABLE")) if mac \
                else "192.168.31.40 dev eth0 FAILED\n"
        return ("? (192.168.31.40) at %s on en0 ifscope %s[ethernet]\n" % (mac, "permanent " if perm else "")) if mac \
            else "? (192.168.31.40) at (incomplete) on en0 ifscope [ethernet]\n"

    def runner(argv):
        calls.append(list(argv))
        if argv[:2] in (["route", "-n"], ["ip", "route"]):
            return route
        if argv[:2] == ["arp", "-d"] or argv[:3] == ["ip", "neigh", "del"]:
            state["cleared"] = True
            return "" if stale or linux else "192.168.31.40 (192.168.31.40) deleted\n"
        if not any(c[:2] == ["arp", "-d"] or c[:3] == ["ip", "neigh", "del"] for c in calls):
            return line(up, perm=True) if permanent else ""  # before the first clear: the permanent check
        if state["cleared"]:
            state["cleared"] = False
            return line(up) if stale or relearned else ""
        mac = answers.pop(0) if answers else answers_last[0]
        return line(mac)
    answers_last = [answers[-1] if answers else None]
    return runner, calls



discover.PLATFORM = "darwin"
up, other = "2:0:0:0:0:40", "02:00:00:00:00:41"
# tries: up, up, then two silent tries (each asks three times), then up again
runner, calls = fake_programs([up, up, None, None, None, None, None, None, up])
discover.run_command = runner
install(Clock(T0))
rc, d, out, err = jj(["probe", "192.168.31.40", "--for", "10"])
assert rc == 0 and d["iface"] == "en0" and d["macs"] == ["02:00:00:00:00:40"] and len(d["outages"]) == 1, (rc, err, d)
o = d["outages"][0]
# the drop runs from the first silent try to the first answer again: two silent tries of 2 s each, ~1 s apart
assert o["until"] is not None and 3.5 <= o["seconds"] <= 4.5, o
assert d["tries"] >= 5 and 1.0 <= d["spacing_s"] <= 2.2 and d["unknown_tries"] == 0, d
assert ["arp", "-d", "192.168.31.40", "ifscope", "en0"] in calls and ["arp", "-an", "-i", "en0"] in calls, calls
assert all(c[0] in ("route", "arp") for c in calls), calls  # nothing but the route and ARP
# answering every time: tries about 1 s apart (the pace counts from the start of each try)
runner, calls = fake_programs([up])
discover.run_command = runner
install(Clock(T0))
rc, d, out, err = jj(["probe", "192.168.31.40", "--for", "30"])
assert rc == 0 and d["outages"] == [] and 28 <= d["tries"] <= 31 and d["spacing_s"] <= 1.1, d
# text form, and a second MAC answering for the address
runner, calls = fake_programs([up, other, up])
discover.run_command = runner
install(Clock(T0))
rc, out, err = run(["probe", "192.168.31.40", "--for", "10"])
assert rc == 0 and "ANOTHER MAC" in err and "more than one MAC answered" in out and "0 drop(s)" in out, (out, err)
# an entry that could not be cleared: the try is unknown, never an answer
runner, calls = fake_programs([None], stale=True)
discover.run_command = runner
install(Clock(T0))
rc, d, out, err = jj(["probe", "192.168.31.40", "--for", "10"])
assert rc == 0 and d["unknown_tries"] == d["tries"] and d["macs"] == [] and d["outages"] == [], d
# deleted, and back before the first look (this host's own traffic re-learned it): that is an answer
runner, calls = fake_programs([None], relearned=True)
discover.run_command = runner
install(Clock(T0))
rc, d, out, err = jj(["probe", "192.168.31.40", "--for", "10"])
assert rc == 0 and d["unknown_tries"] == 0 and d["macs"] == ["02:00:00:00:00:40"] and d["outages"] == [], d
# a permanent entry is never deleted; this host's own address and loopback are refused
runner, calls = fake_programs([up], permanent=True)
discover.run_command = runner
rc, out, err = run(["probe", "192.168.31.40"])
assert rc == 2 and "permanent" in err and not any(c[:2] == ["arp", "-d"] for c in calls), err
runner, calls = fake_programs([up], route="   route to: 192.168.31.5\n  interface: lo0\n")
discover.run_command = runner
rc, out, err = run(["probe", "192.168.31.5"])
assert rc == 2 and "own address" in err and not any(c[0] == "arp" for c in calls), err
assert run(["probe", "127.0.0.1"])[0] == 2
# reached through a gateway: refused before any ARP is cleared
runner, calls = fake_programs([up], route="  route to: 203.0.113.9\n    gateway: 192.168.31.1\n  interface: en0\n")
discover.run_command = runner
rc, out, err = run(["probe", "203.0.113.9"])
assert rc == 2 and "not on this host's LAN segment" in err and not any(c[:2] == ["arp", "-d"] for c in calls), err
# Linux: ip route / ip neigh, still down at the end
discover.PLATFORM = "linux"
runner, calls = fake_programs([up, None, None], route="192.168.31.40 dev eth0 src 192.168.31.5 uid 0\n", linux=True)
discover.run_command = runner
install(Clock(T0))
rc, d, out, err = jj(["probe", "192.168.31.40", "--for", "10"])
assert rc == 0 and d["iface"] == "eth0" and d["outages"] and d["outages"][-1]["until"] is None, d
assert ["ip", "neigh", "del", "192.168.31.40", "dev", "eth0"] in calls, calls
runner, calls = fake_programs([up], route="local 192.168.31.5 dev lo table local src 192.168.31.5\n", linux=True)
discover.run_command = runner
rc, out, err = run(["probe", "192.168.31.5"])
assert rc == 2 and "own address" in err, err
assert F.writes() == []
print("track checks ok (python %s)" % ".".join(map(str, __import__("sys").version_info[:3])))
