#!/usr/bin/env python3
"""Demo only: a simulated MiWiFi router (tests/fakerouter.py with invented, documentation-range data) served on
127.0.0.1 until killed. State lives in this process, so a rule added by one `xiaomi-router` run shows up in the next.

    demo_router.py [PORT]        (default 18031)
"""
import os
import sys
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.realpath(__file__)))))
sys.path[:0] = [REPO, os.path.join(REPO, "tests")]

import fakerouter  # noqa: E402
from fakerouter import FakeRouter  # noqa: E402

PASSWORD = "demo-only-password"
SSID = "Xiaomi_Demo"
WAN_IP = "198.51.100.42"          # TEST-NET-2 (RFC 5737): a documentation address, never a real one
fakerouter.SSID = SSID


class DemoRouter(FakeRouter):
    def __init__(self, delay=1.5):
        FakeRouter.__init__(self, password=PASSWORD)
        self.delay = delay  # stands in for the firewall restart after `portfwd apply`
        self.upnp_on = True
        self.pf = [
            {"name": "nas-https", "proto": 1, "srcport": 8443, "ip": "192.168.31.20", "dport": 443},
            {"name": "game-server", "proto": 2, "srcport": 27015, "ip": "192.168.31.40", "dport": 27015},
            {"name": "web", "proto": 1, "srcport": 8080, "ip": "192.168.31.20", "dport": 80},
        ]
        self.pf_range = []
        self.binds = [
            {"name": "nas", "mac": "02:00:00:00:00:20", "ip": "192.168.31.20"},
            {"name": "mail-server", "mac": "02:00:00:00:00:25", "ip": "192.168.31.25"},
            {"name": "vm-host", "mac": "02:00:00:00:00:60", "ip": "192.168.31.60"},
        ]

    # --- public ------------------------------------------------------------------------------------------------
    def _init_info(self):
        d = FakeRouter._init_info(self)
        d.update(routername=SSID, displayName="Xiaomi Router BE3600")
        return d

    def _topo(self):
        d = FakeRouter._topo(self)
        g = d["graph"]
        g.update(name=SSID, onlines="10", locale="Home")
        g["leafs"][0].update(name="Living room node", onlines=4)
        g["leafs"][1].update(name="Studio node", onlines=3)
        return d

    # --- authenticated -----------------------------------------------------------------------------------------
    def ep_misystem_status(self, p):
        d = FakeRouter.ep_misystem_status(self, p)
        d.update(upTime="1241503.2", count={"all": 15, "online": 10})
        d["mem"] = {"usage": 0.37, "total": "512MB"}
        return d

    def ep_misystem_devicelist(self, p):
        # type: 1 wired, 2 2.4G, 3 5G (the home page's typeDict); satellites are isap 8 entries; a client's parent is
        # the MAC of a node radio (the node's own MAC with another last octet)
        def dev(mac, name, ip, online, typ, parent="", up="0", down="0", isap=0):
            return {"mac": mac, "oname": name, "name": name, "isap": isap, "parent": parent, "online": 1, "type": typ,
                    "ip": [{"ip": ip, "active": 1, "online": str(online), "downspeed": down, "upspeed": up}],
                    "statistics": {"online": str(online), "downspeed": down, "upspeed": up}}
        r1, r2 = "02:00:00:00:01:18", "02:00:00:00:02:18"
        return {"code": 0, "mac": "02:00:00:00:00:01", "list": [
            dev("02:00:00:00:00:20", "nas", "192.168.31.20", 1241000, 1, "", "12", "40"),
            dev("02:00:00:00:00:25", "mail-server", "192.168.31.25", 900000, 1, "", "3", "8"),
            dev("02:00:00:00:00:30", "Alex's phone", "192.168.31.30", 5400, 3, r1),
            dev("02:00:00:00:00:31", "Sam's laptop", "192.168.31.31", 18300, 3, r2, "55", "310"),
            dev("02:00:00:00:00:40", "game console", "192.168.31.40", 7200, 1),
            dev("02:00:00:00:00:41", "living room TV", "192.168.31.41", 61000, 2, r1, "2", "850"),
            dev("02:00:00:00:00:50", "thermostat", "192.168.31.50", 1200000, 2, r1),
            dev("02:00:00:00:00:51", "doorbell camera", "192.168.31.51", 1100000, 2, r2, "180", "1"),
            dev("02:00:00:00:00:52", "printer", "192.168.31.52", 86000, 2, r2),
            dev("02:00:00:00:00:60", "vm-host", "192.168.31.60", 1240000, 1, "", "95", "20"),
            dev("02:00:00:00:01:10", "Living room node", "192.168.31.2", 1241000, 0, isap=8),
            dev("02:00:00:00:02:10", "Studio node", "192.168.31.3", 1241000, 1, isap=8),
        ]}

    def _wan(self):
        return {"code": 0, "proto": "dhcp", "status": 2, "gw": "198.51.100.1", "dns": ["198.51.100.53"],
                "ip": {"address": WAN_IP, "mask": "255.255.255.0"}}

    def ep_xqnetwork_pppoe_status(self, p):
        return self._wan()

    def ep_xqsystem_redirect_apply(self, p):
        time.sleep(self.delay)
        return FakeRouter.ep_xqsystem_redirect_apply(self, p)

    def ep_xqsystem_upnp(self, p):
        return {"code": 0, "status": 1 if self.upnp_on else 0,
                "list": [{"name": "game console", "protocol": "UDP", "exPort": "3074", "inPort": "3074",
                          "ip": "192.168.31.40"},
                         {"name": "Sam's laptop (BitTorrent)", "protocol": "TCP", "exPort": "51413",
                          "inPort": "51413", "ip": "192.168.31.31"}] if self.upnp_on else []}


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18031
    r = DemoRouter().start(port)
    print("demo router on %s" % r.url, flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
