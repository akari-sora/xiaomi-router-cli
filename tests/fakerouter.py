"""A fake MiWiFi router for offline tests: stdlib http.server on 127.0.0.1, stateful, logging every request.

Reply shapes follow the public sources in docs/API-NOTES.md (and, for init_info / topo_graph / the login page / the
invalid-token reply, what a BE3600 answered live). Identifiers are invented. The Wi-Fi and PPPoE passwords are
sentinels that must never appear in any output.
"""

import base64
import hashlib
import json
import secrets
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

KEY = "00112233445566778899aabbccddeeff"
WIZARD_KEY = "a2ffa5c9be07488bbb04a3a47d3c5f6a"  # init.js Encrypt (and the live login page): what init needs
WIZARD_IV = "64175472480004614961023454661220"
DEVICE_ID = "02:00:00:00:00:01"
WIZARD_JS = "/static/js/init.0c0ffee0.js"  # the wizard script a factory unit's page loads (invented hash)
CALLER_MAC = "02:00:00:aa:00:01"  # devicelist's top-level `mac`: the asking host's MAC, not the router's (seen live)
PASSWORD = "correct horse"
WIFI_SECRET = "WIFI-SENTINEL-7f3a"
PPPOE_SECRET = "PPPOE-SENTINEL-91c2"
SSID = "Xiaomi_TEST"


class _Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class FakeRouter:
    # What a factory unit answers, with the token of the wizard's own login (xqsystem/login init=1): the calls of
    # its wizard pages (firmware 2.0.61), plus the CLI's UNVERIFIED timezone and relay calls. Anything else, and any
    # call without a token, is refused.
    WIZARD = {"misystem/set_location", "misystem/set_language", "xqnetwork/set_wan_new", "misystem/pppoe_status",
              "misystem/vas_switch", "misystem/set_router_normal", "misystem/set_router_lanap_init",
              "misystem/set_router_wifiap_init", "xqnetwork/set_wifi_ap", "xqsystem/set_timezone",
              "xqnetwork/check_wan_type", "misystem/set_ps_service", "misystem/get_ps_service", "misystem/get_ps_map"}

    def __init__(self, encrypt=1, password=PASSWORD):
        self.encrypt = encrypt  # 1: sha256 login, 0: sha1, None: init_info has no newEncryptMode
        self.password = password
        self.key, self.iv = KEY, "00000000000000000000000000000000"  # the login page's (init tests: WIZARD_*)
        self.router_id = "00000000-0000-0000-0000-000000000000"  # init_info routerId
        self.wifi_complex = None  # init_info wifi_complexPwd (1: the wizard asks for a complex Wi-Fi password)
        self.complex_pwd = None  # init_info complexPwd (what RN06 2.0.61 reports instead)
        self.spa = True  # a factory unit (inited 0) serves the wizard's page at /cgi-bin/luci/web, not a login page
        self.wizard_nonce = True  # the factory login and the final call take only the wizard's nonce (empty device)
        self.router_mac = "02:00:00:00:00:01"  # misystem/router_info mac (no token, the wizard's first read)
        self.support160 = 1  # xqnetwork/check_wan_type support160Mhz (None: not in the reply)
        self.ps_cleaned = False  # misystem/set_ps_service opt=clean seen since the factory login
        self.login_nonce_time = None  # the time field of the last factory login's nonce
        self.final_code = 0  # what the final call answers (a refusal: e.g. 1523)
        self.final_drop = False  # True: the final call is taken but the connection closes without a reply
        self.final_code_applies = False  # True: final_code is answered, but the unit is set up anyway
        self.cac_time = 69  # the final call's cac_time
        self.vas_code = 0  # what misystem/vas_switch answers
        self.after_final = []  # what init_info answers after the final call, in turn: 503, "junk" (not JSON), 0, 1
        self._after = []
        self.countries = ["TW", "US", "DE"]  # xqsystem/country_code (None: the call answers code 1)
        self.raw = []  # (endpoint, raw query or body) of the wizard's calls
        self.tokens_seen = []  # every ;stok= token received
        self.tokens = set()
        self.log = []  # (http method, endpoint, params)
        self.login_attempts = 0
        self.page_has_key = True
        self.noop_writes = False  # writes answer code 0 but change nothing
        self.override = {}  # endpoint -> raw reply text (shape tests)
        self.down = 0  # init_info answers HTTP 503 this many times (a reboot)
        self.down_reply = 503  # ... or this status / "junk" (a page that is not JSON) / "code" (JSON code 1523)
        self.host_check = False  # True: only Host == lan_ip is served (RN06 2.0.61 set up, seen live behind a port
        #                          forward: any other Host gets HTTP 502, router.miwifi.com 400)
        self.pf_shape = "flat"  # flat: destip/destport, nested: dest {ip, port}
        self.pf = [{"name": "nas-https", "proto": 1, "srcport": 8443, "ip": "192.168.31.20", "dport": 443}]
        self.pf_range = [{"name": "game", "proto": 2, "fport": 27000, "tport": 27010, "ip": "192.168.31.21"}]
        self.binds = [{"name": "nas", "mac": "02:00:00:00:00:20", "ip": "192.168.31.20", "tag": 0}]
        self.upnp_on = False
        self.applies = 0
        self.reboots = 0
        self.reboot_down = 2  # init_info failures after a reboot
        self.accept_tokens = True  # False: new sessions are dead on arrival
        self.apply_drop = 0  # after redirect_apply, this many API requests get the connection closed, no reply
        self.drop = 0
        self.login_drop = 0  # the next N login requests get the connection closed with no reply (counted as attempts)
        self.httpd = None
        self.pages = {
            "prosetting/nat": "<script>var urls = {\n getRedirect: '/cgi-bin/luci/;stok=%(stok)s/api/xqsystem/portforward',"
                              "\n addPort: '/cgi-bin/luci/;stok=%(stok)s/api/xqsystem/add_redirect',\n"
                              " applyRedirect: '/cgi-bin/luci/;stok=%(stok)s/api/xqsystem/redirect_apply'};\n"
                              "$.get('/cgi-bin/luci/;stok=%(stok)s/api/xqnetwork/lan_info');</script>",
            # as RN06 fw 2.0.83 writes it: bracketed keys, one per line
            "home": "<script>var typeDict = {\n            [\"mesh\"]    : 0,\n            [\"wired\"]   : 1,\n"
                    "            [\"2g\"]      : 2,\n            [\"5g\"]      : 3,\n            [\"5gGame\"]  : 4,\n"
                    "            [\"5g2\"]     : 5,\n            [\"6g\"]      : 6,\n            [\"guest\"]   : 7,\n"
                    "            [\"mlo\"]     : 8,\n            [\"iot\"]     : 9\n        };\n"
                    "$.get('/cgi-bin/luci/;stok=%(stok)s/api/misystem/devicelist', {mlo: 1})</script>"}
        self.rom = "2.0.83"
        self.hw, self.leaf_hw = "RN06", "RN06"  # init_info / topo_graph hardware codes
        self.wizard_forms = []  # forms received by the wizard's final call
        self.factory_password = "admin"  # what the wizard's login (init=1) of a factory unit accepts
        self.factory_logins = []  # the params of those logins
        self.wan_new_code = 0  # what set_wan_new answers (a refusal: e.g. 1523)
        self.pppoe_statuses = [1, 2]  # misystem/pppoe_status answers these in turn (the last one repeats)
        self.pppoe_errcode = ""
        self.files = {}  # static files of the web UI: path -> bytes (init.html, static/js/...)
        self.host_redirect = False  # a factory unit: any Host but router.miwifi.com gets a 302
        self.hosts = []  # Host headers received
        self.candidates = []  # unconfigured units in init_info.mesh_nodes
        self.inited = 1  # 0: a factory unit (the wizard's own login, init=1, gives its calls a token)
        self.leaves = True  # False: a standalone router (no satellites)
        self.rename_on_split = False  # True: a split renames 5 GHz <ssid2>_5G and ignores on2 (seen live on 2.0.61)
        self.mesh_extra = 0  # nodes added with add_mesh_node
        self.leaf_version = ""  # topo_graph leaves' `version` (empty on the BE3600 read live)
        self.lan_ip, self.lan_mask = "192.168.31.1", "255.255.255.0"
        # xqnetwork/lan_dhcp's info as RN06 2.0.83 answers it: start and limit, no end (lanIp is added when read)
        self.dhcp = {"leasetimeUnit": "h", "leasetime": "12h", "limit": "90", "start": "110", "leasetimeNum": "12",
                     "ignore": "0"}
        self.wan_cfg = {"proto": "pppoe", "ip": "203.0.113.7", "mask": "255.255.255.255", "gw": "203.0.113.1"}
        self.hidden = set()  # MACs missing from the device list (a device that left the network)
        self.pages["setting/wan"] = ("<script>$.post('/cgi-bin/luci/;stok=%(stok)s/api/misystem/set_ps_service', "
                                     "{service: 'wan', mode: mode, wan_port: ports.join(' ')});"
                                     "$.get('/cgi-bin/luci/;stok=%(stok)s/api/misystem/get_ps_map')</script>")
        self.pages["setting/lannetset"] = ("<script>$.getJSON('/cgi-bin/luci/;stok=%(stok)s/api/xqnetwork/set_lan_dhcp')"
                                           ";$.getJSON('/cgi-bin/luci/;stok=%(stok)s/api/xqnetwork/set_lan_ip');"
                                           "$.get('/cgi-bin/luci/;stok=%(stok)s/api/xqnetwork/lan_dhcp')</script>")
        # --- 0.5.0 -----------------------------------------------------------------------------------------------
        self.extra_devices = []  # devicelist rows added by a test (e.g. a Wi-Fi client with an empty parent)
        self.caller = CALLER_MAC  # devicelist's top-level `mac` (the asking host)
        self.blocked = set()  # MACs with authority.wan 0 (xqsystem/set_mac_filter wan=0)
        self.authority = True  # False: devicelist rows carry no `authority`
        self.wan_link = 1  # xqnetwork/wan_link `link`
        self.wan_status = 2  # pppoe_status `status`: 2 connected, 0 no address (a cable may still have link)
        # the WAN port role (RN06 2.0.61, read live): get_ps_service service=wan mode / wan_port, get_ps_map ports
        self.ps_mode, self.ps_port = 2, -1  # auto-sensing, none chosen
        self.ps_ports = [("1", "1", "1G"), ("2", "2", "1G"), ("3", "3", "1G"), ("4", "4(2.5G)", "2.5G")]
        self.ps_sensed = "4"  # the port auto-sensing found the ISP's DHCP on (None: none, a static-IP line)
        self.ps_restart = 0  # after set_ps_service service=wan, this many requests answer HTTP 503 (network restart)
        self.ps_restart_after = 0.0  # ... starting this many seconds after the call (the restart begins later)
        self.ps_cut = False  # True: set_ps_service service=wan is taken, but the restart cuts its reply
        self.ps_reads = []  # replies get_ps_service gives first, in turn (a code, an odd shape), before the real one
        self.ps_reads_after_set = []  # ... the same, starting after set_ps_service service=wan (while it restarts)
        self.restart_down, self.restart_pending, self.restart_at = 0, 0, 0.0
        self.stamps = []  # (endpoint, time.monotonic()) of every API request
        self.wan_speed = "1000"  # xqnetwork/get_wan_status ipv4.wanSpeed
        self.led = 1  # misystem/led `status`
        self.rom_update = None  # check_rom_update: None = up to date, else the new version
        self.need_confirm = 0  # set_all_wifi answers need_confirm 1 this many times (a DFS channel's CAC wait)
        self.wifi_forms = []  # forms set_all_wifi received
        self.backup = b"\x1f\x8b BACKUP " + WIFI_SECRET.encode() + b" end"  # what c_download returns (holds a secret)
        self.backups = []  # keys c_backup received
        self.bw_tests = 0
        self.wifi = [  # xqnetwork/wifi_detail_all `info`: wl1 2.4 GHz, wl0 5 GHz, wl14 guest (top-level channel and
                       # bandwidth are the configured values, 0 = automatic; channelInfo is what the radio uses now)
            {"ifname": "wl1", "ssid": SSID, "password": WIFI_SECRET, "encryption": "mixed-psk", "status": "1",
             "hidden": "0", "txpwr": "max", "channel": "0", "bandwidth": "0",
             "channelInfo": {"channel": 6, "bandwidth": "20"}, "bsd": "1"},
            {"ifname": "wl0", "ssid": SSID, "password": WIFI_SECRET, "encryption": "mixed-psk", "status": "1",
             "hidden": "0", "txpwr": "max", "channel": "0", "bandwidth": "0",
             "channelInfo": {"channel": 149, "bandwidth": "160"}, "bsd": "1"},
            {"ifname": "wl14", "ssid": SSID + "_Guest", "password": WIFI_SECRET, "encryption": "mixed-psk",
             "status": "0", "hidden": "0", "txpwr": "max", "channelInfo": {"channel": 6, "bandwidth": "20"},
             "bsd": "1"}]
        self.bsd = 1
        band = "".join("            %s%d: %s%d,\n" % (k, i, k, i) for i in (1, 2, 3)
                       for k in ("on", "ssid", "encryption", "channel", "bandwidth", "hidden", "txpwr", "pwd"))
        # setting/wifi as the CLI expects its code (the real page's lines 3271-3315 were not read: see API-NOTES)
        self.pages["setting/wifi"] = (
            "<form id=\"wifiset24\" action=\"/cgi-bin/luci/;stok=%(stok)s/api/xqnetwork/set_wifi\"></form>\n<script>\n"
            "            var requestData = {\n                bsd: bsd,\n" + band.replace("%", "%%") +
            "                user_confirm: 0\n            };\n"
            "            $.ajax({ url: '/cgi-bin/luci/;stok=%(stok)s/api/xqnetwork/set_all_wifi', type: 'POST' });\n"
            "                var requestData = {\n                    bsd: 1,\n                    on1: on1,\n"
            "                    ssid1: ssid1,\n                    encryption1: encryption1,\n"
            "                    channel1: channel1,\n                    bandwidth1: bandwidth1,\n"
            "                    hidden1: hidden1,\n                    txpwr1: txpwr1,\n                    pwd1: pwd1,\n"
            "                };\n"
            "                $.ajax({ url: '/cgi-bin/luci/;stok=%(stok)s/api/xqnetwork/set_all_wifi', type: 'POST' });\n"
            "</script>")
        self.pages["setting/upgrade"] = (
            "<script type=\"tmpl/html\" id=\"selectBackupList\">\n<ul>\n"
            "<li><input type=\"checkbox\" data-key=\"mi_basic_info\" checked></li>\n"
            "<li><input type=\"checkbox\" data-key=\"mi_network_info\" checked></li>\n"
            "<li><input type=\"checkbox\" data-key=\"mi_wifi_info\" checked></li>\n</ul>\n</script>\n"
            "<script>var requestURL = '/cgi-bin/luci/;stok=%(stok)s/api/misystem/c_backup';\n"
            "var downloadURL = '/cgi-bin/luci/;stok=%(stok)s/api/misystem/c_download';</script>")

    # --- control -----------------------------------------------------------
    def start(self, port=0):
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                fake._handle(self, "GET")

            def do_POST(self):
                fake._handle(self, "POST")

        self.httpd = _Server(("127.0.0.1", port), H)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def stop(self):
        if self.httpd:
            self.httpd.shutdown()
            self.httpd.server_close()

    @property
    def url(self):
        return "http://127.0.0.1:%d" % self.httpd.server_address[1]

    def expire(self):
        self.tokens.clear()

    def new_token(self):
        t = secrets.token_hex(16)
        if self.accept_tokens:
            self.tokens.add(t)
        return t

    WRITES = {"add_redirect", "delete_redirect", "redirect_apply", "mac_bind", "mac_unbind", "upnp_switch", "reboot",
              "add_range_redirect", "unbindall", "savebind", "set_wan", "set_lan_ip", "set_lan_dhcp", "set_all_wifi",
              "set_lan_ap", "set_wifi_ap", "set_timezone", "set_name_password", "add_mesh_node", "set_wan_new",
              "set_location", "set_language", "vas_switch", "set_router_normal", "set_router_lanap_init",
              "set_router_wifiap_init", "set_mac_filter", "set_wifi", "bandwidth_test", "netupspeed", "c_backup",
              "c_restore", "set_band", "qos_switch", "qos_mode", "qos_limits", "set_ps_service"}

    def writes(self):
        """Requests that change the router (or run an action): every write endpoint, and misystem/led with `on`."""
        return [x for x in self.log if x[1].split("/")[-1] in self.WRITES or (x[1] == "misystem/led" and "on" in x[2])]

    def sent(self, endpoint):
        return [x for x in self.log if x[1] == endpoint]

    # --- HTTP ----------------------------------------------------------------
    def _handle(self, h, method):
        self.hosts.append(h.headers.get("Host"))
        if self.host_redirect and h.headers.get("Host") != "router.miwifi.com":
            h.send_response(302)
            h.send_header("Location", "http://router.miwifi.com/init.html")
            h.send_header("Content-Length", "0")
            h.end_headers()
            return
        if self.host_check and h.headers.get("Host") != self.lan_ip:
            self.log.append((method, "bad-host", {"host": h.headers.get("Host")}))
            return self._send(h, 400 if h.headers.get("Host") == "router.miwifi.com" else 502,
                              "<html><center>nginx</center></html>", "text/html")
        parts = urllib.parse.urlsplit(h.path)
        params = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
        body = ""
        if method == "POST":
            n = int(h.headers.get("Content-Length") or 0)
            body = h.rfile.read(n).decode()
            params.update(urllib.parse.parse_qsl(body, keep_blank_values=True))
        path = parts.path
        token = None
        if path.startswith("/cgi-bin/luci/;stok="):
            rest = path[len("/cgi-bin/luci/;stok="):]
            token, _, path = rest.partition("/")
            path = "/cgi-bin/luci/" + path
            self.tokens_seen.append(token)
        if path.startswith("/cgi-bin/luci/api/"):
            ep = path[len("/cgi-bin/luci/api/"):]
            if ep in self.WIZARD or ep == "xqsystem/login":
                self.raw.append((ep, body or parts.query))
        if path == "/cgi-bin/luci/web":
            self.log.append((method, "web", {}))
            if self.inited == 0 and self.spa:  # a factory unit: the wizard's own page (seen live on RN06 2.0.61)
                return self._send(h, 200, self._spa(), "text/html")
            return self._send(h, 200, self._page(), "text/html")
        if path.startswith("/cgi-bin/luci/web/") and token is not None and path != "/cgi-bin/luci/web/logout":
            page = path[len("/cgi-bin/luci/web/"):]
            self.log.append((method, "web/" + page, {}))
            if token not in self.tokens:
                return self._send(h, 200, self._page(), "text/html")  # the login page again
            if page not in self.pages:
                return self._send(h, 404, "no page", "text/html")
            return self._send(h, 200, self.pages[page] % {"stok": token}, "text/html")
        if path == "/cgi-bin/luci/web/logout":
            self.log.append((method, "web/logout", {}))
            self.tokens.discard(token)
            return self._send(h, 200, "<html>logged out</html>", "text/html")
        if method == "GET" and path in self.files:
            self.log.append((method, path, {}))
            return self._send(h, 200, self.files[path], "application/javascript")
        if method == "GET" and path == WIZARD_JS:
            self.log.append((method, path, {}))
            return self._send(h, 200, "x" * 5000 + 'Encrypt:{key:"%s",iv:"%s",nonce:null,getCookie:function(){}}'
                              % (self.key, self.iv) + "y" * 5000, "application/javascript")
        if not path.startswith("/cgi-bin/luci/api/"):
            return self._send(h, 404, "not found", "text/plain")
        endpoint = path[len("/cgi-bin/luci/api/"):]
        self.log.append((method, endpoint, {k: v for k, v in params.items() if k != "password"}))
        self.stamps.append((endpoint, time.monotonic()))
        if self.restart_pending and time.monotonic() >= self.restart_at:
            self.restart_down, self.restart_pending = self.restart_pending, 0
        if self.restart_down > 0:  # set_ps_service restarts the network: nothing answers for a while
            self.restart_down -= 1
            return self._send(h, 503, "restarting", "text/plain")
        if self.drop > 0 and token is not None:
            self.drop -= 1
            h.close_connection = True
            return  # the firewall is restarting: no reply at all
        if endpoint == "xqsystem/login" and self.login_drop > 0:
            self.login_drop -= 1
            self.login_attempts += 1
            h.close_connection = True
            return
        if endpoint in self.override:
            return self._send(h, 200, self.override[endpoint])
        if token is None:
            if endpoint == "xqsystem/init_info":
                if self.down > 0:
                    self.down -= 1
                    return self._restarting(h, self.down_reply)
                if self._after:
                    now = self._after.pop(0)
                    if now not in (0, 1):
                        return self._restarting(h, now)
                    return self._json(h, dict(self._init_info(), inited=now))
                return self._json(h, self._init_info())
            if endpoint == "misystem/router_info":
                return self._json(h, {"code": 0, "mac": self.router_mac, "hardware": "RN06", "name": "Xiaomi_TEST",
                                      "brand": "xiaomi"} if self.router_mac else {"code": 0, "hardware": "RN06"})
            if endpoint == "xqsystem/country_code" and method == "POST":
                if self.countries is None:
                    return self._json(h, {"code": 1, "msg": "no list"})
                return self._json(h, {"code": 0, "current": "TW", "list": [{"code": c, "name": c}
                                                                          for c in self.countries]})
            if endpoint == "misystem/topo_graph":
                return self._json(h, self._topo())
            if endpoint == "xqsystem/login":
                return self._json(h, self._login(params))
            return self._json(h, {"code": 401, "msg": "Invalid token"})
        if token not in self.tokens:
            return self._json(h, {"code": 401, "msg": "Invalid token"})
        if self.inited == 0 and endpoint not in self.WIZARD:
            return self._json(h, {"code": 1523, "msg": "not available before the wizard is done"})
        if endpoint.startswith("misystem/c_download/"):  # the file c_backup made: raw bytes, not JSON
            name = endpoint.split("/", 2)[2]
            if name not in [b["file"] for b in self.backups]:
                return self._json(h, {"code": 1523, "msg": "no such file"})
            return self._send(h, 200, self.backup, "application/octet-stream")
        fn = getattr(self, "ep_" + endpoint.replace("/", "_"), None)
        if fn is None:
            return self._json(h, {"code": 404, "msg": "no such api"})
        reply = fn(params)
        if reply is None:
            h.close_connection = True
            return
        return self._json(h, reply)

    def _send(self, h, status, text, ctype="application/json"):
        body = text if isinstance(text, bytes) else text.encode()
        h.send_response(status)
        h.send_header("Content-Type", ctype)
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)

    def _json(self, h, obj):
        self._send(h, 200, json.dumps(obj))

    def _restarting(self, h, how):
        """What a restarting unit answers instead of init_info: an HTTP status, a page that is not JSON, a JSON code."""
        if how == "junk":
            return self._send(h, 200, "<html>starting</html>", "text/html")
        if how == "code":
            return self._json(h, {"code": 1523, "msg": "starting"})
        return self._send(h, how, "restarting", "text/plain")

    # --- public ----------------------------------------------------------------
    def _init_info(self):
        d = {"code": 0, "hardware": self.hw, "romversion": self.rom, "routername": "Xiaomi_TEST",
             "displayName": "Xiaomi Router BE3600", "model": "xiaomi.router.rn06", "countrycode": "TW",
             "language": "en", "inited": self.inited, "bound": 0, "id": "00000/TEST00000",
             "routerId": self.router_id, "isSupportMesh": 1, "support160M": 1, "showPrivacy": 1}
        if self.router_id is None:
            del d["routerId"]
        if self.wifi_complex is not None:
            d["wifi_complexPwd"] = self.wifi_complex
        if self.complex_pwd is not None:
            d["complexPwd"] = self.complex_pwd
        if self.candidates:
            d["mesh_nodes"] = self.candidates
        if self.encrypt is not None:
            d["newEncryptMode"] = self.encrypt
        return d

    def _topo(self):
        leaf = lambda ip, name, link, n: {"ssid": base64.b64encode(SSID.encode()).decode(), "ip": ip, "name": name,
                                          "hardware": self.leaf_hw, "mode": 1, "link_type": link, "onlines": n,
                                          "signal": 2, "locale": "default", "version": self.leaf_version}
        return {"code": 0, "show": 1, "graph": {"ssid": SSID, "ip": "192.168.31.1", "name": "Xiaomi_TEST",
                                                "hardware": self.hw, "mode": 0, "locale": "Home", "onlines": "2",
                                                "leafs": ([leaf("192.168.31.2", "mesh_node_0001", "wireless", 5),
                                                           leaf("192.168.31.3", "mesh_node_0002", "wired", 2)]
                                                          if self.leaves else []) +
                                                [leaf("192.168.31.%d" % (4 + i), "mesh_node_%04d" % (3 + i), "wired", 0)
                                                 for i in range(self.mesh_extra)]}}

    def _spa(self):
        """The page a factory unit serves at /cgi-bin/luci/web: the wizard's shell, no key / iv / deviceId in it."""
        return ("<!DOCTYPE html><html><head><title>Mi Router</title></head><body><div id=app></div>"
                "<script type=text/javascript src=/static/js/manifest.0a1b2c3d.js></script>"
                "<script type=text/javascript src=/static/js/vendor.4e5f6a7b.js></script>"
                "<script type=text/javascript src=%s></script></body></html>" % WIZARD_JS)

    def _page(self):
        return ("<html><script>$.post('/cgi-bin/luci/api/xqsystem/login');var GLOBALCONFIG = {\n" + ("  key: '%s',\n" % self.key if self.page_has_key else "") +
                "  iv: '%s'\n};\nvar deviceId = '%s';\n" % (self.iv, DEVICE_ID) +
                "var newEncryptMode = '';\nnewEncryptMode = %s;\n" % (1 if self.encrypt == 1 else "''") +
                "if (newEncryptMode == 1){ CryptoJS.SHA256(x) }</script></html>")

    def _login(self, p):
        factory = p.get("init") == "1" and self.inited == 0  # the wizard's own login (its home page)
        if factory:
            self.factory_logins.append(dict(p))
            self.ps_cleaned = False
        else:
            self.login_attempts += 1
        h = hashlib.sha256 if self.encrypt == 1 else hashlib.sha1
        nonce = p.get("nonce", "")
        pw = self.factory_password if factory else self.password
        want = h((nonce + h((pw + self.key).encode()).hexdigest()).encode()).hexdigest()
        # the login page's nonce carries its deviceId; the wizard's has an empty device field (init.js Encrypt.getCookie
        # reads window.name, not its argument)
        device = "" if factory and self.wizard_nonce else DEVICE_ID
        if p.get("username") != "admin" or p.get("logtype") != "2" or not nonce.startswith("0_%s_" % device) \
                or p.get("password") != want:
            return {"code": 401, "msg": "not auth"}
        if factory:
            self.login_nonce_time = int(nonce.split("_")[-2])
        t = self.new_token()
        return {"code": 0, "token": t, "url": "/cgi-bin/luci/;stok=%s/web/home" % t}

    # --- authenticated -------------------------------------------------------------
    def ep_misystem_status(self, p):
        return {"code": 0, "hardware": {"mac": "02:00:00:00:00:01", "platform": "RN06", "version": "2.0.83",
                                        "sn": "TEST-SN"}, "upTime": "93784.5",
                "cpu": {"core": 4, "hz": "1.3GHz", "load": 0.12}, "mem": {"usage": 0.42, "total": "512MB"},
                "temperature": 0, "count": {"all": 9, "online": 7}, "wan": {"downspeed": "1200", "upspeed": "300"}}

    def ep_misystem_devicelist(self, p):
        # type as the router's home page maps it: 0 mesh, 1 wired, 2 2.4G, 3 5G, 7 guest. Satellites are entries with
        # isap 8; a client's `parent` is a node radio MAC (the node's own MAC with another last octet).
        ip = lambda a, n="60": [{"ip": a, "active": 1, "online": n, "downspeed": "0", "upspeed": "0"}]
        rows = [
            {"mac": "02:00:00:00:00:20", "oname": "nas", "name": "", "isap": 0, "parent": "", "online": 1,
             "type": 1, "ip": ip("192.168.31.20", "3600"),
             "statistics": {"online": "3600", "downspeed": "10", "upspeed": "5"}},
            {"mac": "02:00:00:00:00:30", "oname": "phone", "name": "Owner phone", "isap": 0,
             "parent": "02:00:00:00:01:18", "online": 1, "type": 3, "ip": ip("192.168.31.30", "61")},
            {"mac": "02:00:00:00:00:31", "oname": "tv", "name": "", "isap": 0, "parent": "02:00:00:00:09:09",
             "online": 1, "type": 2, "ip": ip("192.168.31.31")},
            {"mac": "02:00:00:00:00:32", "oname": "laptop", "name": "", "isap": 0, "parent": "02:00:00:00:00:03",
             "online": 1, "type": 3, "ip": ip("192.168.31.35")},  # on a radio of the main router
            {"mac": "02:00:00:00:01:10", "oname": "node1", "name": "Node one", "isap": 8, "parent": "", "online": 1,
             "type": 0, "ip": ip("192.168.31.2")},
            {"mac": "02:00:00:00:02:10", "oname": "node2", "name": "Node two", "isap": 8, "parent": "", "online": 1,
             "type": 1, "ip": ip("192.168.31.3")}] + [dict(x) for x in self.extra_devices]
        if self.authority:
            for x in rows:
                x["authority"] = {"wan": 0 if x["mac"].upper() in self.blocked else 1, "lan": 1, "admin": 1,
                                  "pridisk": 0}
        return {"code": 0, "mac": self.caller, "list": [x for x in rows if x["mac"] not in self.hidden]}

    def ep_xqnetwork_pppoe_status(self, p):
        c = self.wan_cfg
        return {"code": 0, "proto": c["proto"], "status": self.wan_status, "gw": c["gw"],
                "dns": ["203.0.113.53", "203.0.113.54"],
                "ip": {"address": c["ip"], "mask": c["mask"]}, "username": "user@isp", "password": PPPOE_SECRET}

    def ep_xqnetwork_set_wan(self, p):
        if p.get("wanType") == "static" and not self.noop_writes:
            self.wan_cfg = {"proto": "static", "ip": p["staticIp"], "mask": p["staticMask"], "gw": p["staticGateway"]}
        elif p.get("wanType") in ("dhcp", "pppoe") and not self.noop_writes:
            self.wan_cfg = dict(self.wan_cfg, proto=p["wanType"])
        return {"code": 0}

    # the WAN pages of the wizard (chunks 4, 2, 3): exactly these fields per wanType
    WAN_NEW = {"static": {"wanType", "staticIp", "staticMask", "staticGateway", "dns1", "dns2"},
               "pppoe": {"wanType", "pppoeName", "pppoePwd"}, "dhcp": {"wanType", "autoset"}}

    def ep_xqnetwork_check_wan_type(self, p):  # the wizard's /guide page reads it (chunk 2, DbKA.getWanType)
        d = {"code": 0, "wanType": 2}
        if self.support160 is not None:
            d["support160Mhz"] = self.support160
        return d

    # the WAN-type page's nextStep (chunk 7, kDQt): no VLAN chosen
    PS_CLEAN = {"service": "wantag", "interface": "wan", "vid": "0", "opt": "clean", "priority": "0", "profile": "0"}

    def ep_misystem_set_ps_service(self, p):
        if p.get("service") == "wan":  # web/setting/wan setLag (mode 1 with wan_port: run live on RN06 2.0.61)
            mode = p.get("mode")
            if mode not in ("1", "2", "3") or (mode == "1") != ("wan_port" in p) or \
                    mode == "1" and p["wan_port"] not in [x[0] for x in self.ps_ports]:
                return {"code": 1523, "msg": "bad data"}
            if not self.noop_writes:
                self.ps_mode, self.ps_port = int(mode), int(p["wan_port"]) if mode == "1" else -1
            self.ps_reads = list(self.ps_reads_after_set)
            if self.ps_restart_after:
                self.restart_pending, self.restart_at = self.ps_restart, time.monotonic() + self.ps_restart_after
            else:
                self.restart_down = self.ps_restart
            return None if self.ps_cut else {"code": 0}
        if p != self.PS_CLEAN:
            return {"code": 1523, "msg": "bad data"}
        self.ps_cleaned = True
        return {"code": 0}

    def _ps_wan_port(self):
        """Which port is the WAN now: the fixed one, the sensed one, or none (all LAN)."""
        return str(self.ps_port) if self.ps_mode == 1 else self.ps_sensed if self.ps_mode == 2 else None

    def ep_misystem_get_ps_service(self, p):
        if "service" not in p:
            return {"code": 1523, "msg": "no service"}
        if self.ps_reads:
            return self.ps_reads.pop(0)
        if p["service"] != "wan":
            return {"code": 0, p["service"]: {"enable": 0}}
        label = next((x[1] for x in self.ps_ports if self.ps_mode == 1 and x[0] == str(self.ps_port)), "-1")
        return {"code": 0, "wan": {"wan_label": label, "mode": self.ps_mode, "wan_port": self.ps_port}}

    def ep_misystem_get_ps_map(self, p):
        wan = self._ps_wan_port()
        return {"code": 0, "ports": [{"port": n, "index": n, "label": label, "speed": speed,
                                      "service": "WAN" if n == wan else "LAN"} for n, label, speed in self.ps_ports]}

    def ep_xqnetwork_set_wan_new(self, p):
        if set(p) != self.WAN_NEW.get(p.get("wanType"), ()) or p.get("autoset", "0") != "0":
            return {"code": 1523, "msg": "bad data"}
        if self.inited == 0 and not self.ps_cleaned:  # the wizard reaches the WAN pages only through nextStep
            return {"code": 1523, "msg": "set_ps_service first"}
        if self.wan_new_code:
            return {"code": self.wan_new_code, "msg": "refused"}
        if p["wanType"] == "static":
            self.wan_cfg = {"proto": "static", "ip": p["staticIp"], "mask": p["staticMask"], "gw": p["staticGateway"]}
        else:
            self.wan_cfg = dict(self.wan_cfg, proto=p["wanType"])
        return {"code": 0}

    def ep_misystem_pppoe_status(self, p):
        status = self.pppoe_statuses.pop(0) if len(self.pppoe_statuses) > 1 else self.pppoe_statuses[0]
        return {"code": 0, "status": status, "errcode": self.pppoe_errcode if status == 3 else "", "msg": ""}

    def ep_misystem_set_location(self, p):
        return {"code": 0} if set(p) == {"location"} and len(p["location"]) == 2 else {"code": 1502, "msg": "?"}

    def ep_misystem_set_language(self, p):
        return {"code": 0} if set(p) == {"language"} and p["language"] else {"code": 1523, "msg": "bad data"}

    def ep_xqnetwork_lan_info(self, p):
        return {"code": 0, "info": {"ipv4": [{"ip": self.lan_ip, "mask": self.lan_mask}], "mac": "02:00:00:00:00:01",
                                    "status": 1}, "linkList": [1, 1, 0]}

    def ep_xqnetwork_get_wan_status(self, p):  # the shape read live on RN06 2.0.83 (values invented)
        c = self.wan_cfg
        return {"code": 0, "ipv4": {"proto": c["proto"], "status": 2, "wanSpeed": self.wan_speed, "gw": c["gw"],
                                    "ip": {"address": c["ip"], "mask": c["mask"]}, "dns": ["203.0.113.53"]},
                "ipv6": {}}

    def ep_xqnetwork_wan_link(self, p):
        return {"code": 0, "link": self.wan_link}

    def ep_misystem_newstatus(self, p):  # as on RN06 2.0.83: the WAN MAC, the serial and the Wi-Fi passwords in clear
        w = lambda i: {"ssid": self.wifi[i]["ssid"], "passwd": self.wifi[i]["password"], "status": 1}
        return {"code": 0, "hardware": {"mac": "02:00:00:00:00:0F", "sn": "TEST-SN-0001", "platform": "RN06",
                                        "version": self.rom}, "2g": w(0), "5g": w(1), "count": {"online": 7},
                "upTime": "93784.5"}

    def ep_xqsystem_check_rom_update(self, p):
        if self.rom_update is None:
            return {"code": 0, "needUpdate": 0, "version": self.rom}
        return {"code": 0, "needUpdate": 1, "version": self.rom_update, "size": "40.1M",
                "changelogUrl": "http://example.invalid/changelog", "token": "ROMTOKEN-SENTINEL"}

    def ep_misystem_led(self, p):
        if "on" in p:
            if self.log[-1][0] != "GET" or p["on"] not in ("0", "1"):
                return {"code": 1523, "msg": "invalid parameters"}
            if not self.noop_writes:
                self.led = int(p["on"])
        return {"code": 0, "status": self.led}

    def ep_xqsystem_set_mac_filter(self, p):  # the home page's call: GET, mac and wan (0 block, 1 allow)
        if self.log[-1][0] != "GET" or set(p) != {"mac", "wan"} or p["wan"] not in ("0", "1"):
            return {"code": 1523, "msg": "invalid parameters"}
        if not self.noop_writes:
            (self.blocked.add if p["wan"] == "0" else self.blocked.discard)(p["mac"].upper())
        return {"code": 0}

    WIFI_KEYS = ("on", "ssid", "encryption", "channel", "bandwidth", "hidden", "txpwr", "pwd")

    def ep_xqnetwork_set_all_wifi(self, p):  # POST; bsd 1: band 1 only; bsd 0: bands 1 and 2, and user_confirm
        want = {"bsd"} | {k + "1" for k in self.WIFI_KEYS}
        if p.get("bsd") == "0":
            want |= {k + "2" for k in self.WIFI_KEYS} | {"user_confirm"}
        if self.log[-1][0] != "POST" or set(p) != want:
            return {"code": 1523, "msg": "invalid parameters"}
        self.wifi_forms.append(dict(p))
        if self.need_confirm and p.get("user_confirm") == "0":
            self.need_confirm -= 1
            return {"code": 0, "need_confirm": 1}
        if self.noop_writes:
            return {"code": 0}
        splitting = self.bsd == 1 and p["bsd"] == "0"
        five_status = self.wifi[1]["status"]
        self.bsd = int(p["bsd"])
        for i, n in ((0, "1"), (1, "2")) if p["bsd"] == "0" else ((0, "1"), (1, "1")):
            w = self.wifi[i]
            w.update(status=p["on" + n], ssid=p["ssid" + n], encryption=p["encryption" + n],
                     channel=p["channel" + n], bandwidth=p["bandwidth" + n], hidden=p["hidden" + n],
                     txpwr=p["txpwr" + n], password=p["pwd" + n])
        if splitting and self.rename_on_split:  # as RN06 2.0.61 did live: renamed 5 GHz, ignored on2
            self.wifi[1].update(ssid=p["ssid2"] + "_5G", status=five_status)
        return {"code": 0, "cac_time": 0}

    def ep_misystem_c_backup(self, p):  # GET keys=a,b (the data-key values the page offers)
        keys = (p.get("keys") or "").split(",")
        if self.log[-1][0] != "GET" or not keys or not set(keys) <= {"mi_basic_info", "mi_network_info",
                                                                       "mi_wifi_info"}:
            return {"code": 1523, "msg": "invalid parameters"}
        # the name as RN06 2.0.83 gives it (date and time, with colons)
        self.backups.append({"keys": keys, "file": "2026-01-02--03:04:%02d.tar.gz" % (len(self.backups) + 1)})
        return {"code": 0, "file": self.backups[-1]["file"]}

    def ep_misystem_bandwidth_test(self, p):
        if p.get("history") == "1":
            return {"code": 0, "manual": 0, "download": "0", "bandwidth": 0}
        self.bw_tests += 1
        return {"code": 0, "download": "11500", "bandwidth": "92.5", "bandwidth2": "11.6"}

    def ep_xqnetdetect_netupspeed(self, p):
        return {"code": 0, "upload": "4100", "bandwidth": "33.1"}

    def ep_misystem_qos_info(self, p):
        return {"code": 0, "status": {"on": 0, "mode": 3}, "band": {"upload": "100", "download": "500"},
                "list": [{"mac": "02:00:00:00:00:30", "name": "Owner phone"}]}

    def ep_xqnetwork_wifi_list(self, p):
        n = lambda ssid, bssid, enc, rssi, band="5G", ch=36: {"ssid": ssid, "bssid": bssid, "signal": 2, "band": band,
                                                           "channel": ch, "encryption": enc, "enctype": enc.upper(),
                                                           "rssi": rssi, "quality": 70, "quality_max": 70,
                                                           "phy_mode": "11ax", "mode": "AP"}
        return {"code": 0, "list": [
            n("Neighbour", "02:00:00:11:22:33", "mixed-psk", -70, "2.4G", 6),
            n("xx99_minet_0001", "44:f7:70:00:00:11", "NONE", -41),
            n("Xiaomi_TEST", "02:00:00:00:01:19", "mixed-psk", -50),   # a radio of satellite one (this mesh)
            n("Cafe", "02:00:00:aa:bb:cc", "NONE", -80, "2.4G", 1),
            n("OtherMi", "28:6c:07:00:00:01", "mixed-psk", -60)]}

    def ep_xqnetwork_lan_dhcp(self, p):  # a read only: parameters are ignored, as on the router
        return {"code": 0, "info": dict(self.dhcp, lanIp=[{"mask": self.lan_mask, "ip": self.lan_ip}])}

    # The LAN page's calls (web/setting/lannetset, firmware 2.0.83), both sent with $.getJSON: only their own fields
    LAN_DHCP_FIELDS = {"leasetime", "start", "end", "limit", "ignore", "dns1", "dns2", "router"}

    def ep_xqnetwork_set_lan_dhcp(self, p):
        if set(p) != self.LAN_DHCP_FIELDS or self.log[-1][0] != "GET" or not p["leasetime"].endswith("m") or \
                int(p["limit"]) != int(p["end"]) - int(p["start"]) + 1:
            return {"code": 1523, "msg": "invalid parameters"}
        num = int(p["leasetime"][:-1])
        self.dhcp = dict(self.dhcp, start=p["start"], limit=p["limit"], ignore=p["ignore"], leasetimeNum=str(num // 60),
                         leasetimeUnit="h", leasetime="%dh" % (num // 60))
        return {"code": 0}

    def ep_xqnetwork_set_lan_ip(self, p):
        if set(p) != {"ip", "mask"} or self.log[-1][0] != "GET":
            return {"code": 1523, "msg": "invalid parameters"}
        self.lan_ip, self.lan_mask = p["ip"], p["mask"]
        return {"code": 0, "ip": p["ip"]}

    def ep_xqnetwork_set_all_wifi_init(self, p):
        return {"code": 0}

    ep_xqnetwork_set_lan_ap = ep_xqnetwork_set_wifi_ap = ep_xqsystem_set_timezone = ep_xqnetwork_set_all_wifi_init

    def ep_misystem_vas_switch(self, p):
        return {"code": self.vas_code, "msg": "vas" if self.vas_code else ""}

    # The form of the wizard's final call, as `common.setWifi` in the router's own init.js (firmware 2.0.61) builds
    # it from the Wi-Fi page (WifiInput): these fields, plus ssid5g / password5g when bsd is 0, plus initialize for
    # set_router_lanap_init. Anything else (a renamed or missing field) is refused, so a wrong field name fails.
    FINAL = {"locale", "name", "encryption", "txpwr", "update", "bw160", "bsd", "ssid", "password", "nonce", "oldPwd",
             "newPwd", "newPwd256", "routerPwd"}

    def _wizard_final(self, p, extra=None):
        if extra is not None:
            want = self.FINAL | extra | ({"ssid5g", "password5g"} if p.get("bsd") == "0" else set())
            # values as the page sends them: update from a checkbox (true / false), bw160 "1" or 0, bsd 1 or 0
            if set(p) != want or p["update"] not in ("true", "false") or p["bw160"] not in ("0", "1") \
                    or p["bsd"] not in ("0", "1"):
                return {"code": 1523, "msg": "bad data"}
        # the router takes a nonce only when its time is later than the last one from this device (the login's); the
        # wizard's device field is empty
        if self.login_nonce_time is not None and int(p.get("nonce", "0_x_0_0").split("_")[-2]) <= self.login_nonce_time \
                or self.wizard_nonce and not p.get("nonce", "").startswith("0__"):
            return {"code": 1582, "msg": "nonce invalid"}
        if self.final_code:
            if self.final_code_applies:  # refused, yet set up (what a client cannot rule out)
                self.inited = 1
            return {"code": self.final_code, "msg": "refused"}
        self.wizard_forms.append(dict(p))
        self.inited = 1
        self._after = list(self.after_final)
        if self.final_drop:
            return None  # taken, but no reply (the handler closes the connection)
        return {"code": 0, "ip": self.lan_ip, "cac_time": self.cac_time}

    def ep_misystem_set_router_normal(self, p):
        return self._wizard_final(p, set())

    def ep_misystem_set_router_lanap_init(self, p):
        return self._wizard_final(p, {"initialize"})

    ep_misystem_set_router_wifiap_init = _wizard_final  # its form is not in init.js: not checked

    def ep_xqsystem_set_name_password(self, p):
        self.inited = 1
        return {"code": 0}

    def ep_xqnetwork_scan_mesh_node(self, p):
        return {"code": 0, "list": [{"mac": "02:00:00:00:05:10", "name": "unconfigured", "rssi": -48}]}

    def ep_xqnetwork_add_mesh_node(self, p):
        if "mac" not in p:
            return {"code": 1, "msg": "no mac"}
        self.mesh_extra += 1
        return {"code": 0}

    def ep_xqnetwork_get_addnode_status(self, p):
        return {"code": 0, "status": 1, "msg": "added"}

    def ep_xqnetwork_wan_info(self, p):
        return {"code": 0, "info": {"mac": "02:00:00:00:00:0f", "mtu": "1492", "gateWay": "203.0.113.1",
                                    "dnsAddrs": "203.0.113.53", "dnsAddrs1": "203.0.113.54", "status": 1, "link": 1,
                                    "uptime": 3600, "ipv4": [{"ip": "203.0.113.7", "mask": "255.255.255.255"}],
                                    "details": {"wanType": "pppoe", "ifname": "pppoe-wan", "username": "user@isp",
                                                "password": PPPOE_SECRET}, "ipv6_info": {"wanType": "off"}}}

    def ep_xqnetwork_wifi_detail_all(self, p):
        return {"code": 0, "bsd": self.bsd, "info": [dict(w, bsd=str(self.bsd)) for w in self.wifi]}

    def _pf_row(self, r):
        row = {"name": r["name"], "proto": r["proto"], "srcport": r["srcport"]}
        if self.pf_shape == "nested":
            row["dest"] = {"ip": r["ip"], "port": str(r["dport"])}
        else:
            row.update(destip=r["ip"], destport=r["dport"])
        return row

    def ep_xqsystem_portforward(self, p):
        if p.get("ftype") == "2":
            return {"code": 0, "status": 0, "lanmask": "255.255.255.0", "list": [
                {"name": r["name"], "proto": r["proto"], "fport": r["fport"], "tport": r["tport"], "destip": r["ip"]}
                for r in self.pf_range]}
        return {"code": 0, "status": 0, "lanmask": "255.255.255.0", "list": [self._pf_row(r) for r in self.pf]}

    def ep_xqsystem_add_redirect(self, p):
        sport, proto = int(p["sport"]), int(p["proto"])
        if any(r["srcport"] == sport and 3 in (proto, r["proto"]) or r["proto"] == proto for r in self.pf
               if r["srcport"] == sport):
            return {"code": 1537, "msg": "port conflict"}
        if not self.noop_writes:
            self.pf.append({"name": p["name"], "proto": proto, "srcport": sport, "ip": p["ip"],
                            "dport": int(p["dport"])})
        return {"code": 0}

    def ep_xqsystem_add_range_redirect(self, p):
        """The router's page (prosetting/nat, 2.0.61, addRange): name, proto, fport, tport, ip."""
        if set(p) != {"name", "proto", "fport", "tport", "ip"}:
            return {"code": 1523, "msg": "bad data"}
        f, t, proto = int(p["fport"]), int(p["tport"]), int(p["proto"])
        if not 1 <= f < t <= 65535:
            return {"code": 1523, "msg": "bad range"}
        rules = [(r["srcport"], r["srcport"], r["proto"]) for r in self.pf] + \
            [(r["fport"], r["tport"], r["proto"]) for r in self.pf_range]
        if any(lo <= t and f <= hi and 3 in (proto, pr) or pr == proto and lo <= t and f <= hi
               for lo, hi, pr in rules):
            return {"code": 1537, "msg": "port conflict"}
        if not self.noop_writes:
            self.pf_range.append({"name": p["name"], "proto": proto, "fport": f, "tport": t, "ip": p["ip"]})
        return {"code": 0}

    def ep_xqsystem_delete_redirect(self, p):
        port = int(p.get("port") or 0)
        proto = int(p["proto"]) if p.get("proto") else None
        if self.noop_writes:
            return {"code": 0}
        if port == 0:  # what the firmware does: every rule goes
            self.pf, self.pf_range = [], []
        else:
            self.pf = [r for r in self.pf if not (r["srcport"] == port and proto in (None, r["proto"]))]
            self.pf_range = [r for r in self.pf_range if not (r["fport"] == port and proto in (None, r["proto"]))]
        return {"code": 0}

    def ep_xqsystem_redirect_apply(self, p):
        self.applies += 1
        self.drop = self.apply_drop
        return {"code": 0}

    def ep_xqnetwork_macbind_info(self, p):
        return {"code": 0, "list": [{"name": b["name"], "mac": b["mac"].upper(), "ip": b["ip"], "tag": 0}
                                    for b in self.binds], "devicelist": []}

    def ep_xqnetwork_mac_bind(self, p):
        try:
            data = json.loads(p.get("data") or "")
        except ValueError:
            return {"code": 1523, "msg": "bad data"}
        for d in data:
            if any(b["mac"].upper() == d["mac"].upper() for b in self.binds):
                return {"code": 1593, "msg": "already bound"}
        if not self.noop_writes:
            self.binds += [{"name": d.get("name", ""), "mac": d["mac"].lower(), "ip": d["ip"]} for d in data]
        return {"code": 0}

    def ep_xqnetwork_mac_unbind(self, p):
        mac = (p.get("mac") or "").upper()
        if not any(b["mac"].upper() == mac for b in self.binds):
            return {"code": 1594, "msg": "not bound"}
        if not self.noop_writes:
            self.binds = [b for b in self.binds if b["mac"].upper() != mac]
        return {"code": 0}

    def ep_xqsystem_upnp(self, p):
        return {"code": 0, "status": 1 if self.upnp_on else 0,
                "list": [{"name": "game console", "protocol": "UDP", "exPort": "3074", "inPort": "3074",
                          "ip": "192.168.31.40"}] if self.upnp_on else []}

    def ep_xqsystem_upnp_switch(self, p):
        if not self.noop_writes:
            self.upnp_on = int(p.get("switch") or 1) == 1  # the firmware's default is on
        return {"code": 0}

    def ep_xqsystem_reboot(self, p):
        self.reboots += 1
        self.down = self.reboot_down
        self.tokens.clear()
        return {"code": 0, "lanIp": [{"ip": "192.168.31.1", "mask": "255.255.255.0"}]}
