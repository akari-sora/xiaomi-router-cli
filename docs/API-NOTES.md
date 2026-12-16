# MiWiFi API notes

The endpoints `xiaomi-router` uses, what they take and return, and how sure we are about each one.

**Status legend**

- **verified live**: called on a Xiaomi Router BE3600 (hardware RN06, firmware 2.0.83) on 2026-12-14.
- **in the router's own UI**: the path appears in the JavaScript of a page the RN06 serves, so it exists on this
  firmware. Its parameters and reply shape come from public sources, unverified.
- **from public sources, unverified**: not checked on RN06 at all.

**Live checks for 0.5.0 (2026-12-15, RN06 on firmware 2.0.61 and 2.0.83):** `portfwd add` with a range, `wan port`
(read), `ports`, `wan`, `lan`, `lan set`, `dhcp add`, `init router` on a factory unit (router mode, DHCP WAN), `config
backup`, `devices` and `mesh` were run on a unit and did what they say. The `set_ps_service service=wan mode=1
wan_port=N` call was made by hand and read back (the `wan port fixed N` command itself is checked offline). Every other
command is checked offline only, against the fake router in `tests/`. Rows below keep their own status.

The router's own page JS settles whether an endpoint exists. `xiaomi-router endpoints [PAGE...]` lists the `api/...`
paths a page references, e.g. `xiaomi-router endpoints prosetting/nat`. It needs a session, and never prints the
token.

## Request shapes

| What | URL |
|---|---|
| unauthenticated | `GET http://ROUTER/cgi-bin/luci/api/MODULE/METHOD` |
| authenticated | `http://ROUTER/cgi-bin/luci/;stok=TOKEN/api/MODULE/METHOD`, parameters in the query (GET) or a form body (POST); LuCI's `formvalue` reads both |
| web UI page | `GET http://ROUTER/cgi-bin/luci/;stok=TOKEN/web/PAGE` (HTML) |

Replies are JSON objects with `code` (0 = ok) and, on errors, `msg`. One gate in `client.Router._json` turns these
into errors that name the endpoint, never the URL (it contains the token) and never the body:

- a non-JSON reply (HTML login page = session expired)
- JSON that is not an object
- `code` 401 (session expired)
- any other non-zero `code`

The commands read only allowlisted fields; a missing or wrongly typed container is reported as
`MODULE/METHOD: unexpected reply (...)`.

## Endpoints

| Endpoint | Used by | Parameters | Reply fields used | Status |
|---|---|---|---|---|
| `xqsystem/init_info` (no auth) | `status`, `login`, `reboot` check | - | `routername`, `displayName`, `model`, `hardware`, `romversion`, `countrycode`, `language`, `newEncryptMode` | **verified live** |
| `misystem/topo_graph` (no auth) | `mesh`, `status` | - | `graph` {`name`, `ip`, `hardware`, `mode`, `locale`, `onlines`, `leafs`[]}; leaves add `link_type`, `signal`, and `ssid` base64-encoded | **verified live**. `onlines` is a string on the root and a number on leaves. On a satellite the graph is that node only |
| `/cgi-bin/luci/web` (login page) | `login` | - | `key: '<hex>'`, `iv: '<hex>'`, `deviceId = '<mac>'`, `newEncryptMode = 1`, `CryptoJS.SHA256` | **verified live**. The key equals the public constant hass-miwifi ships (`CLIENT_PUBLIC_KEY`); this tool reads it from the page and sends nothing if it is missing |
| invalid or expired token on any `api/...` | every authenticated call | - | HTTP 200 `{"code":401,"msg":"Invalid token"}` | **verified live** (a dummy token on `misystem/status`) |
| `xqsystem/login` (POST, no auth) | `login`, automatic login | `username=admin`, `logtype=2`, `nonce=0_<deviceId>_<unixtime>_<0-9999>`, `password=sha256(nonce + sha256(pwd + key))` when `newEncryptMode` is 1, else the same with sha1 | `code`, `token` | **verified live** (sha256 mode, by the owner's ops agent with the stored password) |
| `xqsystem/portforward?ftype=1` / `ftype=2` | `portfwd list`, checks before and after writes | `ftype` 0 all, 1 single ports, 2 ranges | `{"status","lanmask","list":[{name, proto, srcport, destip, destport}],"code"}` | **verified live** (ftype=1 shape; the ftype=2 range shape on RN06 2.0.61, read back after `portfwd add NAME A-B IP`). For ranges this tool also accepts `fport`/`tport`, a `srcport` object or `"a-b"`. It also accepts `dest:{ip,port}` (the yldm-tech types) |
| `xqsystem/add_redirect` (POST) | `portfwd add` | `name`, `proto` (1 TCP, 2 UDP, 3 both), `sport`, `ip`, `dport` | `code` | **verified live** (owner's ops agent; the RN06 `prosetting/nat` page maps it as `addPort`) |
| `xqsystem/add_range_redirect` (POST) | `portfwd add NAME A-B IP` | `name`, `proto` (1 TCP, 2 UDP, 3 both), `fport`, `tport`, `ip` (the full LAN address), in that order | `code` | **verified live** (RN06 2.0.61, 2026-12-15: a tcp range added with `portfwd add NAME A-B IP` was applied and `portfwd list` read it back). From the router's own page `web/prosetting/nat` (`addRange`); the router maps `fport`-`tport` to the same ports on `ip`, so there is no internal port. The module is the one `_pf_mod` reads for `portforward` from the same page (xqsystem on RN06), as for `add_redirect`. The page edits a range with `&force=1`; this tool never edits (rm, then add) |
| `xqsystem/delete_redirect` (POST) | `portfwd rm` | `port`, `proto` | `code` | **verified live** (single rules). In the published controllers, `port` 0 or no port calls `deleteAllPortForward()`; this tool sends only a port it found in a fresh list. A range is removed the same way with `port` = its first port (`fport`), as the 2.0.61 `prosetting/nat` page does; not yet run live for a range |
| `xqnetwork/lan_info` | `lan`, the LAN check of `portfwd add`, LAN MACs | - | `info.ipv4[{ip, mask}]` (or `ip` / `mask` at the top), `mac` | **verified live** on RN06 2.0.61 and 2.0.83 (`lan` prints the address and mask). `portfwd add` refuses when it reports no address and mask |
| `xqsystem/redirect_apply` (POST) | `portfwd add`/`rm` (unless `--no-apply`), `portfwd apply` | - | `code` | **verified live**: restarts the router firewall; established connections through the router drop for about 20 s |
| `misystem/status` | `status` (only with a saved session) | - | `upTime`, `cpu`{`core`,`load`}, `mem`{`usage`,`total`}, `temperature`, `count`{`all`,`online`}, `wan`{`downspeed`,`upspeed`}, `hardware`{`mac`,`platform`} | from public sources, unverified. The RN06 home page reads `misystem/newstatus` instead; a failure here goes into `errors` and does not fail `status` |
| `misystem/devicelist` | `devices` | `mlo=1` (as the home page sends it) | `list`[{`mac`, `name`, `oname`, `type`, `parent`, `online`, `isap`, `ip`[{`ip`,`active`,`online`,`downspeed`,`upspeed`}], `statistics`}] | **verified live** (RN06 2.0.83). `type` is not a fixed table: see "Device types and nodes" below. The top-level `mac` is the MAC of the host that asks, not the router's (verified live; not used since 0.4.1) |
| `xqnetwork/pppoe_status` | `wan` | - | `proto`, `ip`{`address`,`mask`}, `gw`, `dns`[], `status` | in the router's own UI (home) |
| `xqnetwork/wan_info` | `wan` fallback when `pppoe_status` answers an error | - | `info`{`details`{`wanType`,`ifname`}, `ipv4`[{`ip`,`mask`}], `gateWay`, `dnsAddrs`, `dnsAddrs1`, `mac`, `mtu`, `link`, `status`, `uptime`} | from public sources, unverified |
| `xqnetwork/wifi_detail_all` | `wifi` | - | `bsd`, `info`[{`ifname`, `ssid`, `status`, `encryption`, `hidden`, `txpwr`, `channelInfo`{`channel`,`bandwidth`}}] | in the router's own UI (home). The reply also carries each `password`; `wifi` reads only the fields listed here and reports whether a password is set |
| `xqnetwork/macbind_info` | `dhcp list`, checks | - | `list`[{`name`, `mac`, `ip`, `tag`}] (also `devicelist`, unused) | from public sources, unverified |
| `xqnetwork/mac_bind` (POST) | `dhcp add` | `data` = JSON array `[{"mac","ip","name"}]` | `code` (1592/1593/1613 binding errors, 1523 no data) | **verified live** with `dhcp add` (2026-12-15); the error codes from public sources, unverified |
| `xqnetwork/mac_unbind` (POST) | `dhcp rm` | `mac` (`;` separates several; this tool sends exactly one validated MAC) | `code` (1594 not bound) | from public sources, unverified |
| `xqsystem/upnp` | `upnp status`, checks | - | `status` (1 on), `list`[] of mappings | in the router's own UI (prosetting/upnp). UPnP was reported off on the RN06 |
| `xqsystem/upnp_switch` (POST) | `upnp on`/`off` | `switch` 1/0; **the firmware treats a missing `switch` as 1 (on)**, so it is always sent | `code` | in the router's own UI (prosetting/upnp) |
| `xqsystem/reboot` (GET) | `reboot` | `client=web` | `code`, `lanIp` | in the router's own UI (home) |
| `web/logout` | `logout` | - | (HTML) | from public sources (hass-miwifi), unverified |

**Seen in the RN06 UI, not used by this tool**

- `misystem/router_name` (home); `misystem/newstatus` and `xqnetwork/get_wan_status` are used since 0.5.0 (below)
- `xqnetwork/dmz`, `set_dmz`, `dmz_off`, `dmz_reload` (prosetting/dmz)
- `xqnetwork/ddns`, `add_server`, `del_server`, `ddns_edit`, `ddns_reload`, `server_switch` (prosetting/ddns)

`xqsystem/shutdown` and `xqsystem/reset` (factory reset) are on the home page too; this tool has no command for them
on purpose.

**Older firmware**

Port forwarding lived under `xqnetwork/` (`portforward`, `add_redirect`, `delete_redirect`, `redirect_apply`) in the
published controllers (R2D 2.24.10, RB06 1.0.48). The RN06 2.0.83 serves it under `xqsystem/`, which is what this tool
uses (`commands.PF`).

## Login details

- The nonce is `0_<deviceId>_<unix time>_<random 0-9999>` (type 0 = web), as the router's login page builds it.
  `deviceId` comes from the page.
- The hash is chosen by `newEncryptMode` from `init_info`: 1 = sha256, otherwise sha1. If `init_info` has no
  `newEncryptMode` field, the page's `newEncryptMode = 1` decides.
- Test vectors, computed with `shasum`, not Python:
  - password `correct horse`, key `00112233445566778899aabbccddeeff`, nonce
    `0_02:00:00:00:00:01_1700000000_1234`
  - sha256 → `4e11f755fd4c894c6c1b4393a7e088a136e807e130d9a36743c3283d4cb8a90e`
  - sha1 → `e80687fe1bbef19cdf9f243e233a9757fd68bbf8`
  - Reproduce: `i=$(printf '%s' "$pw$key" | shasum -a 256 | cut -d' ' -f1); printf '%s' "$nonce$i" | shasum -a 256`.

## Sources

- **The router itself (RN06, 2.0.83)**
  - `init_info`, `topo_graph`, the login page and the invalid-token reply, read on 2026-12-14.
  - Login and the port-forward endpoints, called by the owner's ops agent. The endpoint names come from the page JS
    of `/web/prosetting/nat` (url map `getRedirect`, `addPort`, `addRange`, `delRedirect`, `applyRedirect`) and
    `/web/home`.
- **dmamontov/hass-miwifi**, the Home Assistant integration:
  - [`custom_components/miwifi/luci.py`](https://github.com/dmamontov/hass-miwifi/blob/main/custom_components/miwifi/luci.py):
    login, the nonce, the sha1/sha256 hash, `init_info`, `misystem/status`, `newstatus`, `devicelist`,
    `topo_graph`, `xqnetwork/wan_info`, `wifi_detail_all`, `xqsystem/reboot`, `web/logout`.
  - [`const.py`](https://github.com/dmamontov/hass-miwifi/blob/main/custom_components/miwifi/const.py):
    `CLIENT_PUBLIC_KEY`, `CLIENT_LOGIN_TYPE` 2, `CLIENT_NONCE_TYPE` 0.
  - [`updater.py`](https://github.com/dmamontov/hass-miwifi/blob/main/custom_components/miwifi/updater.py):
    reply fields.
- **dmamontov/miwifi-luci-api**, the router-side LuCI controllers unpacked from firmware:
  - [`brcm4709_r2d_all_dd1c4_2.24.10/xqnetwork.lua`](https://github.com/dmamontov/miwifi-luci-api/blob/main/brcm4709_r2d_all_dd1c4_2.24.10/xqnetwork.lua):
    `portForward`, `addRedirect`, `deleteRedirect` (port 0 deletes all), `redirectApply`, `macBind` (`data` JSON),
    `macUnbind` (`mac`), `getMacBindInfo`, `getAllWifiInfo`, `getWanInfo`.
  - [`brcm4709_r2d_all_dd1c4_2.24.10/xqsystem.lua`](https://github.com/dmamontov/miwifi-luci-api/blob/main/brcm4709_r2d_all_dd1c4_2.24.10/xqsystem.lua):
    `actionLogin`, `getInitInfo`, `upnpList`, `upnpSwitch` (`switch` defaults to 1), `reboot` (`client`).
  - [`miwifi_rb06_firmware_847e9_1.0.48/xqnetwork.lua`](https://github.com/dmamontov/miwifi-luci-api/blob/main/miwifi_rb06_firmware_847e9_1.0.48/xqnetwork.lua):
    the newer `deleteRedirect` takes `port` and `proto`.
- **yldm-tech/miwifi**, a Go CLI and SDK:
  - [`packages/miwifi/client.go`](https://github.com/yldm-tech/miwifi/blob/main/packages/miwifi/client.go):
    login-page scraping, `mac_bind` / `mac_unbind`, `portforward` / `add_redirect` / `delete_redirect` /
    `redirect_apply`, the HTML-means-expired rule.
  - [`packages/miwifi/types.go`](https://github.com/yldm-tech/miwifi/blob/main/packages/miwifi/types.go):
    reply types, including port-forward `dest:{ip,port}` and `fport`/`tport`.
- **RACErace/MiWiFi-API**, an API reference for recent BE-series firmware:
  [README](https://github.com/RACErace/MiWiFi-API/blob/main/README.md). Covers `init_info` (incl.
  `newEncryptMode`), the login JS (`oldPwd`, `nonceCreat`), `devicelist` (incl. `type` values), `misystem/status`,
  `xqnetwork/pppoe_status`, `get_wan_status`, `wifi_detail_all` and `reboot`.

## Device types and nodes (`devices`)

Verified live on RN06 firmware 2.0.83, read from the router's own home page (`web/home`, a session page):

- The page requests `api/misystem/devicelist` with `mlo=1` and maps `type` with a JS object
  `typeDict = {mesh: 0, wired: 1, 2g: 2, 5g: 3, 5gGame: 4, 5g2: 5, 6g: 6, guest: 7, mlo: 8, iot: 9}`.
  Live data agrees: Ethernet clients and wired satellites report type 1, Wi-Fi clients on 5 GHz type 3.
- The page writes the keys bracketed and one per line (`["mesh"]    : 0,`), not bare as above. The parser accepts
  bare, quoted and bracketed keys; before 0.3.1 it missed the bracketed form and always fell back to the published
  mapping below.
- The old published mapping (0 wired, 1 2.4G, 2 5G, 3 guest) does not hold for this firmware. The numbers may differ
  on other firmware, so `devices` parses `typeDict` from the home page (one extra page request) and caches it per router
  address and firmware version in `~/.config/xiaomi-router/typedict.json` (mode 600). When the page has no `typeDict`,
  it falls back to the old published mapping, marks every connection with a trailing `?` and sets
  `connection_source: "published"` (`"router"` and `"cache"` otherwise).
- Mesh satellites are list entries with `isap` 8 (their own MAC and IP). The main router itself is not in the list,
  and the top-level `mac` is **not** its MAC: verified live, it is the Ethernet MAC of the host that ran the request.
  The main router's LAN (sticker) MAC is `xqnetwork/lan_info` `mac`, which `devices`, `mesh`, `units` and `nearby` use
  since 0.4.1. Before that the main router was matched by the caller's MAC, so its own Wi-Fi clients showed under
  "node unknown" and `mesh --clients` reported it with 0 clients. Wi-Fi clients of the main router are matched to it
  by the first five octets of their `parent` radio MAC, assumed to share them with the `lan_info` MAC as the
  satellites' radios do (not checked on the main router's radios offline).
- A wireless client's `parent` is the MAC of the node *radio* it is attached to, which can differ from the node's own
  MAC in the last octet(s). `devices` matches it to a node by the first five octets and, with several candidates, by the
  nearest last octet (`node_match: "nearest"`, shown as `NAME?`); two equally near candidates are reported as
  `unsure`. The node name comes from `misystem/topo_graph` by IP.
- Wired clients have an empty `parent`: the API does not say which node's port they use, so `node` is empty (`-`).
  On RN06 2.0.83 the main router's own Wi-Fi clients have an empty `parent` too (read live); since 0.5.0 a client
  with an empty `parent` and a Wi-Fi connection (2.4G, 5G, 5G-Game, 5G-2, 6G, guest, MLO, IoT) is put on the main
  router (`node_match: "main"`); a wired one stays "port not reported".
- The home page HTML embeds the session token in its URLs. The CLI only extracts `typeDict` and `api/...` paths from
  pages and never prints page fragments.


## WAN state and `watch`

- `wan` names the mode from `proto` / `wanType` (pppoe, dhcp, static). Link up/down comes from `wan_info.link` when that
  endpoint answers; with `pppoe_status` it is inferred from `status` (2 is what a working connection reported on the
  data seen; other values are treated as not up). Unverified beyond that.
- `watch` polls `misystem/devicelist`; a device counts as present when an entry matches (IP or MAC exactly, or part of
  the name) and its `online` is not 0.

## Identifying units (`units`, `where`)

- `units` reads only public endpoints by itself: `init_info` (verified: `hardware`, `displayName`, `romversion`,
  `countrycode`, `inited`, and `mesh_nodes` for unconfigured units nearby) and `topo_graph` (verified; leaves carry a
  `version` that was empty on the BE3600 read live, so a satellite's firmware is usually not known). Neither reports a
  MAC of the router or its satellites.
- With a saved session (never logging in by itself): the LAN MACs, the main router's from `xqnetwork/lan_info` `mac`
  and the satellites' from `misystem/devicelist` `isap` entries (the device list's top-level `mac` is the asking
  host's, verified live), the WAN mode and address from `xqnetwork/pppoe_status`,
  and the WAN MAC from `xqnetwork/wan_info` `info.mac` (public sources only, unverified on RN06 2.0.83).
- Backhaul: `topo_graph` `link_type` says `wired` or `wireless`; the device list types a wireless satellite as `mesh`,
  so the band (2.4G / 5G) is shown only when one of them names it.
- The MAC `init_info` `mesh_nodes` reports for an unconfigured unit nearby is not its sticker / LAN MAC: verified
  live, a factory unit whose LAN-side MAC (its gateway MAC in ARP, from a host on its setup Wi-Fi) ends in one value
  is listed with another last octet. `units` reports it as `seen_mac` (text: a trailing `*` and a footnote), never as
  `lan_mac`; labels still match it.
- Role: a router with `topo_graph` leaves is `main`, `mode` 0 without leaves is `standalone`, `inited` 0 is `factory`.
  For a unit asked at its own address, `mode` 3 / 4 means `satellite` (published values, unverified; leaves in the
  main router's graph reported `mode` 1).
- The login page's `deviceId` is not used as a router MAC: it is the nonce's device id, and Xiaomi's LuCI login
  template fills it with the MAC of the client that opened the page (`ip4mac(REMOTE_ADDR)`), not the router's own.
  Not checked on this firmware.
- `where` asks the gateway's `init_info` without a session (plain HTTP, 3 s timeout) and takes the gateway's MAC from
  this host's ARP table, i.e. the router's LAN-side MAC.

## Setup endpoints (multi-router, `init`, `lan set`, `wan static`, `mesh add`)

Seen live in the router's own UI (names confirmed on a BE3600 main router; never run by this CLI before, reply shapes
not verified): `xqnetwork/scan_mesh_node`, `xqnetwork/add_mesh_node` (POST `mac`, `locate`),
`xqnetwork/get_addnode_status`; and the page endpoints `xqnetwork/lan_info`, `xqnetwork/lan_dhcp` (referenced by
`web/setting/lannetset`).

**Seen live and verified (read-only):** `xqsystem/init_info` `mesh_nodes` (unconfigured units nearby: `mac`, `ssid`,
`hardware`, `rssi`, `inited`; a factory unit has `inited` 0), `xqnetwork/wifi_list` (`list` of `ssid`, `bssid`, `signal`,
`band`, `channel`, `encryption`, `enctype`, `rssi`, `quality`, `quality_max`, `phy_mode`, `mode`; no passwords),
`xqnetwork/get_wan_status` (`ipv4.wanSpeed`, 1000 on a gigabit WAN), `xqnetwork/lan_info` `linkList` (one link state
per LAN port, `[1, 1, 1]` when all are up).

**From the router's own wizard source (`/init.html`, `init.js` and its lazy chunks, firmware 2.0.61, read from a factory
unit); `init router` with a DHCP WAN verified live on a factory RN06 2.0.61 (2026-12-15), the other modes and WAN
types not yet run.** The wizard's API helpers (`init.js`, module `W4G+`) send GET with the parameters in the query and
POST url-encoded with `qs.stringify` (spaces as `%20`), the token as `;stok=` in the URL, and axios' default timeout of
50 s. `vas_switch` and the final call are built differently (`common.setWifi`): axios with a `FormData` body, so a
browser sends them as `multipart/form-data`; the final call's own timeout is 90 s. The CLI sends every wizard call
url-encoded with `%20` for spaces (`urlencode(..., quote_via=quote)`), 50 s per call and 90 s for the final one.
`init` sends these, in this order (`init.js` is the entry chunk; the pages load on demand):

| Step | Endpoint | Fields | Source |
|---|---|---|---|
| (read) | `POST xqsystem/country_code`, no token | `language`; reply `list`[{`code`, `name`}], `current`. Before anything is sent; a `--country` (or the default) not in the list is refused, and `set_location` gets the code as listed | chunk 13, country page |
| login | `GET xqsystem/login` | `username` (admin), `logtype` (2), `nonce` (`0__<time>_<rand>`), `password` (login hash of the factory password `admin`), `init` (1), `privacy` (1: the "I agree" box for the user agreement and privacy policy) | home chunk 14, `fHeX.loginInfo` |
| location | `misystem/set_location` | `location` (country code; CLI default: the reported `countrycode`) | chunk 14 |
| language | `misystem/set_language` | `language` (CLI default `en`) | chunk 14 (the API table in `init.js` also names `xqsystem/set_language`; the home page posts to `misystem/`) |
| (read) | `GET xqnetwork/check_wan_type` | reply `wanType` (1 PPPoE, 2 DHCP, 99 no cable), `support160Mhz` (1 or missing: supported; 0: not); a failed read is a warning (bw160 "1") | chunk 2, `DbKA.getWanType` (the /guide page every mode passes) |
| no VLAN | `misystem/set_ps_service` (router mode) | `service` (wantag), `interface` (wan), `vid` (0), `opt` (clean), `priority` (0), `profile` (0): the WAN-type page's `nextStep` with no VLAN chosen; a non-zero code keeps the page there, so `init` stops | chunk 7, module `kDQt` |
| WAN, DHCP | `xqnetwork/set_wan_new` | `wanType` (dhcp), `autoset` (0) | chunk 3, module `r9pp` |
| WAN, static | `xqnetwork/set_wan_new` | `wanType` (static), `staticIp`, `staticMask`, `staticGateway`, `dns1`, `dns2` | chunk 4, module `Nc/T` |
| WAN, PPPoE | `xqnetwork/set_wan_new` | `wanType` (pppoe), `pppoeName`, `pppoePwd` | chunk 2, module `DbKA` |
| PPPoE wait | `misystem/pppoe_status` (poll every 1 s, up to 60 s) | reply `status`: 0, 1, 4 = still dialling, 2 = connected, 3 = error with `errcode` (691 bad account or password, 678 no answer or already logged in) | chunk 2, `DbKA` |
| upgrade | `misystem/vas_switch` | `info` (`auto_upgrade=0` or `auto_upgrade=1`); the wizard ignores the answer, so a refusal or no answer is a warning | `init.js` |
| final | `misystem/set_router_normal` (router mode; its API table also names it `setDHCP`), or `misystem/set_router_lanap_init` (wired access point: same fields plus `initialize=1`) | see below | `init.js` |
| (read) | `GET xqsystem/init_info` | until `inited` is 1, up to 90 s plus the final reply's `cac_time` (default 69, as the wizard), at the final reply's LAN `ip` when that differs from the address used (the unit moves its LAN when its WAN is in the same subnet); any HTTP status but 200, a reply that is not JSON or not code 0, no answer and `inited` 0 mean "not yet"; another `routerId` or hardware stops it | the CLI's check |

A non-zero `code` from a WAN call stops `init` before the final call, so the unit stays in factory state.
`misystem/set_router_wifiap_init` with `xqnetwork/set_wifi_ap` (wireless relay) is named in `init.js`, but its form is not
there. Read-only calls the wizard also makes: `wan_link`, `pppoe_catch`, `get_config_result`, `check_ip_conflict`,
`wifi_list`, `get_netmode`, `get_is_ap`, `misystem/router_info`, `misystem/feature_info`, `misystem/get_ps_service`.

The final call's form: `locale`, `name`, `encryption` (`mixed-psk`), `txpwr` (1), `update` (true/false, the page's
checkbox), `bw160` ("1" unless `check_wan_type` reported `support160Mhz` 0, then 0: the Wi-Fi page's checkbox is on
by default and `"no_support"` turns it off; `--no-bw160` sends 0), `bsd` (1: one merged name: `ssid`, `password`; 0:
`ssid`, `password`, `ssid5g`, `password5g`), `nonce` (`0__<time>_<rand>`: empty device field, see below), `oldPwd` (the login hash of the factory
password `admin`), `newPwd` / `newPwd256` (AES-128-CBC/PKCS7 of hex(SHA1 / SHA256(new + key)), AES key = the first 32
hex characters of the same hash of (`admin` + key)), `routerPwd` (the new admin password in clear). The reply is
`code 0` with the LAN `ip` and `cac_time`. The fake router in `tests/` accepts exactly these fields. A non-zero code
with the unit still at `inited` 0 (one `init_info` read right after) means nothing changed: `init` records
`final-refused` and says so; with `inited` 1 (or no answer) it may have been taken, and the advice is not to run `init`
again.

- **Key and IV.** The wizard hashes and encrypts with its own constants (`init.js` `Encrypt`: key
  `a2ffa5c9be07488bbb04a3a47d3c5f6a`, IV `64175472480004614961023454661220`), not with the login page's. The live
  2.0.83 login page carries exactly these values. A factory unit has no login page: seen live on RN06 2.0.61,
  `/cgi-bin/luci/web` serves the wizard's own page (`<title>Mi Router</title>`, `<div id=app>`, scripts
  `/static/js/manifest.<hash>.js`, `vendor.<hash>.js`, `init.<hash>.js`; no `key`, `iv` or `deviceId`). On a unit that
  reports `inited` 0, `init` reads key and IV from the `init.<hash>.js` that page loads (`Encrypt:{key:"...",iv:"..."}`,
  fetched as data, size-capped, never run; `/init.html` when `/cgi-bin/luci/web` names no such script), and the hash
  from `init_info` `newEncryptMode` (1: SHA-256, else SHA-1, as `Encrypt.oldPwd` reads it). It refuses, before anything
  is sent, when either differs from the constants above; the plan names the file they came from, so `--dry-run` is the
  pre-flight. A set-up unit's values come from its login page.
- **Nonce.** The router takes a nonce only when its time field is later than the last one it saw from that device;
  the final call's nonce is made only once the clock is past the login nonce's second. The wizard's nonce has an
  **empty** device field, `0__<time>_<random>`: `Encrypt.nonceCreat` calls `this.getCookie("mac")`, but
  `Encrypt.getCookie` takes no parameter and reads `localStorage.getItem(name)`, where the free `name` is
  `window.name` (no enclosing binding; no chunk assigns `window.name`): `""` in a normal tab, so the lookup returns
  null and the field is `""`. (Before 0.4.2 these notes said the router's MAC.) The CLI sends that form for the
  factory login and the final call only; a normal login keeps the login page's `deviceId`. Chunk 22 (the new-password
  page) computes the final call's nonce and hashes there and keeps them in `localStorage` for 30 minutes; `setWifi`
  reuses them. The CLI makes them when the final call is sent, after the login's second.
- **Inputs** (the wizard's validators): the admin password 10-63 characters, at least 3 of lower case, upper case,
  digits, symbols (`routerpwdVlaueCheck`; symbols are U+0020-002F, 003A-0040, 005B-0060, 007B-007E), whitespace
  removed: the new-password page, chunk 22, shown when `misystem/feature_info` reports `newRouterPwd` 1. The Wi-Fi
  page's own admin field (chunk 4) takes 8-63 ASCII. The CLI applies the stricter rule (10-63 printable ASCII, no
  spaces, 3 classes). The Wi-Fi password: 8-63 ASCII (`wifipassword`: `/^[\u0000-\u007F]+$/`), not only spaces; when
  `init_info` `wifi_complexPwd` is 1, also more than 9 characters, 3 classes and no whitespace (chunk 4, `checkPwd`).
  The wizard reads `wifi_complexPwd` (chunk 14, `setNewEncryptMode`), but RN06 2.0.61 reports `complexPwd` (1) and no
  `wifi_complexPwd`, so its browser wizard would not apply the rule; the CLI applies it when either key is 1.
  The CLI refuses whitespace in every case. A Wi-Fi name: required, one line, not only spaces, and at most 28 by
  `checklength` (UTF-16 length plus the UTF-8 continuation bytes).
- **One factory login per unit.** `init` records the factory login in
  `~/.local/state/xiaomi-router/init-started/<routerId>.json` (directory 700, file 600, created with `O_EXCL`; named by
  the hardware when the unit reports no routerId) before sending it, and again before the final call; it is found by
  the unit's `routerId` (else hardware) whatever address or `XIAOMI_ROUTER_CONFIG_DIR` a later run uses, and 0.4.1's
  records in `<config>/init-started/` are read too. The record goes once `inited` is 1. A unit with a record is
  refused. Stopped before the final call: `--resume` goes on with that run's wizard token (`<routerId>.token`, 600,
  removed once the final call answered or `inited` is 1) from the step that failed, without a factory login, and
  stops when the unit refuses the token; `--init-was-interrupted` (owner-approved) sends one more factory login. After
  a `final-refused` record only `--init-was-interrupted` (or a factory reset); after `final`, neither. `init` holds an
  flock on `init-started/init.lock` for the whole run.
- **`init_info` of a factory RN06 2.0.61** (seen live, no login): `bound`, `child_router`, `code`, `complexPwd`,
  `connect`, `country_reset`, `countrycode`, `displayName`, `features`, `hardware`, `id`, `imei`, `inited`, `ipv6`,
  `isRedmi`, `isSupportMesh`, `language`, `maccel`, `miioDid`, `miioVer`, `model`, `moduleVersion`, `modules`,
  `newEncryptMode`, `romversion`, `routerId` (36 characters), `routername`, `secAcc`, `server`, `showPrivacy`,
  `support160M`, `vpn_init`, `wifi_ap`. `support160M` is not read by the wizard: `bw160` follows
  `xqnetwork/check_wan_type`'s `support160Mhz` (chunks 0 and 2 set the `support160Mhz` cookie from it), and so does the
  CLI.
- A factory unit redirects requests whose `Host` is not `router.miwifi.com` to `http://router.miwifi.com/init.html`.
- **A set-up RN06 2.0.61 behind a port forward** (seen live, after `init`): its nginx answers only when the `Host`
  header is its LAN address. Through a loopback forward the client sends `Host: 127.0.0.1:PORT` and gets HTTP 502;
  `Host: router.miwifi.com` gets HTTP 400. `--via` / `--proxy-command` connect to the real LAN address, so the
  `Host` header is right (and `lan set` opens a tunnel to the new address); with a loopback `--router`, pass
  `--host-header <LAN address>`. A 400 / 502 at a loopback address without `--host-header` (or with the automatic
  `router.miwifi.com`) names that flag, with the LAN address only when the CLI learned it: `init`'s final reply `ip`,
  or the address `lan set` sent through that forward, or a `--host-header` that worked there (`routers/<host>.lan`,
  with where it came from, the unit's routerId, whether it was answered and verified; text only, never used for
  credentials). After `lan set`, and after `init`'s final reply moved the LAN, the check at the new address sends the
  new IP as the `Host` header when one was given, and none otherwise.

The chunk files are `/static/js/<chunk>.<hash>.js`; the hashes are in `/static/js/manifest.<hash>.js` (named in
`/init.html`). `endpoints --init --fetch DIR` saves all of them (never run) so `--grep` can search them. `/l2tp` and
`/pptp` are in chunk 0; not used by the CLI. Other names seen there: `getIPconflict` = `misystem/check_ip_conflict`,
`setVlan` = `misystem/set_ps_service`.

**UNVERIFIED (public sources, plausible names; treat every one as a guess until `endpoints --grep` on the router's own
page JS confirms it; the CLI prints this warning in the plan):**

| Endpoint | Used by | Parameters |
|---|---|---|
| `xqnetwork/set_all_wifi` | `init router`, `wired-ap` | `ssid1`, `pwd1`, `encryption1`, `ssid2`, `pwd2`, `encryption2`, `bsd` |
| `xqsystem/set_name_password` | `init` | `newPwd` (the login hash of the new password with the login page key and a fresh `nonce`), `nonce` |
| `xqsystem/set_timezone` | `init router --timezone` | `timezone`, `timezoneIndex` |
| `xqnetwork/set_lan_ap` | `init wired-ap` | `lanIpType`, `lanIp`, `lanMask` |
| `xqnetwork/set_wifi_ap` | `init wireless-relay` | `ssid`, `encryption`, `pwd` |

**From the router's own settings pages (read on a live RN06, firmware 2.0.83). `lan set` (`set_lan_ip`, with
`set_lan_dhcp` for `--dhcp-*`) verified live (2026-12-15); `wan static` (`set_wan`) not yet run by this CLI:**

| Endpoint | Page | Used by | Request |
|---|---|---|---|
| `xqnetwork/set_wan` | `web/setting/wan`, form `#static` (`$.ajax` POST of `serializeArray`) | `wan static` | `wanType=static`, `staticIp`, `staticMask`, `staticGateway`, `dns1`, `dns2` (the form has no other field) |
| `xqnetwork/lan_dhcp` | `web/setting/lannetset` (read) | `lan`, `lan set --dhcp-*` | reply `info`: `lanIp`[{`ip`,`mask`}], `start` (host number), `limit`, `ignore` ("0" on), `leasetime` ("12h"), `leasetimeNum`, `leasetimeUnit`; `dns1`, `dns2`, `router` only when set; no `end` (end = start + limit - 1); `startip` / `endip` with other masks |
| `xqnetwork/set_lan_dhcp` | same page, DHCP form (`$.getJSON`, so GET) | `lan set --dhcp-*` | with mask 255.255.255.0: `leasetime` (minutes, "720m"), `start`, `end`, `limit`, `ignore`, `dns1`, `dns2`, `router`; other masks send `startip` / `endip` instead of `start` / `end` (not used: the CLI takes a range only with a /24); `ignore=1` alone turns DHCP off |
| `xqnetwork/set_lan_ip` | same page, form `#ipaddr` (`$.getJSON`, GET) | `lan set` | `ip`, `mask`; reply `code`, `ip`; the router then restarts (the page waits for it at the new address) |

Before 0.3.2, `lan set --dhcp-*` sent the range to `xqnetwork/lan_dhcp`, which only reads (the range did not change),
and `lan` showed the range end as null (the router reports `limit`, not `end`). The admin page and the 2.0.61 wizard
both name the static fields `staticIp` / `staticMask` / `staticGateway` / `dns1` / `dns2`; the wizard sends them to
`set_wan_new`, the settings page to `set_wan`.

`lan set` first reads `web/setting/lannetset` with the session and refuses unless the page references
`xqnetwork/set_lan_ip` (and `xqnetwork/set_lan_dhcp` with `--dhcp-*`); it refuses a new subnet that overlaps the WAN
subnet `xqnetwork/pppoe_status` reports. The plan names the unit (`TARGET UNIT`: routerId, hardware, name, firmware;
every write does) and says whether this run can reach the new address afterwards: a loopback `--router` without a
tunnel cannot; with `--via` it reads the jump host's addresses (`ifconfig` / `ip -4 addr` over ssh) and says whether
one is in the new subnet. `set_lan_ip` is sent once with the session it has: any outcome but a code (no answer, the
login page, not JSON) counts as "sent, go and check", never a new login or a second send. Then it waits at the new
address for `init_info`, through any HTTP status, non-JSON or non-zero replies (the router restarts), through a second
tunnel when `--via` / `--proxy-command` reached the old address; it stops at once when another `routerId` or hardware
answers there, and the old session is sent there only once the `routerId` matched. The timeout message names the
jump host's DHCP lease and a temporary alias (docs/RUNBOOK-NEW-UNIT.md). When the read-back there needs a login, the
result is "applied, not checked" (`verified: null`). Once the same `routerId` answers there, the stored password,
session and unit binding move to the new address, and the old single-router `stok` goes (the default router's
`admin.password` and its binding `admin.unit` are copied and stay).

Stored passwords and sessions are bound to the unit (`routers/<host>.unit` with the keys `password`, `keychain` and
`session`; `admin.unit` for `admin.password`): `routerId` and hardware from `init_info`, read once per run before a
stored session or password is used (for a unit that reports no `routerId`, the MAC of `misystem/router_info`). A unit
in factory state (`inited` 0) or with another `routerId` gets none of them, and a typed `login` to a factory unit is
refused before the prompt. An unbound one (from before 0.4.1) is refused when another binding of the address names
another unit; at `192.168.31.1` it is refused altogether until an explicit `login` binds it (the error prints the
command); elsewhere it is used and bound once a request with it succeeded. `init --save-password` binds the new
password to the unit's routerId before the final call. `--expect-router-id ID` refuses any command, before any login
or change, when the unit answering reports another routerId. With `XIAOMI_ROUTER_CONFIG_DIR` set, keychain items are
not read, written or removed.

`init` logs in with the wizard's own login (factory password, one try, never retried) and never loads a stored session
or password for the address. `--force-reinit` is refused since 0.4.1: the final call encrypts the new admin password
with `admin` as the old one, which is wrong on a set-up router. The init pages are fetched without a session with `endpoints --init` (page names `init/hello`,
`init/guide`, `init/wan`, `init/wifi`, `init/password` are guesses). `mode` names for the topology `mode` field
(0 router, 1 wireless relay, 2 wired access point, 3/4 mesh node) are published values, only 0 is verified.
Reading `lan_info` / `lan_dhcp` tolerates a few reply shapes (`info`, `lan`, `dhcp` wrappers; DHCP range as host numbers
or addresses).

## 0.5.0 endpoints

Tested against a Xiaomi Router BE3600 (RN06) with firmware 2.0.83 (the wizard calls: 2.0.61), from macOS and Linux;
other models and firmware are untested.

Status in this section: **read live** (called on the RN06, firmware 2.0.83); **from the 2.0.83 page, not yet run**
(the request is in the saved code of the router's own page, the CLI has not sent it to a unit); **partly inferred**
(some of the request is outside the saved page code: what is inferred is named). The page code was read with
`endpoints PAGE --json --grep ... --context 15`: a window of lines around each match, so a request built further away
is not in it. Replies of everything here go through `Router._json`; reads show allowlisted fields, or the whole reply
through `admin.mask_secrets` (`api`, `diag export`, `firmware`).

**The WAN port role** (`wan port`, `init --wan-port`; live on RN06 2.0.61, 2026-12-15): `POST misystem/set_ps_service`
`service=wan&mode=1&wan_port=4` answered code 0; about 10 s later `get_ps_service` read back mode 1, `wan_port` 4,
`wan_label` `4(2.5G)`, and `get_ps_map` showed port 4 as `WAN` (the page: "Set successfully, restarting": the router
restarts its network). The call is the router's own `web/setting/wan` (`setLag`); mode 1 needs `wan_port` (the page
sends the selected port numbers joined by spaces). Mode 2 (auto-sensing) and 3 (all LAN) are sent as the same call
without `wan_port`: partly inferred, not yet run. In `init` the call goes with the wizard token before the WAN step: not
yet run that way. **On a line with no DHCP or PPPoE server (a static-IP ISP line), auto-sensing never picks a WAN port:**
the uplink stays in the LAN bridge, and the router's own DHCP server then answers on the ISP's segment. `init --wan
static` on such a line needs `--wan-port N` (the plan says so when it is missing). After the call the CLI waits 10 s
before its first read (the restart starts after the reply; a read right away can still see the old state), then
polls; in `init` it skips the call when `get_ps_service` already reports the port, and records it as sent at once so
`--resume` only waits.

**Reads**

| Endpoint | Used by | Request | Reply fields used | Status |
|---|---|---|---|---|
| `xqnetwork/get_wan_status` | `wan`, `status` health, `units`, `ports`, `diag` | GET | `ipv4`{`proto`, `status` (2), `wanSpeed` ("1000", Mbit/s), `gw`, `ip`{`address`,`mask`}, `dns`[]}, `ipv6`{} | **read live** |
| `xqnetwork/wan_link` | `wan` (`port:`), `ports`, `topology`, `status` health, `units` | GET | `link` (1: the WAN port has link) | **verified live** (RN06 2.0.83 and 2.0.61). The physical link: `get_wan_status` / `pppoe_status` `status` 0 only means no address yet, not no link |
| `misystem/get_ps_service` | `wan port`, `ports`, `init --wan-port` (the wait) | GET `service=wan` (also `lag`, `iptv`, `game`); without `service` it answers code 1523 | `wan`{`mode` (1 fixed WAN port, 2 WAN/LAN auto-sensing, 3 all ports LAN), `wan_port` (-1: none chosen), `wan_label` ("-1" or the port's label, e.g. `4(2.5G)`)} | **verified live** (RN06 2.0.61) |
| `misystem/get_ps_map` | `wan port`, `ports`, `init --wan-port` (checks N) | GET, no parameters | `ports`[{`port` (a string), `index`, `label`, `speed` (`1G`, `2.5G`), `service` (`LAN` / `WAN`)}] | **verified live** (RN06 2.0.61) |
| `misystem/newstatus` | `api`, `diag` only | GET | `hardware`{`mac` (the WAN MAC), `sn`}, `2g` / `5g` objects with the Wi-Fi password **in clear** (`passwd`) | **read live**. Never printed raw: `api` and `diag` mask `passwd`, `sn` and every other secret key |
| `misystem/devicelist` | `devices`, `mesh --clients`, `block` | GET `mlo=1` | as above; `parent` '' for every client of the main router (its own Wi-Fi radios and wired ones); `authority`{`wan`} for `block` | **read live** (`parent`); `authority.wan` from public sources, unverified |
| `xqsystem/check_rom_update` | `firmware check`, `diag` | GET, no parameters (`$.getJSON(requestURL, {})`) | `needUpdate` (1 / 0), `version`, `size`; the rest shown masked | from the 2.0.83 page (web/setting/upgrade, `upgrade:check`), not yet run. The templates show `romVersion`, `newRomVersion`, `size`; the reply handling past `if (rsp.code == 0)` is outside the saved window, so the field names are partly inferred |
| `misystem/led` | `led status`, read-back of `led on/off` | GET, no parameters | `status` (1 on, 0 off) | partly inferred: the page lists `misystem/led` (the indicator), `allled`, `effect_light`, `ethled` as switch URLs; the state read is outside the saved window |
| `misystem/qos_info` | `qos status`, `diag` | `$.getJSON` (GET), no parameters | `status`{`on`, `mode`}, `band`{`upload`,`download`}, `list`[] (counted) | from the 2.0.83 page (prosetting/qos, `qosStatus`), not yet run. The page calls `qos_mode mode=3` by itself when `status.mode < 3` and QoS is on; the CLI does not |
| `misystem/status` | `bandwidth` | GET | `wan`{`downspeed`, `upspeed`} (bytes/s now), `maxdownloadspeed` / `maxuploadspeed` when present | from public sources (as `status`) |
| `misystem/c_download/<file>` | `config backup` | GET; raw bytes, not JSON (`Router.download`) | the file | **verified live** with `config backup` on an RN06 (2026-12-15); from the 2.0.83 page (`window.location.href = downloadURL + "/" + rsp.file`), not yet run. The file name must be a plain name (letters, digits, `._-`) |

**Writes and actions**

| Endpoint | Used by | Request | Read back | Status |
|---|---|---|---|---|
| `xqsystem/set_mac_filter` | `block MAC`, `unblock MAC` | GET (`$.ajax` type GET) `mac=MAC` and `wan=0` (block) / `wan=1` (allow) | devicelist `authority.wan` of that MAC; every other device's unchanged | partly inferred (web/home, `devices:kick_out` / `devices:add_back`): the page sends `requestData[data.type] = 0 / 1`; `data.type` comes from the device row, outside the saved window; taken to be `wan` (internet access) |
| `xqnetwork/set_all_wifi` | `wifi set` | POST (`$.ajax` type POST, timeout 50 s). Band steering on (`bsd` 1): `bsd=1`, `on1`, `ssid1`, `encryption1`, `channel1`, `bandwidth1`, `hidden1`, `txpwr1`, `pwd1` (the band-steering switch's own request). Off: `bsd=0`, the same eight fields for bands 1 (2.4 GHz, `wl1`) and 2 (5 GHz, `wl0`), and 3 (`wl2`) when the router has it, then `user_confirm=0`. Reply `need_confirm` 1 (a DFS channel's CAC wait): the same request again with `user_confirm=1`; `cac_time` | `wifi_detail_all`: `bsd`; per radio `status` (with band steering every radio against band 1's `on1`), and for a radio that is on `ssid`, `hidden`, `password`, `encryption`; a radio turned off that drops out of the list counts as off; the guest network and others unchanged. Retries on no answer and HTTP 5xx while the Wi-Fi restarts | partly inferred (web/setting/wifi, `wifiSubmitHandler`): the saved window shows band 3's fields and `user_confirm`, and the band-steering request; the lines that build bands 1 and 2 (3271-3315) are not in it. The CLI reads the router's own page first and sends nothing unless a `requestData` there has exactly these keys. Values not given are taken from `wifi_detail_all` (top-level `channel` / `bandwidth`: the configured values, 0 = automatic; `channelInfo` only when those are missing). The page passes passwords through `$.pwddecode` (not read): a current password with `& < > " ' % \` is not sent back as reported (`--password-file` instead). Live on RN06 2.0.61 (12-2026): `bsd=0` with `on2=0` in one request split the bands, renamed the 5 GHz network `<name>_5G` and left it on; a second request with only `on2=0` turned it off (verified). So the CLI sends a split with a change as two requests |
| `xqsystem/set_name_password` | `admin-password set` (plan only) | not sent | - | the saved window (web/setting/safe, `#setRouterPwd` submit) ends at the declarations `oldPwd`, `_oldPwd`, `_newPwd`, `newPwd256`, `nonce`: the build and the method are not shown, so the CLI only plans. A wrong `oldPwd` may count as a failed login. Public projects report that four failed logins in a row lock the login for a while |
| `misystem/c_backup` | `config backup` | GET (`$.getJSON`) `keys=K1,K2` (the `data-key` values of the page's checked backup items) | reply `file`; then `c_download/<file>`; the saved file is the check | **verified live** with `config backup` on an RN06 (2026-12-15); from the 2.0.83 page (web/setting/upgrade, `config:backup`), not yet run. The item keys are in the page's `#selectBackupList` template, outside the saved window: the CLI reads them from this router's page at run time and refuses when there are none |
| `misystem/led` | `led on`, `led off` | GET `on=1` / `on=0` | `misystem/led` `status` | partly inferred: the saved window shows `ethled`'s request `{on: 0/1}` and the switch URL list; `led`'s own request and `switchAjax` (method) are outside it |
| `misystem/bandwidth_test` | `bandwidth test` | POST `new=1` (download; timeout 120 s) | the reply: `download`, `bandwidth`, `bandwidth2` as sent | partly inferred (web/home, `getDownloadSpeed`): the request is in the saved code; the function that runs the whole test and the reply fields of a new test are not (`history=1` replies show `download` in KB/s, `bandwidth`, `bandwidth2`, `manual`) |
| `xqnetdetect/netupspeed` | `bandwidth test` | POST, no fields (upload; timeout 120 s) | the reply: `upload`, `bandwidth` as sent | partly inferred (web/home, `getUploadSpeed`), as above |

Seen in the saved pages, not used: `misystem/set_band` (QoS bandwidth, POST `upload`, `download`, `manual`),
`misystem/set_router_name` (GET `name`, `locale`), `xqnetwork/set_wifi` (the per-band form action; the page submits
`set_all_wifi` instead), `xqsystem/set_wifi_split` (POST `wifi_split`), `xqsystem/set_country_code`,
`xqnetwork/set_wifi_macfilter` (`model`, `enable`), `xqnetwork/wifi_macfilter_info`, `misystem/web_access_opt` /
`web_access_info`, `misystem/qos_switch` (GET `on`), `misystem/qos_mode` (GET `mode`), `misystem/qos_limits` (POST
`data` = JSON `[{mac, maxup, maxdown}]`), `misystem/allled`, `misystem/effect_light` (`func` on / off),
`misystem/ethled` (`on`), `misystem/sys_log` + `c_download` (logs), `xqsystem/upload_log`, `misystem/c_restore`
(`keys`), `misystem/sys_time` / `set_sys_time`, `xqsystem/get_location`.

**`api`: an allowlist.** This firmware also writes through GET requests whose names have no write verb
(`misystem/led on=0`, `misystem/qos_mode mode=3`, `xqsystem/usbmode`, `misystem/web_access_opt`; `set_lan_ip` and
`set_lan_dhcp` are GETs too), so a verb denylist alone is not safe. `api` sends only these known reads, each with only
the parameters listed (`admin.API_READS`):

- read by the CLI: `xqsystem/init_info`, `misystem/topo_graph`, `misystem/status`, `misystem/newstatus`,
  `misystem/devicelist` (`mlo`), `xqnetwork/pppoe_status`, `xqnetwork/wan_info`, `xqnetwork/get_wan_status`,
  `xqnetwork/wan_link`, `xqnetwork/lan_info`, `xqnetwork/lan_dhcp`, `xqnetwork/wifi_detail_all`, `xqnetwork/wifi_list`,
  `xqnetwork/macbind_info`, `xqsystem/portforward` and `xqnetwork/portforward` (`ftype`), `xqsystem/upnp`,
  `xqsystem/check_rom_update`, `misystem/qos_info`, `xqnetwork/get_addnode_status`, `xqnetwork/check_wan_type`, `misystem/pppoe_status`, `xqsystem/country_code`,
  `misystem/get_ps_service` (`service`), `misystem/get_ps_map`;
- read by the router's own pages (saved 2.0.83 code) or its wizard (init.js 2.0.61): `xqnetwork/wifi_macfilter_info`,
  `misystem/web_access_info`, `xqsystem/get_location`, `misystem/sys_time`, `misystem/router_name`,
  `misystem/router_info`, `misystem/feature_info`.

Anything else is refused unless `--i-know-this-is-read-only` is given (CLI only; the MCP tool `api_get` has no
override), and then only without `KEY=VALUE` and never when the method name contains any of `set_`, `add_`, `del`,
`delete`, `remove`, `reboot`, `reset`, `shutdown`, `upgrade`, `upload`, `restore`, `flash`, `apply`, `start`, `stop`,
`switch`, `bind`, `unbind`, `edit`, `manually_add`, `c_backup`, `c_download`, `_test`, `active`, `request`, `login`,
`logout`, `_opt`, `r_ip_conflict`, `reload`, `save`, `speed`, `sys_log`, `qos_mode`, `qos_limits`, `effect_light`, or
ends in `_up`, `_down`, `_on`, `_off` (`login` because a login attempt counts towards the lockout).
`misystem/led` (its state read without parameters is inferred, and with `on` it sets the LED: `led status` uses it,
`api` does not), `xqnetwork/scan_mesh_node` (starts a scan) and the wizard's `pppoe_catch` are left out on purpose;
`get_languages` was not seen in any code read, so it is not listed.

**Masking (`api`, `diag export`, `firmware`).** Recursively, the value of every key matching `pass`, `pwd`, `psk`,
`key`, `token`, `secret`, `serial`, `imei`, `username` or exactly `sn` becomes `***` (an empty value stays empty: it
says "not set"); an `id` in serial-number form (`NNNNN/XXXX`, init_info) too; in every string, `stok=...` and hex
runs of 32 or more characters (`commands.mask`); control characters become `?`.

## Identifying the network (`where`, `oui`, `listen`, `scan`, `modem`)

Not Xiaomi endpoints: what the CLI reads from the host and the network, for any router or ISP.

- **Gateway kind** (`where`): Xiaomi when the gateway answers MiWiFi `init_info`; otherwise from the MAC vendor and the
  address. Carrier-router vendors (Ericsson / Redback, Juniper, Nokia / Alcatel-Lucent), or Cisco / Huawei / ZTE or an
  unknown vendor at an address outside 10/8, 172.16/12, 192.168/16 (169.254/16, 127/8), are an ISP-side router: the
  host is on the ISP's segment, so the line is bridged and a modem is a layer-2 device that ARP cannot see. Example:
  OUI 00:30:88 is Ericsson (ex-Redback, broadband remote access servers), a typical ISP-side gateway vendor.
- **`where --probe`**: `GET /` on port 80 (`Server`, `<title>`; redirects followed at most twice, only over plain HTTP
  to the same address; HTTPS or another host is reported), a unicast `M-SEARCH * HTTP/1.1` (`ST: upnp:rootdevice`,
  `MX: 1`) to UDP 1900 of the gateway, and its `LOCATION` description only when that URL is plain HTTP on the
  gateway's address (`friendlyName`, `manufacturer`, `modelName`, `modelNumber`, `modelDescription` by regex; 64 KiB).
- **OUI**: `https://standards-oui.ieee.org/oui/oui.csv` (MA-L, 6 hex digits), `oui28/mam.csv` (MA-M, 7),
  `oui36/oui36.csv` (MA-S, 9); CSV header `Registry,Assignment,Organization Name,Organization Address`. Cache
  `cache/oui.tsv`: `PREFIX<TAB>name` per line. MA-M / MA-S blocks sit inside MA-L assignments of the IEEE
  Registration Authority, so the longest prefix names the real owner.
- **`listen`**: `tcpdump -nn -e -l -v -i IF` (tcpdump 4.99 text, as in `tests/fixtures/tcpdump-v.txt`). A frame is a
  header line (`[time] SRC > DST, ethertype NAME (0xNNNN), length N: ...`, or `802.3, length N: LLC, ...`) plus the
  indented lines after it. Parsed: LLDP TLVs (`Chassis ID TLV` / `Port ID TLV` `Subtype ...: value`, `System Name
  TLV`, `Port Description TLV`), CDP (`Device-ID`, `Port-ID`, `Platform`), STP (`bridge-id`, `root-id`,
  `root-pathcost`), `BOOTP/DHCP, Request` (`DHCP-Message`, `Hostname`, `Vendor-Class`), `PPPoE PADI/PADO/...` with
  `AC-Name`, ARP (`Announcement`, `who-has X tell X`), UDP 1900 to 239.255.255.250 (SSDP), UDP 5353 (mDNS, PTR names),
  `vlan N`, `router advertisement`, `Unnumbered, xid`, `ethertype Unknown (0xNNNN)` (counted, with frames per second).
  What it typically shows on an ISP-side segment: DHCP requests from an unconfigured router's WAN port, a few frames
  per second of an unknown ethertype (such as 0xfffa) from one MAC (a switch / modem keepalive), ARP and 802.3 XID
  from a client of a factory unit's open setup Wi-Fi bridged onto the WAN segment.
- **`scan`**: one DNS query (id 0, PTR for `_services._dns-sd._udp.local` and common service types) from an ephemeral
  port to 224.0.0.251:5353 (TTL 1): responders answer a query from a port other than 5353 by unicast ("legacy
  unicast", RFC 6762 6.7); a second query for the types learned. PTR, SRV, TXT (`fn`, `md`, `model`, `ty`, `usb_MFG`,
  `manufacturer` ...), A records are read; compression loops end the parse. One `M-SEARCH` (`ST: ssdp:all`, `MX: 2`)
  to 239.255.255.250:1900; up to 10 descriptions, each only from the responder's own address.
- **`modem`**: 192.168.100.1 (cable / DSL modems), 192.168.1.1, 192.168.0.1, 10.0.0.138, 192.168.1.254. The route is
  read first (`route -n get IP` / `ip -4 route get IP`): a direct route gets 2 s, one through the default gateway
  0.6 s. Only the title and `Server` are read.
- **RN06 WAN MAC guess** (`units`, `nearby`): on the two RN06 units checked, the WAN MAC was 44:F7:70:70 followed by the 4 hex
  digits that end the unit's default / setup Wi-Fi name (`Xiaomi_XXXX`, `<hardware>_minet_xxxx`). Two data points:
  `wan_mac_guess` is labelled a guess.
