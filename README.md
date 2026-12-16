# xiaomi-router-cli

**Run your Xiaomi router from the terminal, or hand it to your AI agent: status, mesh, devices, Wi-Fi, port forwarding, DHCP reservations, UPnP and more, with every change planned, confirmed and read back; and identify any network around you (gateway kind, MAC vendors, LAN responders, layer-2 survey).**

[English](README.md) · [繁體中文](README.zh-TW.md) · [简体中文](README.zh-CN.md)

[![Releases](https://img.shields.io/badge/releases-GitLab-fc6d26)](https://gitlab.com/aa22396584/xiaomi-router-cli/-/releases) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Canonical repository, releases and issues: https://gitlab.com/aa22396584/xiaomi-router-cli

![xiaomi-router: status, WAN port, ports, a port range forward planned and applied, where (simulated router)](docs/assets/demo.gif)

`xiaomi-router` is a zero-dependency Python CLI (standard library only, Python 3.8+) and stdio MCP server for Xiaomi
routers that use the MiWiFi / LuCI web API. Built for and checked on a Xiaomi Router BE3600 (hardware RN06, firmware
2.0.83) with mesh satellites; other MiWiFi firmware uses the same API family, with differences noted in
[docs/API-NOTES.md](docs/API-NOTES.md).

Not affiliated with Xiaomi. "Xiaomi" and "MiWiFi" are trademarks of Xiaomi Inc. The demo media on this page show a
simulated router with invented data.

- [Hand it to your agent](#hand-it-to-your-agent)
- [Install](#install)
- [Quick start](#quick-start)
- [Login and credentials](#login-and-credentials)
- [Commands](#commands)
- [Writes: plan, confirm, verify](#writes-plan-confirm-verify)
- [More router settings](#more-router-settings)
- [Identify the network](#identify-the-network)
- [Options, environment, files](#options-environment-files)
- [Exit codes](#exit-codes)
- [MCP server](#mcp-server)
- [Safety](#safety)
- [Agent skills](#agent-skills)
- [Tests](#tests)

## Hand it to your agent

Paste this into Claude Code, Codex, Cursor, Gemini CLI or any tool-using agent, on a machine on the router's LAN:

```text
Use ~/xiaomi-router-cli (bin/xiaomi-router) to forward ports 40000-40010 to my VM host at 192.168.31.60. Show me the plan first and ask before applying.
```

![One prompt to an AI agent: it reads the router, shows the plan, asks, applies, verifies (simulation: scripted terminal, simulated router)](docs/assets/agent-demo.gif)

The recording is a **simulation**: a scripted terminal (not a live model) running the real CLI against a fake router
with invented data. The zh-TW version is [`docs/assets/agent-demo.zh-TW.gif`](docs/assets/agent-demo.zh-TW.gif).

The agent reads (`portfwd list`, `devices`), runs the write with `--dry-run`, shows you the plan and the 20 s firewall
restart, waits for your yes, applies with `--yes` and reports `verified`. Skills that teach an agent this routine are in
[`skills/`](skills/) ([install](#agent-skills)).

## Install

From a checkout (nothing to install):

```sh
git clone https://gitlab.com/aa22396584/xiaomi-router-cli.git ~/xiaomi-router-cli
~/xiaomi-router-cli/bin/xiaomi-router status       # bin/xr is a short alias
```

Or `pip install ~/xiaomi-router-cli` for the `xiaomi-router` and `xr` console scripts.

Run it on a machine on the router's LAN. The router's web API is LAN-only.

## Quick start

```sh
xiaomi-router status                 # model, firmware, mesh size (no login)
xiaomi-router mesh                   # main router and satellites (no login)
xiaomi-router login                  # once; see below
xiaomi-router devices                # who is on the network
xiaomi-router wifi                   # SSIDs, bands, channels (passwords are never shown)
xiaomi-router portfwd                # port forwarding rules
xiaomi-router portfwd add nas-https 8443 192.168.31.20 --to 443 --dry-run
xiaomi-router --json dhcp list       # any command: --json for machine-readable output
```

The router address defaults to `http://192.168.31.1` (Xiaomi's factory default); use `--router URL` or
`XIAOMI_ROUTER_URL` for another router or a mesh satellite. A satellite's `status` and `mesh` describe that node only.

## Login and credentials

The router's login is a nonce scheme: the password is never sent, only
`sha256(nonce + sha256(password + key))` (or sha1 on older firmware, chosen by `newEncryptMode` in
`xqsystem/init_info`), with `key` and `deviceId` read from the login page. A successful login returns a session
token (`stok`), kept in `~/.config/xiaomi-router/stok` (directory 700, file 600). The password itself is never printed
or logged, and its length is never shown.

Xiaomi routers lock the admin login after repeated failures, so:

- One login request per run, never retried automatically. A refused login exits 4 and says so.
- `login` takes the password from the first source that has one:
  1. `~/.config/xiaomi-router/admin.password`, a mode-600 file with no trailing newline. Write it from a password
     manager, or by hand as a 600 file. A file readable by other users is refused.
  2. The macOS login keychain, item service `xiaomi-router`, account = router host (e.g. `192.168.31.1`).
     `login --save-to-keychain` asks once, logs in, and stores the password only after the login succeeds. It
     hands the password to `/usr/bin/security` on stdin, never on the command line. Over SSH, where the login keychain
     answers -25308, the same `security` call runs once as a one-shot LaunchAgent in the GUI session.
     `login --forget` deletes the item. There is no keychain on other systems. With `XIAOMI_ROUTER_CONFIG_DIR` set,
     keychain items are not used at all (they belong to the user, not to that config dir).
  3. A typed password (`getpass`), only in a terminal. `--no-input` or no terminal exits 3 before anything is sent.
- Automatic login: when a command needs a session and there is none, or the router answers code 401 (session
  expired), it logs in once with the stored password (1 or 2) and repeats the request once.
- A refused stored password is recorded in `~/.config/xiaomi-router/login-refused.json`, keyed by source (file or
  keychain) and a SHA-256 fingerprint of the password (the password is never stored), independent of the router
  address. That password is then not tried again, automatically or by plain `login` (which exits 4 without
  prompting), until it changes: rewrite the file, or run `login --save-to-keychain`, which always asks for a typed
  password. A login request that got no reply is recorded the same way (it may have been counted); `login
  --retry-stored` tries the stored password once more. A server error or a reply that is not JSON is not recorded
  (it says nothing about the password), but the run still does not retry. An unreadable `login-refused.json` counts
  as "everything refused" until a person deletes it.
- Login attempts are serialized across processes (a lock file in the config directory): parallel runs make one
  attempt, and the others use the session it saved.
- `credentials status` shows the password file, the keychain item and the session, and whether automatic login is
  on. It never shows the password.
- `stok-from-safari` (macOS) takes the session token from a Safari tab logged in to the router, then checks it.
- `logout` ends the session on the router and deletes the token file.

`status` and `mesh` never log in.

## Commands

| Command | What it does | Login |
|---|---|---|
| `status` | model, firmware, country, login hash, mesh size; with a saved session also uptime, CPU, memory, devices online and a one-line `health:` summary (firmware, uptime, WAN up/down, mesh nodes wired/wireless, devices, port forwards, UPnP). Run it first | no |
| `mesh [--clients]` | mesh nodes: name, IP, model, role, link (wired/wireless), clients. `--clients` (login) lists the devices under each node plus node MAC, backhaul and signal; wired devices are listed separately because the router does not report their port | no (`--clients`: yes) |
| `login [--save-to-keychain \| --retry-stored \| --forget]` | see above | - |
| `logout` | end the session, delete the token file | - |
| `stok-from-safari` | take the token from a logged-in Safari tab (macOS) | - |
| `credentials [status]` | where a login would take the password from; automatic login on/off | no |
| `devices [--find TEXT] [--node NAME\|IP]` | name, MAC, IPs, connection (wired / 2.4G / 5G / 6G / guest / mesh ..., as the router's own page maps `type`; `?` when only the old published mapping was available), the mesh node a wireless device is attached to (a Wi-Fi client with an empty `parent` is on the main router's own radios; `-` for wired; `unsure` or `NAME?` when the match is ambiguous), time online; JSON adds the MAC `vendor`. `--find` matches name, IP or MAC (case-insensitive substring); `--node` keeps the devices on that node | yes |
| `wan` | mode in words (PPPoE / DHCP / static), address, ISP-side gateway, DNS, connected or not (`status`: 0 only means no address yet), uptime when the API gives it (`pppoe_status`, falling back to `wan_info`), and the WAN port: cable link and speed (`wan_link`, `get_wan_status` `wanSpeed`); no PPPoE credentials | yes |
| `wifi` | SSID, on/off, band, channel, bandwidth, encryption, hidden; passwords are never shown, only whether one is set | yes |
| `wifi set [--band 2g\|5g\|all] [--ssid NAME] [--password-file F] [--hidden on\|off] [--radio on\|off] [--band-steering on\|off] [--allow-no-wifi] [--from-wifi]` | change the Wi-Fi name, password (from a file, mode 600) or hidden flag, turn one radio on or off (`--radio` with `--band 2g` or `5g`), or split / merge the bands (`--band-steering`), with the settings page's own call; everything not given is sent as the router reports it. **Every Wi-Fi client drops and has to rejoin.** Refused when this host is on that Wi-Fi unless `--from-wifi`. A radio goes off only when no satellite uses a wireless backhaul; every radio off only with `--allow-no-wifi` from a host the router lists as wired. Splitting the bands together with a change goes as two requests (split, then the change: the firmware ignored a radio change in the split request and renamed the 5 GHz network `<name>_5G`). A merge says which networks disappear and which radios come back on. Nothing to change: nothing sent. The read-back checks band steering, each radio's on/off and the other networks. See [More router settings](#more-router-settings). | yes |
| `api ENDPOINT [KEY=VALUE ...] [--i-know-this-is-read-only]` | read-only passthrough: GET one known read endpoint (`api/MODULE/METHOD`) with the session, the reply printed with every secret masked; anything else is refused before anything is sent | yes |
| `diag export FILE` | a masked JSON snapshot of 17 read endpoints for support, into a new file (mode 600) | yes |
| `firmware [check]` | is a firmware update available (`xqsystem/check_rom_update`); never upgrades | yes |
| `audit` / `audit fix [--only ITEMS] [--block MAC]` / `audit --notify-url-file F [--watch SECONDS]` | read-only security check, one PASS / WARN / FAIL / SKIP per item: Wi-Fi chip (a lookup by hardware code), firmware, UPnP, port forwards, Wi-Fi encryption, devices not labelled or reserved, the WAN port role; `fix` turns UPnP off and blocks the devices you name (plan, confirm, verify); `--notify-url-file` posts what is new to a webhook. See [Security check](#security-check-audit) | yes |
| `led [status]` / `led on` / `led off` | the router's LED | yes |
| `block MAC` / `unblock MAC` / `block [list]` | block or allow one device's internet access (it stays on the LAN); refused for this host's own MAC and mesh nodes | yes |
| `admin-password set --new-password-file F` | plans an admin password change; **`--dry-run` only** in this version (the page's request build is not known) | - |
| `config backup FILE [--keys K1,K2]` | save the router's settings backup (the items its own page offers) into a new file (mode 600); the file holds the router's passwords | yes |
| `bandwidth` / `bandwidth test` | WAN traffic now (down / up) / the router's speed test (saturates the line for up to a minute; plan, confirm) | yes |
| `qos [status]` | QoS on/off, mode, band | yes |
| `portfwd [list]` | single-port and port-range rules | yes |
| `portfwd add NAME PORT\|A-B IP [--to PORT] [--proto tcp\|udp\|both] [--no-apply]` | forward a WAN port, or a range `A-B` to the same ports, to an address in the router's LAN (a range: `add_range_redirect`, verified live on RN06 2.0.61) | yes |
| `portfwd rm PORT\|A-B [--proto ...] [--no-apply]` | remove the rule(s) with that external port (a range by its first port, or exactly `A-B`) | yes |
| `portfwd apply` | make saved rules active | yes |
| `dhcp [list]` | DHCP reservations (MAC -> IP) | yes |
| `dhcp add MAC IP\|--auto [--name NAME]` / `dhcp rm MAC` | reserve / release an address (`--auto`: the next free address outside the DHCP pool) | yes |
| `upnp [status]` / `upnp on` / `upnp off` | UPnP state and the mappings LAN devices opened | yes |
| `reboot [--wait SECONDS]` | reboot and wait (default 240 s) until the router went down and answers again | yes |
| `endpoints [PAGE...] [--grep REGEX [--context N] [--chars N]] [--init [--fetch DIR]]` | debug: the `api/...` paths pages of the router's own web UI reference (default: home, prosetting/nat, upnp, dmz, ddns); with `--grep`, the page code around matching lines (`--chars N`: on long minified lines, N characters around each match); `--init --fetch DIR` saves the first-run wizard's page, scripts and chunks of a factory unit into a new directory (never run) for `--grep`. Session tokens (`stok=...`), long hex keys and quoted values under keys naming pass, pwd, psk, token, secret or key (the Wi-Fi page embeds passwords) are always masked | yes |
| `track IP\|MAC\|NAME... [--for SECONDS] [--every SECONDS]` | how often up to 8 devices start a new connection (a reconnect, or a roam to another node or band: the router restarts its connection timer on both): reads the device list every `--every` s (default 10) for `--for` s (default 600), prints each event to stderr as it happens, then per device the new connections, the gaps and whether they keep a fixed period (a timer, not signal). The node and band the list shows flip between reads even for a client that stays put, so they are counted, not reported. Track a second client on the same node as a control; a name matching two devices exits 2, nothing seen exits 1; Ctrl-C stops early and still reports | yes |
| `watch IP\|MAC\|NAME [--gone] [--wait SECONDS] [--interval SECONDS]` | wait until a device appears (or with `--gone` disappears) in the device list; prints when; exit 0, or 1 on timeout (default 300 s, poll every 10 s). One session for every poll, one login at most. (`--timeout` stays the per-request limit) | yes |
| `lan [show]` / `lan set IP/PREFIX [--dhcp-start N --dhcp-end M]` | LAN address, subnet, DHCP range / change them (moves the admin address; plan, confirm, new address checked) | yes |
| `wan static IP/MASK GATEWAY DNS [DNS2]` | use a static WAN address (e.g. a fixed public IP); plan warns the session may end | yes |
| `wan port [auto\|fixed N\|all-lan]` | the WAN port role: fixed port, WAN/LAN auto-sensing or all ports LAN, and each port's role (`get_ps_service`, `get_ps_map`) / change it (`set_ps_service`; the router restarts its network; `fixed N` only for a port it lists). Auto-sensing never picks a WAN port on a line without DHCP or PPPoE (a static-IP line): use `fixed N` there | yes |
| `mode` | what this router is: standalone router, mesh main router, relay, access point | no |
| `routers [list]` / `routers add NAME URL [--note T]` / `routers rm NAME` | named routers in `routers.json` (no secrets); `--router NAME` | no |
| `mesh scan` / `mesh add MAC [--locate T] [--wait N]` / `mesh status` | unconfigured nodes nearby, add one from the main router, add-node status | yes |
| `candidates` | unconfigured Xiaomi units nearby (factory state) from `init_info` | no |
| `nearby [--xiaomi] [--open]` | Wi-Fi networks the router hears, flagged xiaomi / factory / open / this-mesh | yes |
| `whois IP\|MAC\|NAME` | one device: connection, node, vendor guess, DHCP reservation, port forwards, host name | yes |
| `ports` | WAN port role and physical link (`get_ps_service`, `get_ps_map`, `wan_link`), each port's role, LAN port link states, wired satellites | yes |
| `topology` | WAN, ports, mesh nodes with clients, unconfigured units nearby, in one view | yes |
| `units [--all]` | every Xiaomi unit in view, one row each: label, role (main / satellite / standalone / factory), LAN MAC (the sticker MAC), WAN MAC, hardware, firmware, country, inited, WAN mode, address and port link / speed (main), backhaul (satellite), unconfigured units nearby with their setup SSID, RSSI and, for an RN06 factory unit, a guessed WAN MAC (`wan_mac_guess`). `--all`: every router in `routers.json`, one row per unit. See [Identify units](#identify-units) | no (MACs and WAN only with a saved session; it never logs in) |
| `where [--iface IF] [--arp] [--probe]` | run on any host: which unit is this host's gateway (MAC, label, hardware, firmware, factory or set up, country), or what it is when it is not a Xiaomi router: another home router, or an ISP-side router (then the ISP line is bridged). `--probe` fingerprints it read-only (web title, Server header, UPnP description); `--arp` lists this host's ARP table with labels and vendors. See [Identify the network](#identify-the-network) | no |
| `oui MAC` / `oui update` | MAC vendor (longest IEEE prefix; locally administered and multicast flagged) / download the IEEE MA-L, MA-M, MA-S registries into a local cache that every vendor lookup uses | - |
| `probe IP [--for SECONDS]` | whether and how long a LAN host drops off: clears and re-asks ARP about once a second (**root**; Windows answers ARP even when it drops ping), prints each drop (2 s or more without an answer, so a client in power save is not counted) and its length, and flags a second MAC answering for the address. Refuses this host's own address, an address behind a gateway and a permanent ARP entry. No router, writes no file; sends only ARP and an empty UDP datagram to port 9. Run it next to `track` to tell a roam (no drop) from a reconnect | - |
| `listen [--iface IF] [--seconds N]` | passive layer-2 survey of this host's segment with `tcpdump` (**root**): per source MAC its vendor, label and what it sent (LLDP, CDP, STP, DHCP requests, PPPoE, ARP, SSDP, mDNS, unknown ethertypes with their rate) | - |
| `scan [--wait S]` | the mDNS and SSDP responders on this host's LAN: name, model, vendor, label (no root) | - |
| `modem [--iface IF]` | try the well-known modem management addresses; print how to reach a bridged modem (temporary address commands, not run) | - |
| `label [list]` / `label MAC NAME` / `label rm MAC` | local names for units and devices by MAC (`labels.json`, this machine only), shown by `devices`, `mesh`, `units`, `where` | - |
| `init status` / `init router\|wired-ap\|wireless-relay\|mesh-node ...` | the first-run wizard from the CLI, see [Quick setup](#quick-setup-from-the-cli) | no (factory) |
| `mcp` | MCP server on stdin/stdout | - |

There is no command for factory reset, shutdown or a firmware upgrade.

## Writes: plan, confirm, verify

Every write (`portfwd add|rm|apply`, `dhcp add|rm`, `upnp on|off`, `reboot`, `wifi set`, `led on|off`, `block`,
`unblock`, `bandwidth test`, `config backup`, and the earlier `lan set`, `wan static`, `mesh add`):

1. reads the current state and refuses conflicts before anything is sent. A port that is already forwarded, a MAC
   or address that is already reserved, or a rule or reservation that does not exist stops the command.
2. prints a plan: the summary and every request it will send.
3. applies it only with `--yes` or a typed `y`. `--dry-run` sends nothing (exit 0). With `--no-input` or no
   terminal, and without `--yes`, it exits 3 (with `--json` the output has the plan).
4. reads the router again, compares the whole table before and after, and reports `verified` (exit 0) or
   `NOT VERIFIED` (exit 1). If a step fails after a request went out, the output says `applied: true`, `verified:
   false` and the error: read the router before trying again.

Port forwarding: `redirect_apply` restarts the router firewall. Connections through the router (SSH, VPN, calls,
downloads) drop for about 20 s, and the plan says so. To change several rules, pass `--no-apply` to each `add` / `rm`,
then run `portfwd apply` once. `rm` only sends a delete for a rule it found, with its port: in the published LuCI
controllers (older firmware), `delete_redirect` with port 0 or no port deletes every rule. After applying, the
read-back waits up to 30 s for the router to answer again.

Port ranges: `portfwd add NAME 40000-40010 192.168.31.50` sends the router page's own `add_range_redirect` (`name`,
`proto`, `fport`, `tport`, `ip`; from firmware 2.0.61's `web/prosetting/nat`, verified live on RN06 2.0.61); the router maps
the range to the same ports, so `--to` is refused. `add` refuses a port or range that overlaps any rule for the same
protocol (`both` overlaps either), an address outside the router's LAN (`xqnetwork/lan_info`; also for a single port),
and port 0. `portfwd rm 40000` removes the range that starts at 40000 (`delete_redirect` with that port); a port inside
a range but not its first is refused, naming the range.
`add` also refuses the router's own address and the LAN's network and broadcast addresses, and refuses outright when
the router lists a rule it cannot read (no port, a range without its end, an unknown protocol), naming it. `rm P`
where P starts both a single rule and a range (under different protocols) asks for `--proto` or `P-B`.

`reboot` cannot be read back like the others. It is verified when the unauthenticated `init_info` stops answering
and then answers again within `--wait` seconds. `--wait 0` does not wait.

## Several routers

Each router has its own session and password file, so one router's session is never sent to another:

| File (in `~/.config/xiaomi-router`) | |
|---|---|
| `routers/<host>.password` | admin password of that router (600). `admin.password` is read for the default router (`http://192.168.31.1`) only |
| `routers/<host>.stok` | that router's session token (600). The default router also keeps the single-line `stok` an earlier prototype reads |
| `routers.json` | `{name: {url, note}}`, no secrets |

```sh
xiaomi-router routers add annex http://192.168.50.1 --note "router for three Macs"
xiaomi-router --router annex status          # a name or a URL
xiaomi-router credentials                    # lists every router it knows
```

The refusal record is per stored password (fingerprint), so a wrong password that was refused on one router is not
sent to another either.

## Identify units

Which box is which, without logging in to each one:

```sh
xiaomi-router units                       # every unit the router shows: main, satellites, factory units nearby
xiaomi-router label 02:00:00:00:00:01 A   # name a unit by its sticker (LAN) MAC
xiaomi-router units --all                 # every router in routers.json, one row per unit
xiaomi-router where                       # on any machine: which unit is my gateway, factory or set up?
xiaomi-router where --arp                 # plus this machine's ARP table, with labels and Xiaomi OUIs
```

- `units` reads the public `init_info` and `topo_graph` (no login): role, hardware, firmware, country, the satellites'
  backhaul (wired or wireless; a band only when the router names one), and the unconfigured units `init_info` lists
  nearby (MAC, setup SSID, hardware, RSSI). With a saved session it adds the LAN MACs (the main router's from
  `xqnetwork/lan_info`, the satellites' from the device list), and for the main router its WAN mode, address and WAN
  MAC. It never logs in by itself.
- The MAC `init_info` reports for an unconfigured unit nearby is **not** its sticker MAC (seen live: another last
  octet). `units` shows it with a trailing `*` and a footnote, and in JSON as `seen_mac` (with `seen_mac_source`), never
  as `lan_mac`; a label on that MAC still matches.
- Name units by their sticker MAC (the LAN MAC printed on the unit; the setup Wi-Fi ends with its last digits), not
  by IP. The WAN MAC is a different address: it is the one the ISP side sees. `units` finds a unit's label on either
  MAC; `devices`, `mesh` and `where` match the MAC they show, so give the WAN MAC the same label to see the unit in
  `where --arp` on the ISP side.
- `where` reads this host's default gateway (`route -n get default` and `arp` on macOS, `ip route` and `ip neigh` on
  Linux) and asks the gateway's public `init_info` (plain HTTP, 3 s). When the gateway is not a Xiaomi router it shows
  the MAC vendor and what kind of router it is ([Identify the network](#identify-the-network)).
- `where --arp` maps which MAC holds which IP, e.g. the public IPs on a shared ISP segment. ARP cannot tell whether a
  unit is plugged straight into the ISP gateway or into a switch behind it: someone has to look at the cables.

## More router settings

Calls read from the router's own settings pages (BE3600 / RN06, firmware 2.0.83; other models and firmware are
untested). Where the saved page code did not show a field, the plan says the call is partly inferred
([docs/API-NOTES.md](docs/API-NOTES.md#050-endpoints)); `--dry-run` first.

```sh
xiaomi-router wifi set --ssid Office_Demo --dry-run              # one name for both bands (band steering on)
xiaomi-router wifi set --band 5g --password-file ~/.wifi5.pw     # a new 5 GHz password from a file (mode 600)
xiaomi-router wifi set --band 2g --hidden on --yes
xiaomi-router block 02:00:00:00:00:31 && xiaomi-router block list && xiaomi-router unblock 02:00:00:00:00:31
xiaomi-router led off
xiaomi-router firmware check
xiaomi-router config backup ~/router-$(date +%F).backup         # holds the router's passwords: keep it private
xiaomi-router bandwidth test --dry-run                           # saturates the internet line when it runs
xiaomi-router api misystem/newstatus                             # any read, secrets masked
xiaomi-router diag export ~/router-diag.json                     # for support: masked, mode 600
```

- `wifi set` sends `xqnetwork/set_all_wifi` as the settings page does (`bsd`, then `on`, `ssid`, `encryption`,
  `channel`, `bandwidth`, `hidden`, `txpwr`, `pwd` per band, `user_confirm`). Before anything is sent it reads this
  router's own Wi-Fi page and refuses unless the page builds the same fields; it keeps every value not given as the
  router reports it (the configured channel, not the live one), refuses to re-send a current password the page would
  decode first, and with band steering on (one network) changes all bands together. When the router asks to confirm a
  DFS channel's wait (`need_confirm`), the request goes again with `user_confirm=1`, as the page does. It refuses when
  the device list shows this host on Wi-Fi, unless `--from-wifi`: the change drops it mid-way.
- `block` sends `xqsystem/set_mac_filter mac=MAC wan=0` (`unblock`: `wan=1`) and reads the device list's
  `authority.wan` back; a device that is offline is applied but not read back.
- `admin-password set` only plans: the page builds `oldPwd`, `newPwd`, `newPwd256` and `nonce` in code that was not
  read, and a wrong `oldPwd` may count as a failed login. Change it on the router's page, then store the new one for
  `login`.
- `api` is read-only by construction: this firmware also changes settings through GET requests whose names say
  nothing (`misystem/led on=0`, `misystem/qos_mode`, `xqnetwork/set_lan_ip`), so it sends only a list of known read
  endpoints (`misystem/led` is not one), each with the parameters it takes (`misystem/devicelist mlo`, `xqsystem/portforward ftype`; the list is
  in [docs/API-NOTES.md](docs/API-NOTES.md#050-endpoints)). Anything else is refused unless you add
  `--i-know-this-is-read-only`, and then only without `KEY=VALUE` and never for a name with a write verb (`set_`,
  `add_`, `del`, `reboot`, `login`, `_test`, ...); the MCP tool has no such override. Values under keys like `pass`,
  `pwd`, `psk`, `key`, `token`, `secret`, `serial`, `imei`, `username`, `sn`, and an `id` in serial-number form,
  become `***`; so do session tokens and long hex strings. `misystem/newstatus` carries the Wi-Fi password in clear:
  never dump raw replies, use `api`.

## Identify the network

For any router and any ISP, from the machine you run it on (macOS or Linux):

```sh
xiaomi-router where --probe          # the gateway: Xiaomi unit, another home router, or an ISP-side router
xiaomi-router oui update             # once: the IEEE registries, so every vendor guess uses the full list
xiaomi-router scan                   # printers, TVs, speakers ... that answer mDNS or SSDP
sudo xiaomi-router listen --seconds 60   # what is talking on this segment (root: tcpdump)
xiaomi-router modem                  # can this host reach a modem's management page?
```

- `where` names the gateway's kind from its MAC vendor and its address. A carrier-router vendor (Ericsson / Redback,
  Juniper, Nokia / Alcatel-Lucent), or Cisco / Huawei / ZTE or an unknown vendor at an address outside the home ranges
  (10/8, 172.16/12, 192.168/16), is an **ISP-side router**: this host is on the ISP's own segment, so the ISP line is
  bridged and the modem, if there is one, is a layer-2 device ARP cannot see. Cisco / Huawei / ZTE at a home address is
  "an ISP-supplied home gateway or an ISP-side router". `--probe` reads `GET /` (status, `Server`, `<title>`; a redirect
  is followed only over HTTP to the same address) and sends one unicast UPnP M-SEARCH, fetching the description only
  from the gateway itself (friendlyName, manufacturer, modelName). No credentials, nothing else.
- `oui update` downloads `oui.csv` (MA-L), `mam.csv` (MA-M) and `oui36.csv` (MA-S) from standards-oui.ieee.org over
  HTTPS (certificate checks, HTTPS-only redirects, 16 MiB per file) into `~/.config/xiaomi-router/cache/oui.tsv`.
  Lookups take the longest prefix (an MA-S block inside an MA-M inside an MA-L); a locally administered MAC (random or
  virtual) has no vendor. Without the cache, a small built-in table is used.
- `listen` runs `tcpdump -nn -e -l -v -i IF` (a fixed argv, no shell; `-v` decodes LLDP, CDP, STP and DHCP options)
  for `--seconds` (default 30) and summarises per source MAC: LLDP chassis / port / system name, CDP device / port /
  platform, STP root bridge, DHCP requests (a router WAN port on DHCP, e.g. an unconfigured unit, or an IoT device;
  hostname and vendor class), PPPoE (PADO / PADS: the ISP's access concentrator, with its AC-Name), ARP announcements,
  SSDP, mDNS names, 802.1Q VLANs, IPv6 router advertisements, 802.3 XID and unknown ethertypes with their rate (a
  vendor keepalive from a switch or modem). Not root: exit 2 with the exact `sudo` command (it passes your config dir
  so labels apply).
- `scan` sends one mDNS query (the service list and common types, then the types it learned) and one SSDP M-SEARCH,
  multicast with TTL 1, and lists each responder with name, model, vendor and label (MAC from the ARP table).
- `modem` tries 192.168.100.1, 192.168.1.1, 192.168.0.1, 10.0.0.138 and 192.168.1.254 (2 s when this host has a direct
  route there, 0.6 s when the request would go through the default gateway) and reads only the page title and
  `Server`. A bridged modem's management address sits on the cable between it and the router: it prints the commands
  to add and remove a temporary address in its subnet on macOS and Linux, for you to run from that segment.
- Label what you find (`label MAC NAME`): `where --arp`, `listen` and `scan` show labels. For an RN06 factory unit,
  `units` shows `wan_mac_guess` (44:F7:70:70 plus the 4 hex digits that end its setup Wi-Fi name: seen on two units, a
  guess); label that MAC to spot the unit on the ISP side.

## Security check (audit)

`audit` reads the router's settings and reports its security posture and exposure, one item per line: PASS, WARN, FAIL
or SKIP, with the evidence and a hint. It changes nothing. Exit code 1 when an item is FAIL. A failed read, or a
reply without the field an item reads, is SKIP, never PASS.

```sh
xiaomi-router audit                  # read-only report
xiaomi-router --json audit           # items[] {id, status, title, hint, evidence}, summary, scope
xiaomi-router audit fix --dry-run    # what `audit fix` would change
xiaomi-router audit fix --block 02:00:00:00:00:31   # UPnP off and block one unknown device: plan, confirm, verify
xiaomi-router audit --notify-url-file ~/.config/xiaomi-router/hook.url --watch 600   # post what is new (URL in a 600 file)
```

| Item | PASS | WARN / FAIL | SKIP |
|---|---|---|---|
| `wifi_chip` | the table lists a non-MediaTek Wi-Fi chip for every unit | WARN: a unit has a MediaTek Wi-Fi chip (see below) | a unit's hardware code is not in the table |
| `firmware` | the main unit says no update is available | WARN: an update is available (install it on the router's page; this tool never upgrades) | the router did not say |
| `upnp` | UPnP is off | WARN: on, with the mappings LAN devices opened | the read failed |
| `port_forwards` | no rules | WARN: each rule that exposes a LAN host | the read failed |
| `wifi_security` | every enabled network is WPA2 or WPA3 | WARN: WPA / WPA2 mixed, WPA only, or TKIP allowed; FAIL: open or WEP | an encryption value it does not know |
| `unknown_devices` | every online device is labelled (`label`) or has a DHCP reservation | WARN: the others, with MAC, vendor, name and node | the read failed |
| `wan` | the WAN port role fits the line | WARN: WAN/LAN auto-sensing on a static-IP line | not a router-mode unit, or the WAN type could not be read |

- **`wifi_chip` is a lookup, not a probe.** It looks up each unit's hardware code (from the public `init_info` and
  `topo_graph`) in a small table with a source for every row: the BE3600 family (RD15, RD16, RN06) is Qualcomm (IPQ5312
  with QCN6402). A code that is not in the table is SKIP, never PASS, and so is the item when the satellites could
  not be read. A MediaTek row is WARN: flaws reported in
  December 2026 in MediaTek's `mt_wifi` driver are fixed only by a firmware update, and Wi-Fi settings (WPS off, WPA3,
  PMF) were reported not to mitigate them. Add rows for other models in `chips.json` in the config directory (same
  fields: `vendor`, `wifi_gen`, `chips`, `source` (an http(s) URL you can open), `retrieved`); a row without them is
  ignored and named in the report.
- **Scope**: posture and exposure only. It does not detect attacks or intrusions, and it does not read WPS (no
  endpoint the CLI reads reports it). Satellites' firmware is listed when the router reports it (a BE3600 on 2.0.83
  does not), and the router answers the update check for the main unit only.
- **`audit fix`** composes writes the CLI already has. It shows every sub-plan (TARGET UNIT and requests) before one
  confirmation; a write that would be refused is refused then, before anything is sent. Each is then sent and read
  back like the command it comes from, stopping at the first that fails or is not verified: `upnp off` when `upnp` is WARN, and `block MAC` for each
  `--block MAC` that is an unknown device right now (anything else is refused before anything is sent). It never
  blocks a device you did not name, and never changes firmware, Wi-Fi security, port forwards or the WAN port: those
  items print what to do. `--only upnp,unknown_devices` limits it. After applying it runs the audit again.
- **`--notify-url-file F`** posts JSON (`new_unknown_devices`, `new_fail`, `summary`) when a device that is not labelled
  or reserved comes online, or an item turns FAIL, compared with the last run. The first run records a baseline and
  posts nothing; the state (`audit-state.json`, mode 600, per router) moves only after a post succeeded. `--watch
  SECONDS` (10 or more) repeats it until interrupted. The URL comes from a file only its owner can read (mode 600:
  webhook URLs usually carry a token), never from the command line, and is never printed or saved; a redirect is not
  followed (the post counts as failed). `--json` with `--watch` prints one JSON object per run. An expired session
  ends the watch with exit 4 (it never logs in again by itself); the first run fails fast, and after it a failed read
  or post is tried again next time.
- MCP: the `audit` tool is READ and runs the report only; `audit fix` is CLI only.

## Quick setup from the CLI

`init` is the router's first-run wizard from the terminal, for a unit in factory state (`init status` shows `factory`
and what the wizard offers; `candidates` finds units nearby). Passwords come from **files** (mode 600), never from
arguments. The inputs follow the wizard's own rules: the admin password 10-63 printable ASCII characters without
spaces, at least 3 of lower case, upper case, digit, symbol; the Wi-Fi password 8-63 printable ASCII without spaces
(10+ and 3 classes when the unit reports `complexPwd` or `wifi_complexPwd` 1); a Wi-Fi name at most 28 bytes; the country one the
unit lists (`xqsystem/country_code`). An initialised router is refused; `--force-reinit` is refused too (the final
call encrypts the new password with the factory password as the old one): factory-reset the unit instead. Every call
is planned first (`--dry-run` shows each one with secrets masked).

**Setting up a new unit while another Xiaomi router answers at 192.168.31.1** (through a jump host): follow
[docs/RUNBOOK-NEW-UNIT.md](docs/RUNBOOK-NEW-UNIT.md) step by step. Never run a bare `lan set` while two units share
`192.168.31.1`: pass `--via` and `--expect-router-id`. Give `init` a timeout of at least 600 s and do not stop it.

**One factory login per unit.** Before the factory login `init` writes a record for the unit
(`~/.local/state/xiaomi-router/init-started/<routerId>.json`, mode 600, created exclusively; outside the config dir, so
another `XIAOMI_ROUTER_CONFIG_DIR` or another spelling of the address finds it too) and updates it before the final
call; it is removed once the unit reports `inited` 1. One `init` runs at a time (a lock). A second `init` on that unit
is refused. When the earlier run stopped before its final call, `--resume` goes on from the step that failed with that
run's wizard token (kept next to the record, 600): no second factory login; if the unit no longer takes the token,
it stops. `--init-was-interrupted` (owner-approved) sends one more factory login. When the final call was refused with
a code and the unit still reports `inited` 0, nothing changed and the factory password stands, but the factory login is
used up: a factory reset, or `--init-was-interrupted`. Once the final call may have been taken, `init` refuses even
with those flags: the admin password is probably the new one, so log in with it. Interrupted (Ctrl-C, SIGTERM) after
the final call, it prints the same advice. Delete a record only after a deliberate factory reset.

**Stored passwords and 192.168.31.1.** Every factory unit answers at `192.168.31.1`. `init` never loads or sends a
stored session or password for that address (only its own wizard token). `--save-password` stores the new admin
password in `routers/<host>.password` (600), bound to the unit's `routerId`, as soon as the final call is sent (a
stored password is never sent to a unit in factory state, and a refused final call takes it back), and refuses when a
stored password for that address exists (`--replace-password-file` allows it). A stored password, keychain item and
session are each bound to the unit they were made for (`routers/<host>.unit`; the shared `admin.password` has its own
`admin.unit`: `routerId` and hardware from `init_info`). When another unit answers at that address, or a unit in
factory state, they are not sent: a session of another unit counts as none, and a stored password bound to another
unit is refused (exit 4, no login attempt). An unbound one (files from before 0.4.1) is never sent to `192.168.31.1`
by itself: an explicit `xiaomi-router --router http://192.168.31.1 login` binds it (the error prints that command);
elsewhere it is used and bound once a request with it worked. A typed `login` to a unit in factory state is refused.
Every write's plan starts with a `TARGET UNIT` line (routerId, hardware, name, firmware); `--expect-router-id ID`
refuses any other unit before a login or a change.

**Pre-flight on a factory unit:** run the exact `init` command with `--dry-run`. It sends only tokenless reads
(`init_info`, the unit's page and its wizard script, `country_code`) and checks what a real run needs: the unit's
`routerId`, the key and IV of its own wizard script, the country, the password rules.

**What is sent.** On a factory unit `init router` (and `wired-ap`) send what the router's own wizard sends, read from
its source (firmware 2.0.61; router mode with a DHCP WAN **verified live** on a factory RN06, the other modes and WAN
types not yet run on a unit: `--dry-run` first). Before anything is sent it reads the
key and IV from the unit's own wizard script (a factory unit serves the wizard's page, not a login page) and checks
that they are the wizard's own (`key/iv: the wizard's own, read from /static/js/init.<hash>.js` in the plan). In
order: the wizard's own login (the factory password `admin`, `init=1`, `privacy=1`, which is the wizard's "I agree"
box for Xiaomi's user agreement and privacy policy; the nonce's device field empty, as the wizard sends it; one try,
never retried); `misystem/set_location` (`--country`, default the country code
the router reports) and `misystem/set_language` (`--language`, default `en`); `xqnetwork/check_wan_type` (a read:
`bw160` is "1" unless it reports 160 MHz unsupported; if the read fails, a warning and "1"; `--no-bw160` sends 0); for router mode
`misystem/set_ps_service` (the WAN-type page's "no VLAN": `service=wantag interface=wan vid=0 opt=clean priority=0
profile=0`) and the WAN call `xqnetwork/set_wan_new` (DHCP, static or PPPoE); `misystem/vas_switch` (automatic upgrade
on or off; the wizard ignores its answer, so a refusal is only a warning); and the final call
`misystem/set_router_normal` (or `set_router_lanap_init` with `initialize=1`): Wi-Fi name and password (merged or per
band), router name, `bw160`, and the admin password as `nonce` / `oldPwd` / `newPwd` / `newPwd256` (AES-128-CBC, pure
Python, cross-checked against NIST vectors and `openssl` in the tests) / `routerPwd`. The final call's nonce is made
in a later second than the login's (the router takes only a later one). Each call waits up to 50 s, the final call
90 s, as in the wizard. Then `init` waits for `init_info` to report `inited` 1 (up to 90 s plus the final reply's
`cac_time`, default 69), through restarts, at the final reply's LAN `ip` when the unit moved its LAN there (its WAN
was in the same subnet; the saved password moves with it). With PPPoE the CLI waits up to 60 s for the dial-up like the wizard does
(`--no-wait-pppoe` skips it); a bad account or password (code 691) or no answer (678) stops before the final call and
the unit stays in factory state. Any failure after the final call says not to run `init` again: the admin password is
probably the new one. The post-init `wan static`
and `lan set` send what the router's own settings pages send (read on firmware 2.0.83: `web/setting/wan` posts
`xqnetwork/set_wan`; `web/setting/lannetset` sends `xqnetwork/set_lan_dhcp` and then `xqnetwork/set_lan_ip` as GET
requests, after which the router restarts); `lan set` verified live on an RN06, `wan static` not yet run on a unit. `lan set` first reads the router's own
`web/setting/lannetset` page and refuses unless it uses those calls, refuses a subnet that overlaps the WAN subnet, and
says in the plan whether this run can reach the new address afterwards (a jump host needs an address in the new
subnet: a temporary alias, see the runbook). `set_lan_ip` is sent once: whatever comes back but a refusal means "go and
check", never a new login. Then it waits for the new address (through restarts and any non-200 reply; through a second
tunnel with `--via` / `--proxy-command`; it stops at once when another unit answers there, before sending it the
session), reports "applied, not checked" when the read-back there needs a login, and moves the stored password, session and unit binding to the new
address once the same `routerId` answers there (the default router's `admin.password` is copied, not moved). Still **unverified, needs a factory unit**
(public sources only): the timezone (`--timezone`) and the `wireless-relay` calls. The plan marks those steps
`[UNVERIFIED]`. The wizard's form has no LAN address, so `--lan` is refused:
run `lan set IP/PREFIX` right after (login needed).

**The plan warns** that the Wi-Fi name and password change: a device connected over that Wi-Fi (a jump host) loses its
link and must rejoin.

```sh
xiaomi-router --router http://192.168.31.1 init status
xiaomi-router endpoints --init --grep wan                     # the wizard's own pages, no login on a factory unit
xiaomi-router endpoints --init --fetch ./wizard-files         # save the wizard's page, scripts and chunks (new directory)

# router mode: one Wi-Fi name for both bands, DHCP WAN (the wizard's own call); --replace-password-file when this
# machine already stores a password for 192.168.31.1 (another router's: it stays as admin.password)
xiaomi-router init router --ssid MyWifi --wifi-password-file wifi.pw --admin-password-file admin.pw --save-password \
  --replace-password-file

# router mode: separate 2.4 / 5 GHz, a router name, auto-upgrade on
xiaomi-router init router --no-merge-bands --ssid MyWifi --ssid-5g MyWifi-5G --wifi-password-file wifi.pw \
  --admin-password-file admin.pw --router-name annex --auto-upgrade

# router mode with a static WAN or PPPoE (from the wizard source, not yet run on a unit: --dry-run first)
# a static-IP line has no DHCP or PPPoE server, so auto-sensing never picks a WAN port: fix it with --wan-port
xiaomi-router init router --wan static 203.0.113.10/29 --gateway 203.0.113.9 --dns 203.0.113.53,203.0.113.54 \
  --wan-port 4 --ssid MyWifi --wifi-password-file wifi.pw --admin-password-same-as-wifi
xiaomi-router init router --wan pppoe --pppoe-user user@isp.example --pppoe-password-file pppoe.pw \
  --ssid MyWifi --wifi-password-file wifi.pw --admin-password-file admin.pw

# then the LAN subnet (needs the new admin password: --save-password, or `login`)
xiaomi-router --router http://192.168.31.1 lan set 192.168.50.1/24 --dhcp-start 100 --dhcp-end 200

# the other wizard modes (UNVERIFIED: need a factory unit)
xiaomi-router init wired-ap --ssid MyWifi --wifi-password-file wifi.pw --admin-password-file admin.pw
xiaomi-router init wireless-relay --upstream-ssid HomeWifi --upstream-password-file up.pw \
  --ssid MyWifi --wifi-password-file wifi.pw --admin-password-file admin.pw
xiaomi-router init mesh-node --main mainrouter          # the main router adds this unit (`mesh scan`, `mesh add`)
```

**Reaching a factory unit.** A factory unit answers only to its own name (`router.miwifi.com`) and redirects other
`Host` headers: the CLI notices that redirect and uses `Host: router.miwifi.com` from then on (or pass `--host-header
NAME`). A router that only another machine can reach: `--via user@jumphost` (an `ssh -L` forward, closed at exit) or
`--proxy-command "CMD %h %p"` (a command that connects stdin/stdout to the router, like ssh `ProxyCommand`), for
example `--proxy-command "ssh user@jumphost -W %h:%p"`. Sessions and passwords stay keyed to the router's own address.
Prefer these to a port forward you make yourself (`--router http://127.0.0.1:PORT`): a set-up unit answers only when
the `Host` header is its LAN address (RN06 2.0.61: HTTP 502 for `127.0.0.1:PORT`, 400 for `router.miwifi.com`), so
through such a forward pass `--host-header <LAN address>`; the error names it when the CLI learned the address
(`init`'s final reply, or `lan set` through that forward). After `lan set` through such a forward, re-point the
forward to `NEW_IP:80` and use `--host-header NEW_IP`.

Not implemented: `--no-mesh-autojoin` (no endpoint has been seen; refused with a hint) and `mesh remove` (use the
router's Mesh page). Details and the endpoint list: [docs/API-NOTES.md](docs/API-NOTES.md).

## Runbook: add a router for three Macs

For a standalone router (router mode, fixed public WAN address, its own subnet) that must not join the existing mesh:

1. **Physical.** Connect the new router's WAN port to the switch or modem that carries the new WAN, **never to the
   mesh's LAN**. Power it up away from the mesh satellites. A Xiaomi unit that joined a mesh by itself must be
   factory-reset first (hold the reset button until the LED changes); check with `xiaomi-router candidates` on the
   old main router that it is not listed as a candidate any more, then `init status` on the new one says `factory`.
2. **First-time setup** (values, with documentation addresses): WAN `203.0.113.10/29`, gateway `203.0.113.9`, DNS
   `203.0.113.53`; LAN `192.168.50.1/24` (a subnet that differs from the mesh's `192.168.31.0/24`); a Wi-Fi name and
   password; an admin password. From a machine plugged into one of its LAN ports (at `192.168.31.1`): `init router
   --ssid ... --wifi-password-file ... --admin-password-file ... --save-password --replace-password-file` (the wizard's own
   call; when another router answers at `192.168.31.1` too, follow [docs/RUNBOOK-NEW-UNIT.md](docs/RUNBOOK-NEW-UNIT.md)), then `lan set
   192.168.50.1/24` and `wan static 203.0.113.10/29 203.0.113.9 203.0.113.53` (both from the router's own settings pages; `lan set`
   verified live, `wan static` not yet run: `--dry-run` first; the session ends, and `lan set` restarts the router), or use the router's own wizard.
3. **Register it:** `xiaomi-router routers add annex http://192.168.50.1`.
4. **Verify:** `--router annex wan` (mode static, address `203.0.113.10`), `--router annex lan`, `--router annex mode`
   (standalone: not part of a mesh), `--router annex ports`.
5. **Reserve addresses for the Macs:** `--router annex dhcp add 02:00:00:00:00:A1 --auto --name mac-one --yes` for each
   Mac's MAC (use the Mac's Wi-Fi/Ethernet address, not a private Wi-Fi address).
6. **Port forwards for VM ports:** `--router annex portfwd add vm1-ssh 2222 192.168.50.2 --to 22 --dry-run`, then
   `--yes`. Applying restarts the firewall (about 20 s). Prefer a tunnel over a forward for anything administrative.

## Options, environment, files

| Option | Meaning |
|---|---|
| `--router NAME\|URL` | router address or a name from `routers.json` (default `$XIAOMI_ROUTER_URL`, else `http://192.168.31.1`) |
| `--timeout SECONDS` | per HTTP request (default 15) |
| `--json` | machine-readable output |
| `--yes` / `--dry-run` | writes: apply without asking / only show the plan |
| `--no-input` | never prompt; exit 3 instead (also `XIAOMI_ROUTER_NO_INPUT=1`, and when stdin is not a terminal) |
| `--expect-router-id ID` | refuse, before any login or change, unless the unit answering reports this `routerId` (`init status` shows it). Use it whenever two units can answer at one address |

Global options work before or after the command. Requests never use a proxy, even with `http_proxy` set, and never
follow redirects. `XIAOMI_ROUTER_CONFIG_DIR` moves `~/.config/xiaomi-router`. `XIAOMI_ROUTER_DEBUG=1` prints a
traceback for an internal error.

| File (in `~/.config/xiaomi-router`) | |
|---|---|
| `stok` | session token, one line (600; the same format an earlier prototype reads) |
| `stok.router` | which router the token belongs to (600) |
| `admin.password` | optional stored password (600, written from a password manager or by hand) |
| `login-refused.json` | refused stored passwords; blocks automatic retries |
| `labels.json` | local labels `{MAC: name}` (600), written by `label` |
| `cache/oui.tsv` | the IEEE MAC registries (600), written by `oui update` |
| `chips.json` | optional extra rows for the `audit` Wi-Fi chip table, by hardware code (each with a source URL) |
| `audit-state.json` | what `audit --notify-url-file` saw last, per router (600): unknown MACs and FAIL items, never the URL |
| `routers/<host>.unit`, `admin.unit` | which unit (`routerId`) a stored password, keychain item or session belongs to |
| `routers/<host>.lan` | for a loopback address (a port forward): the LAN address of the unit behind it (from `init`'s final reply, `lan set`, or a `--host-header` that worked), with that unit's routerId and whether it was answered / verified; text for the `--host-header` advice only, never used for credentials |

`init` keeps its records outside the config dir, in `~/.local/state/xiaomi-router/init-started/` (700): one
`<routerId>.json` per unit that had its factory login, the wizard token next to it until the unit is set up, and
`init.lock`.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success (a write: applied and verified, or a dry run) |
| 1 | failure: router error code, unexpected reply (the message names the endpoint), conflict, not verified, not confirmed at the prompt |
| 2 | usage error (unknown option, invalid port / IP / MAC / router URL) |
| 3 | input needed: a confirmation or a password, and input is off |
| 4 | not logged in, session expired, or login refused |
| 6 | router unreachable |
| 130 | interrupted |

Codes match synology-nas-cli where they overlap. Code 5 is not used.

## MCP server

```sh
claude mcp add xiaomi-router -- ~/xiaomi-router-cli/bin/xiaomi-router mcp
# another router: ... bin/xiaomi-router --router http://192.168.31.1 mcp
# a unit behind a jump host, pinned to one unit: ... bin/xiaomi-router --router http://192.168.31.1 \
#     --via user@jumphost --expect-router-id ROUTER_ID mcp
```

The server's `--host-header`, `--via` / `--proxy-command` and `--expect-router-id` apply to every tool call that
talks to the router, as on the CLI (each call opens and closes its own tunnel); host-only tools (`where`, `scan`,
`listen`, `modem`, `oui_*`, `label_*`) and `units` with `all: true` run without them.

**Cursor** (`~/.cursor/mcp.json`) and **Claude Desktop** use the same shape:

```json
{"mcpServers": {"router": {"command": "/home/you/xiaomi-router-cli/bin/xiaomi-router", "args": ["mcp"]}}}
```

**Google Antigravity** (`~/.gemini/config/mcp_config.json`):

```json
{"mcpServers": {"router": {"command": "/home/you/xiaomi-router-cli/bin/xiaomi-router", "args": ["mcp"]}}}
```

Use absolute paths. The server runs on the machine that is on the router's LAN.

JSON-RPC 2.0 over stdio, one message per line; stdout carries only the protocol. Each tool returns the JSON of the
matching `--json` command, and `_meta.exit_code` holds the CLI exit code. The router address is fixed when the
server starts, so a call cannot send the token elsewhere. `where` asks this machine's own gateway for its public
`init_info` (no token), and `units` with `all: true` reads each router in `routers.json` with that router's own session.

- READ tools: `status`, `mesh`, `mesh_clients`, `credentials_status`, `devices` (`find`, `node`), `watch` (`timeout` at
  most 170 s so it fits a client's time limit), `track` (`targets` comma-separated, `seconds` at most 150), `wan`, `wifi`, `portfwd_list`, `dhcp_list`, `upnp_status`, `endpoints`,
  `endpoints_grep`, `units` (`all`), `where` (`iface`, `arp`, `probe`), `label_list`, `api_get` (`endpoint`,
  `params`; masked), `firmware_check`, `led_status`, `block_list`, `bandwidth`, `qos_status`, `oui_lookup`, `scan`,
  `modem`, `listen` and `probe` (need root: normally exit code 2 with the `sudo` command for a person).
- WRITE tools: `portfwd_add`, `portfwd_rm`, `portfwd_apply`, `dhcp_add`, `dhcp_rm`, `upnp_set`, `reboot`,
  `wifi_set`, `led_set`, `block`, `unblock`, `bandwidth_test`, `admin_password_set` (plan only), `label_set`,
  `label_rm`, `diag_export`, `config_backup`, `oui_update` (local files only).
  - They return the plan, and apply it only with `"confirm": true`.
  - Every one that talks to the router takes `"expect_router_id"`: refused, before any login or change, unless the
    unit answering reports that routerId (`init_status` shows it). With the server's `--expect-router-id`, a
    different `expect_router_id` is refused.
  - `portfwd_add` / `portfwd_rm` take `"apply": false` to batch, then `portfwd_apply`; `"port_end"` makes a range
    (`port`-`port_end`).
  - A string that becomes a positional argument (name, ip, mac, page) may not start with `-`.
- There is no login tool. Tools log in by themselves with the stored password. A refusal comes back as exit code 4
  and is not retried; a person then runs `xiaomi-router login` in a terminal.

## Safety

- **No lockout.** One login request per run, never retried; a refused password is recorded and not sent again; parallel
  runs share one attempt (see [Login and credentials](#login-and-credentials)).
- **Writes are planned, confirmed and read back.** Conflicts stop the command before anything is sent; the read-back
  compares the whole table before and after, so a write that changed anything else is `NOT VERIFIED`. A write that fails
  after a request went out reports `applied: true`, so nothing applies it twice.
- **No secrets in output.** Wi-Fi and PPPoE passwords are never shown, the session token never leaves the token file,
  the stored password is never printed, logged or put on a command line, and text from the router is stripped of
  control characters before it reaches the terminal.
- **No factory reset, no shutdown, no upgrade; `api` only reads.** `api` sends only known read endpoints (anything
  else needs `--i-know-this-is-read-only`, without parameters, and never `login`: a login attempt counts towards the
  lockout) and masks every secret in the reply.
  `portfwd rm` never sends port 0 (the firmware deletes every rule).
- **LAN only.** Router requests never use a proxy and never follow redirects; the MCP server's router address is fixed
  at start. `where --probe`, `scan` and `modem` read only page titles, `Server` headers and UPnP descriptions, without
  credentials. The one request to the internet is `oui update` (standards-oui.ieee.org, HTTPS); `audit --notify-url-file`
  posts only to the URL you give it.

## Agent skills

[`skills/`](skills/) holds four skills in the open [Agent Skills](https://agentskills.io/specification) format:

- `xiaomi-router`: how an agent operates the router with this CLI (credential rules, plan / confirm / verify, the 20 s
  firewall restart, MCP use, exit codes, what never to do).
- `home-network-port-forward`: whether a port should be exposed at all, tunnels first, CGNAT and ISP limits, testing
  from outside, documenting.
- `xiaomi-router-setup`: setting up a new or factory unit safely (`init` with one factory login per unit,
  `--expect-router-id`, `--dry-run` first, `--wan-port` on static-IP lines, `--resume`), then `lan set`, reservations,
  port-forward ranges and a static WAN, and moving hosts from an ISP segment behind the router with an automatic revert.
- `network-identify`: identifying any network read-only with `where`, `units`, `oui`, `scan`, `listen`, `modem`,
  `whois`, `topology` and `label`: when to use each, and what they never do.

```sh
skills/install.sh            # links them into ~/.claude ~/.cursor ~/.codex ~/.agents ~/.gemini ... skills folders that exist
skills/install.sh --copy     # copies instead (marker: .installed-by-xiaomi-router-cli); --dry-run, --uninstall
# Windows: skills\install.ps1
```

## Tests

```sh
tests/run_offline.sh
```

The tests run against a fake MiWiFi router (stdlib `http.server` on 127.0.0.1) and a fake keychain. They never touch
a real router or keychain. The runner uses `python3`, and Python 3.8 too when `uv python find 3.8` finds one.

Covered:

- login hashing for both modes, against values computed with `shasum`
- one attempt per run, the credential chain and the refusal record, session expiry (code 401)
- every read, including that the Wi-Fi and PPPoE passwords never reach the output
- unexpected reply shapes
- for each write: dry run, no confirmation, declined, applied and verified, applied but not verified
- the MCP server over pipes, and as a real subprocess (only JSON-RPC on stdout)
- the demo shim and the skills' frontmatter

Demo media: [docs/assets/demo/README.md](docs/assets/demo/README.md). API details: [docs/API-NOTES.md](docs/API-NOTES.md).

## License

MIT, see [LICENSE](LICENSE).
