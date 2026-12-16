# Changelog

## 0.6.1 - 2026-12-16

Release notes: [docs/releases/0.6.1.md](docs/releases/0.6.1.md).

- Security: `endpoints --grep` printed the Wi-Fi password in clear from the settings page's inline `wifiinfo` JSON
  (0.6.0 and earlier). Page code is now masked for quoted values under keys naming pass, pwd, psk, token, secret or
  key (plain, backslash-escaped, `&quot;` or backtick quotes). Anyone who ran `endpoints --grep` on `setting/wifi`
  and shared the output should change the Wi-Fi password.
- `track DEVICE... [--for N] [--every N]` (MCP `track`, at most 150 s a call): how often devices start a new
  connection, from the router's connection timer (it restarts on a reconnect and on a roam alike), the gaps and
  whether they keep a fixed period (3 or more gaps). The device list's node and band flip between reads even for a
  client that stays put (seen live), so they are counted, never reported as roaming. A name matching two devices is
  refused at the first read; a seen target is pinned to its MAC; a row without a timer is never a new connection.
  Events on stderr, Ctrl-C still reports, exit 1 when no target was seen.
- `probe IP [--for N]` (root; MCP `probe`): ARP about once a second for one LAN address: each drop (2 s or more without
  an answer) from the first silent try, its length, a second MAC answering for it. Refuses this host's own address,
  an address behind a gateway and a permanent ARP entry; a try whose old entry could not be cleared counts as
  unknown (on macOS an entry back right after a successful delete is an answer). Reads no router, writes no file.
- Skill: "A device keeps dropping off Wi-Fi" in `skills/xiaomi-router/references/troubleshooting.md`.
- `wifi set --radio on|off` (one `--band`) and `--band-steering on|off` (MCP `radio`, `band_steering`): turn one radio
  off, or split / merge the bands, with the router's own page request (checked against its page first). A split with
  a change goes as two requests (RN06 2.0.61 ignored `on2=0` in the split request and renamed 5 GHz `<name>_5G`: seen
  live). No radio goes off while a satellite reports a wireless or unknown backhaul; every radio off only with
  `--allow-no-wifi` from a host the router lists as wired. A merge names the networks that disappear and the radios
  that come back on. Nothing to change: nothing sent; a name / password / hidden change on a radio that is or goes
  off is refused (it could not be read back). Request 2 of a two-step change is checked again after the split and
  built from what the router reports then (a renamed 5 GHz network keeps its name and is named in the result). The
  read-back checks band steering, each radio's on/off (also under band steering) and the other networks, and waits
  out HTTP 5xx while the Wi-Fi restarts.
- Any write interrupted with Ctrl-C after a request went out reports APPLIED PARTLY (exit 130) instead of nothing.
- The read-back after any write retries on HTTP 5xx as well as no answer, and its hint names a command that fits
  (`wifi set`, `wan static`).
- Docs: `wifi_security` is WARN when TKIP is allowed next to WPA2 / WPA3 (in 0.6.0 code, now in the README tables);
  display-style names such as `WPA2-PSK` count as WPA2, a bare `psk` as WPA.

## 0.6.0 - 2026-12-15

Release notes: [docs/releases/0.6.0.md](docs/releases/0.6.0.md).

- `audit` (MCP `audit`, READ): a read-only security check of the router's posture and exposure, one item each,
  PASS / WARN / FAIL / SKIP with evidence and a hint: `wifi_chip` (a lookup of each unit's hardware code in a table
  with a source per row; the BE3600 family RD15 / RD16 / RN06 is Qualcomm; an unknown code is SKIP; any MediaTek row
  is WARN because flaws reported in December 2026 in MediaTek's `mt_wifi` driver are fixed only by firmware),
  `firmware`, `upnp`, `port_forwards`, `wifi_security`, `unknown_devices` (online, not labelled, no DHCP
  reservation), `wan` (WAN/LAN auto-sensing on a static-IP line). A failed read is SKIP, never PASS. Exit 1 on a FAIL.
  Extra chip rows go in `chips.json` in the config directory.
- `audit fix [--only ITEMS] [--block MAC]`: every sub-plan shown before one confirmation, then `upnp off` and `block`
  for the named MACs that are unknown devices now, each read back, stopping at the first failure, then the audit
  again. Never touches firmware, Wi-Fi security,
  port forwards or the WAN port.
- `audit --notify-url-file F [--watch SECONDS]`: POST JSON when a new unknown device or a new FAIL item turns up; the
  first run is a baseline; an item that is SKIP keeps its last state; state in `audit-state.json` (600) moves only
  after a post succeeded. The URL is read from a file of mode 600 (never argv), never printed or saved, and a redirect
  is not followed. `--watch` ends with exit 4 when the session expires.
- Run on a unit: `audit` and `audit fix --dry-run` on a BE3600 (RN06, 2.0.83) with two satellites; `audit fix`
  with `--yes`, the webhook and `--watch` against the offline fake router only.

## 0.5.1 - 2026-12-15

Release notes: [docs/releases/0.5.1.md](docs/releases/0.5.1.md).

- Docs: the install step clones over HTTPS (`git clone https://gitlab.com/aa22396584/xiaomi-router-cli.git`), so it
  works without a GitLab account or SSH key (README in English, 繁體中文 and 简体中文). No code changes.
- Tests: example addresses in the test fixtures changed (fake router DHCP pool .110-.199, examples .35 and .78).

## 0.5.0 - 2026-12-15

Release notes: [docs/releases/0.5.0.md](docs/releases/0.5.0.md).

More router settings from the BE3600 (RN06) 2.0.83 settings pages, and network identification that works with any
router or ISP, port-forward ranges, the WAN port role, and safer setup through a jump host or a port forward. Tested
against the BE3600 (RN06) on firmware 2.0.61 and 2.0.83 from macOS and Linux; other models and firmware are untested.
Calls read from saved page code are marked "from the 2.0.83 page, not yet run" or "partly inferred" in the plan and
in docs/API-NOTES.md "0.5.0 endpoints"; the commands run on a unit are listed in the release notes.

**Router**

- `api ENDPOINT [KEY=VALUE ...]` (MCP `api_get`): a read-only GET passthrough with the session; the reply is masked
  recursively (keys like `pass`, `pwd`, `psk`, `key`, `token`, `secret`, `serial`, `imei`, `username`, `sn`, an `id`
  in serial-number form, session tokens, long hex strings). Safe by construction: it sends only an allowlist of known
  read endpoints (32: what the CLI reads, and the reads in the router's own page code), each with only its own
  parameters. Anything else needs `--i-know-this-is-read-only` (CLI only), no parameters and a name without a write
  verb (`set_`, `add_`, `del`, `reboot`, `login`, `_test`, ...).
- `diag export FILE`: a masked JSON snapshot of 17 read endpoints for support, into a new file (O_EXCL, 600).
- `firmware check` (`xqsystem/check_rom_update`; never upgrades), `led status|on|off` (`misystem/led`, partly
  inferred), `qos status` (`misystem/qos_info`), `bandwidth` (WAN traffic now from `misystem/status`).
- `block MAC`, `unblock MAC`, `block list`: `xqsystem/set_mac_filter mac=... wan=0|1` (GET, as the home page sends
  it; `wan` partly inferred), read back from the device list's `authority.wan`; refused for this host's own MAC and
  for mesh nodes.
- `wifi set [--band 2g|5g|all] [--ssid NAME] [--password-file F] [--hidden on|off]`: `xqnetwork/set_all_wifi` POST
  as the Wi-Fi page sends it (band steering: band 1 only; otherwise every radio and `user_confirm`; `need_confirm` ->
  again with `user_confirm=1`). Checked against this router's own page fields before sending; everything not given is
  sent as reported (the configured channel); refuses when this host is on that Wi-Fi unless `--from-wifi`; read back
  per radio, the guest network must not change. Passwords only from files.
- `admin-password set --new-password-file F`: plan only (`--dry-run`); applying is refused because the page's build
  of `oldPwd` / `newPwd` is outside the saved code.
- `config backup FILE [--keys K1,K2]`: `misystem/c_backup` with the items the router's page offers, then
  `c_download/<file>` (`Router.download`), saved as a new file (600).
- `bandwidth test`: `misystem/bandwidth_test new=1` and `xqnetdetect/netupspeed` as a confirmed action (it saturates
  the line).
- `devices` / `mesh --clients`: a Wi-Fi client with an empty `parent` (RN06 2.0.83 reports that for the main router's
  own radios) is on the main router (`node_match: "main"`); a wired one stays "port not reported". `devices` JSON adds
  `vendor`.
- `wan` (`port:` line, `port` in JSON), the `status` health line and `units` (main) show the WAN port's link and speed
  (`xqnetwork/wan_link`, `get_wan_status` `wanSpeed`).

**Port forwarding, WAN port, setup**

- Port ranges: `portfwd add NAME A-B IP` sends `add_range_redirect` (`name`, `proto`, `fport`, `tport`, `ip`, in the
  order of the router's own `web/prosetting/nat` page; verified live on RN06 2.0.61); the router maps the range to
  the same ports, so `--to` is refused. `add` refuses, before sending, any overlap with a single or range rule for the
  same protocol(s), an address outside the router's LAN (`xqnetwork/lan_info`; for single ports too; refused when the
  router does not report its LAN) and port 0. `portfwd rm A` (or `rm A-B`) removes the range that starts at A with
  `delete_redirect port=A`; a port inside a range but not its first is refused, naming the range. `add` also refuses
  the router's own address and the LAN's network / broadcast address, and fails closed (naming the rule) when the
  router lists a rule it cannot read (no port, a range without a readable end, a protocol not tcp / udp / both).
  `rm P` without `--proto` where P starts both a single rule and a range asks for `--proto` or `P-B`. Plan, `--dry-run`,
  confirm, `--no-apply`, `portfwd apply` and the whole-table verify work as for single rules. MCP `portfwd_add` /
  `portfwd_rm`: `port_end`.
- `wan port [auto|fixed N|all-lan]` (MCP `wan_port_get`, `wan_port_set`): the WAN port role from
  `misystem/get_ps_service service=wan` and every port's role from `get_ps_map`; a change is `set_ps_service
  service=wan mode=1 wan_port=N` (verified live on RN06 2.0.61; mode 2 / 3 partly inferred) through the usual plan,
  confirm and read-back of both calls (the router restarts its network). `fixed N` only for a port the router lists.
- `init --wan-port N`: the fixed WAN port before the WAN step (N checked against `get_ps_map`; skipped when the unit
  already reports it; recorded as sent at once, so `--resume` only waits and never sends it twice; then 10 s and a
  wait of up to 180 s for the network restart, long enough for a jump host on the unit's Wi-Fi to rejoin);
  `--wan static` without it gets a note: auto-sensing never picks a WAN port on a line without DHCP or PPPoE. After
  `set_ps_service` (init and `wan port`) the first read waits 10 s, so nothing goes out into the restart; while it
  restarts, a code or an odd reply is "not yet". A NOT VERIFIED `wan port` says how to get back in.
- `ports` shows the WAN port role and the physical link (`wan_link`); `wan` no longer prints `status 0` as "link
  down" (`status` 0 only means no address yet; the cable link is the `port:` line), and `topology` says
  connected / not connected apart from the link. **`wan --json` `link_state` changed meaning:** it is now the
  physical link from `xqnetwork/wan_link` (was derived from `status`); the connection is the new `connected`. `api`
  sends `get_ps_service` with its `service` parameter.
- A router behind a port forward: a set-up RN06 2.0.61 answers only when the `Host` header is its LAN address (seen
  live: HTTP 502 for `Host: 127.0.0.1:PORT`, 400 for `router.miwifi.com`). With a loopback `--router` and no
  `--host-header` (or the automatic `router.miwifi.com`), a 400 or 502 names `--host-header <LAN address>`; the address
  only when the CLI learned it through that forward (`init`'s final reply `ip`, the address `lan set` sent, or a
  `--host-header` that worked there; `routers/<host>.lan` with the unit's routerId and whether it was answered and
  verified, text only), never a guess. After `lan set`, and after `init`'s final reply moved the LAN, the check at
  the new address sends the new IP as the `Host` header when one was given (not the old one), none otherwise. `lan
  set` through such a forward: when the check cannot reach the new address it says to re-point the forward to
  `NEW_IP:80` and run `xiaomi-router --router <that address> --host-header NEW_IP lan` (`--router` added so it does not
  go to the default router); `applied` stays true. docs/RUNBOOK-NEW-UNIT.md
  prefers `--via` / `--proxy-command`; docs/API-NOTES.md has the `Host` fact.

**Identify the network**

- `oui MAC` / `oui update`: the IEEE MA-L, MA-M and MA-S registries (HTTPS, certificate checks, HTTPS-only
  redirects, 16 MiB per file) in `cache/oui.tsv`; longest-prefix lookups; local and multicast flags. `where`, `whois`,
  `devices`, `units`, `nearby`, `listen` and `scan` use it when present, the small built-in table otherwise.
- `where`: the gateway's `kind` (xiaomi, isp-router, isp-or-home-gateway, home-router, unknown) from its vendor and
  address; an ISP-side router means the ISP line is bridged. `where --probe`: `GET /` (title, `Server`; same-address
  HTTP redirects only) and a unicast UPnP M-SEARCH with the description from the gateway itself.
- `listen [--iface IF] [--seconds N]`: a passive survey with `tcpdump -nn -e -l -v` (root; otherwise exit 2 and the
  exact `sudo` command): LLDP, CDP, STP, DHCP requests, PPPoE, ARP announcements, SSDP, mDNS, VLANs, IPv6 RAs, LLC XID,
  unknown ethertypes with their rate.
- `scan`: mDNS (service enumeration and common types) and SSDP responders with name, model, vendor, label.
- `modem`: well-known modem management addresses with route-aware timeouts; prints the temporary-address commands for
  macOS and Linux (never runs them).
- `units` / `nearby`: `wan_mac_guess` for an RN06 factory unit (44:F7:70:70 + the 4 hex digits ending its setup Wi-Fi
  name; two data points, a guess).

**MCP**: `api_get`, `firmware_check`, `led_status`, `block_list`, `bandwidth`, `qos_status`, `oui_lookup`, `scan`,
`modem`, `listen` (READ); `wifi_set`, `led_set`, `block`, `unblock`, `bandwidth_test`, `admin_password_set`,
`diag_export`, `config_backup`, `oui_update` (WRITE); `where` takes `probe`.

**Safety**

- Includes 0.4.2 (below). The 0.5.0 writes (`led on|off`, `block`, `unblock`, `wifi set`, `bandwidth test`,
  `config backup`) name their `TARGET UNIT` in the plan like every other write; `--expect-router-id` is refused for
  the host-only commands (`where`, `listen`, `scan`, `modem`, `oui`).
- `mcp` takes the global `--host-header`, `--via` / `--proxy-command` and `--expect-router-id` (a server-wide pin)
  and applies them to every tool call that talks to the router, as the CLI does (`cli.run_command`); before, the
  server dropped them and a write could reach whatever answered at the address. Every MCP write tool that talks to
  the router (the 0.5.0 ones too) takes `expect_router_id`; another unit is refused before any login, and one that
  differs from the server's pin is refused.
- `config backup` asks for confirmation like every other write (`--yes` or a typed y; exit 3 without): `c_backup`
  makes the router write a file holding its passwords. The MCP tool already needed `confirm: true`.
- `config backup`: the router names its backup with a time of day (`2026-01-02--03:04:05.tar.gz`); 0.5.0 drafts refused
  the colons. Found on a live RN06 2.0.83; accepted now (still no `/` or `..`).

**Repository**

- Two new agent skills: `xiaomi-router-setup` (a new or factory unit with `init`, then `lan set`, reservations,
  port-forward ranges, a static WAN, and moving hosts from an ISP segment behind the router with an automatic revert)
  and `network-identify` (the read-only identify commands: when to use each, what they never do). `skills/install.sh`
  and `install.ps1` install every skill folder.
- `tools/install-pre-push-guard.sh` (opt-in): a pre-push hook that refuses a push whose added lines or commit
  messages match private patterns kept outside the repository (`$XR_GUARD_PATTERNS` or
  `~/.config/oss-guard/patterns.txt`, case-insensitive, CRLF line ends fine); it also scans added file paths,
  merge resolutions (`--cc`), annotated tag messages and added lines that start with `++ `, and prints file:line
  and the pattern number, never the text. `tests/guard_check.sh`.
- Examples and tests: 192.168.50.x is the example second LAN, 10.x the other test subnets, MAC placeholders are
  `02:00:00:…`. `tests/demo_check.py` checks the whole tree by structure (IPv4 ranges, MAC forms, factory-style Wi-Fi
  names, IPv6 literals, 12-hex MACs after `mac=`; regex-escaped and zero-padded addresses and wildcard forms too)
  instead of a list of values.
- `README.zh-CN.md`: the README in Simplified Chinese; the language bar of all three READMEs links it.
- The demos are re-recorded: `demo.gif` shows `status`, `wan port`, `ports`, a port range planned and applied, and
  `where`; the agent recordings forward a port range. The demo shim answers `where` with canned route / ARP output
  and refuses commands that would use the real network.

**Tests**: `tests/features_check.py`, `tests/netid_check.py` (tcpdump fixtures from a synthetic pcap,
`tests/fixtures/mkpcap.py`); the fake router answers the new endpoints (Wi-Fi state, set_mac_filter, LED, backup,
speed test, newstatus with a password sentinel).

## 0.4.2 - 2026-12-15

- `init` verification: a unit that answers after the final call without a `routerId` is never taken as this run's unit
  (it used to count as done when it reported inited 1, which also dropped the record guarding against a second factory
  login); it keeps waiting and reports "a unit that reports no routerId answers".

`init` / `lan set` fixes from a second independent review (it said no-go for the first, one-shot run on a factory unit
behind or next to another Xiaomi router at 192.168.31.1, through a jump host), plus what a factory RN06 on firmware
2.0.61 answered read-only. New: [docs/RUNBOOK-NEW-UNIT.md](docs/RUNBOOK-NEW-UNIT.md), the safe sequence for that case.

**Which unit (B1)**

- Every write's plan starts with `TARGET UNIT: <url> = routerId ..., hardware, name, firmware, factory / set up`.
- `--expect-router-id ID` (global; MCP `lan_set` `expect_router_id`): refuses before any login or change unless the
  unit answering reports that `routerId`. `init status` shows the `routerId`.

**What the factory unit serves (F1, F2, S10)**

- A factory unit serves the wizard's own page at `/cgi-bin/luci/web`, not a login page (no key, IV or deviceId: 0.4.1
  could never start). `init` reads key and IV from the `init.<hash>.js` that page loads (as data, size-capped, never
  run), still refuses unless they are the wizard's constants, and the plan names the file: `--dry-run` is a real
  pre-flight.
- The factory login and the final call send the wizard's nonce `0__<time>_<rand>` (empty device field:
  `Encrypt.getCookie` ignores its argument and reads `window.name`); normal logins keep `deviceId`.
- The complex Wi-Fi password rule applies when `init_info` reports `complexPwd` 1 (what RN06 2.0.61 reports) as well
  as `wifi_complexPwd` 1 (what the wizard reads).

**One factory login per unit (B2, S6, S11, S1, N1)**

- Records live in `~/.local/state/xiaomi-router/init-started/<routerId>.json` (700/600, created with `O_EXCL`),
  outside the config dir, found by `routerId` (else hardware) across every record, whatever address spelling or
  `XIAOMI_ROUTER_CONFIG_DIR`; 0.4.1's records in the config dir are still read.
- An flock (`init-started/init.lock`) for the whole run: a second `init` refuses at once.
- The wizard token is kept next to the record (600) until the final call answered or `inited` is 1. `init ...
  --resume` goes on from the step that failed before the final call, with no second factory login; a token the unit
  refuses stops it, nothing sent.
- A final call refused with a code while the unit still reports `inited` 0 (one read): "refused (code N), nothing
  changed, the admin password is still the factory one; the factory login for this unit is used up: a factory reset,
  or an owner-approved `--init-was-interrupted`", recorded as `final-refused`.
- Ctrl-C or SIGTERM after the factory login or the final call prints the advice for that stage. Plans and docs say to
  give `init` a timeout of at least 600 s. Every refusal names the record (and `.token`) to delete after a factory
  reset.

**Stored credentials (S2, S3, S4, S5, N4)**

- `--save-password` saves as soon as the final call is sent (whatever the reply), bound to the unit's pre-init
  `routerId` (no routerId: hardware plus the MAC of `misystem/router_info`); a refused final call takes it back (and
  puts back what `--replace-password-file` replaced). When the final reply names another LAN `ip`, the password moves
  with it.
- A credential is bound only after a request with it succeeded. An unbound stored password, keychain item or session
  is never used at 192.168.31.1 until an explicit `login` binds it (the error prints the command); an unbound
  `routers/<host>.password` is refused when another binding of the address names another unit. Keychain items have
  their own binding (`keychain`).
- With `XIAOMI_ROUTER_CONFIG_DIR` set, keychain items are not read, written or removed. `lan set` leaves a keychain
  item's binding with the old address (the item's account).
- Upgrade note: an unbound stored password or session for 192.168.31.1 (files from before 0.4.1, never used through
  0.4.1) now stops commands with exit 4 until one explicit `xiaomi-router --router http://192.168.31.1 login`.
- A typed `login` to a unit in factory state is refused before the prompt.

**`lan set` (S7, S8, S9, S12, N2)**

- `set_lan_ip` is sent once without auto-login: anything but a code means "sent, go and check".
- Refuses a new subnet that overlaps the WAN subnet the router reports.
- The plan says whether the run can reach the new address afterwards (a loopback `--router` without a tunnel cannot;
  with `--via` it reads the jump host's addresses over ssh); the timeout message names the jump host's DHCP lease and a
  temporary alias.
- Restart waits (`lan set`, `init`) treat any non-200 / non-JSON / non-zero reply as "not yet" and stop early only when
  another routerId or hardware answers; the old session is attached at the new address only after the routerId
  matched.
- `init` follows the final reply's `ip` when the unit moved its LAN (its WAN in the same subnet) and reports it.

Tests: `tests/review042_check.py`, one function per finding (each fails on 0.4.1); `tests/_env.py` points `HOME` at a
throwaway directory.

## 0.4.1 - 2026-12-14

Hardening of `init` and `lan set` from an independent review, before the first run on a factory unit (where the
factory login may be sent only once), plus two fixes found by running 0.4.0 read-only on the real routers.

**`init` (one factory login per unit)**

- A record per unit (`~/.config/xiaomi-router/init-started/`, 600, keyed by address and `routerId`) is written before
  the factory login and updated before the final call; it goes once the unit reports `inited` 1. A second `init` on
  that unit is refused. `--init-was-interrupted` allows one more factory login only while the final call was not sent;
  after it, `init` refuses and says to log in with the new admin password. Every failure after the final call says
  "do not run init again; the admin password is probably the new one"; the "run `init router` again" advice is gone.
- Refuses before sending anything when the login page's key or IV is not the wizard's own (`init.js` `Encrypt`); the
  plan says "key/iv: same as the wizard's".
- The wizard's calls it did not send: `GET xqnetwork/check_wan_type` (its `support160Mhz` decides `bw160`: "1" unless
  160 MHz is unsupported; a failed read is a warning and "1"; `--no-bw160` sends 0; before, always 0) and, in router mode, `misystem/set_ps_service`
  `service=wantag interface=wan vid=0 opt=clean priority=0 profile=0` before `set_wan_new` (the WAN-type page's "no
  VLAN").
- `misystem/vas_switch` refused or unanswered is a warning (the wizard ignores its answer); `init` goes on.
- 50 s per wizard call, 90 s for the final call (the wizard's axios timeouts). The final call's nonce waits for a later
  second than the login's. A final call answered code 0 saves the password at once (`--save-password`); then `init`
  waits for `inited` 1 up to 90 s plus the reply's `cac_time` (default 69), through HTTP 5xx, replies that are not
  JSON and `inited` 0.
- Inputs follow the wizard's validators: admin password 10-63 printable ASCII without spaces, 3 of lower / upper /
  digit / symbol; Wi-Fi password 8-63 printable ASCII without spaces (10+ and 3 classes when `init_info`
  `wifi_complexPwd` is 1); Wi-Fi names (also `--ssid-5g`, `--router-name`) at most 28 by the wizard's count; the
  country must be in `xqsystem/country_code` (read before anything is sent) and is sent as that list spells it. Wizard forms are url-encoded with `%20`.
- `--force-reinit` is refused for router, wired-ap and wireless-relay (the final call encrypts with `admin` as the old
  password). A static WAN address that is the network or broadcast address is refused. The factory login counts as a
  sent request, so a later refusal reports "applied partly".

**Stored passwords and sessions (S7)**

- `init` never loads or sends a stored session or password for its address (only its in-memory wizard token).
- `--save-password` refuses to replace (or, at 192.168.31.1, shadow) a stored password for that address;
  `--replace-password-file` allows it.
- A stored password and session are bound to the unit (`routers/<host>.unit`; the shared `admin.password` has its own
  `admin.unit`: `routerId` and hardware from `init_info`). When another unit, or a unit in factory state, answers at
  that address, neither is sent: another unit's session counts as none (never adopted), a stored password bound to
  another unit is refused (exit 4, no login attempt). An unbound one falls back to the other binding of the address;
  files from before 0.4.1 are accepted once by a set-up unit and bound then (run `xiaomi-router login` against the
  router at 192.168.31.1 with 0.4.1 before setting up a new unit there: a command served by a saved session binds only
  the session). An unbound `routers/<host>.password` is accepted once (it was written for that address); an unbound
  `admin.password` or keychain item falls back to the session's binding. When `init` saved nothing and another unit's
  password is stored for the address, its advice is to write the new password to `routers/<host>.password`, not to
  `login` (which would send the stored one); a refused `admin.password` gets the same advice, never "remove it".

**`lan set`**

- Refuses unless the router's own `web/setting/lannetset` page uses `set_lan_ip` (and `set_lan_dhcp` with
  `--dhcp-*`); the plan says so. That read and the DHCP read log in with the stored password even with `--dry-run`
  (`lan set --help`).
- Waits for the new address also through HTTP 5xx and non-JSON replies, through a second tunnel with `--via` /
  `--proxy-command`. A read-back that needs a login is "applied, not checked" (`verified: null`), not verified. Once the
  same `routerId` answers there, `routers/<old>.{password,stok,unit}` move to the new address (the default router's
  `admin.password` is copied with its binding `admin.unit`, and both stay; the old single-router `stok` goes).

**Read-only fixes (seen live)**

- `misystem/devicelist`'s top-level `mac` is the asking host's MAC, not the router's. The main router's MAC now comes
  from `xqnetwork/lan_info` in `devices`, `mesh`, `units` and `nearby`, so the main router's own Wi-Fi clients are
  listed under it (`mesh --clients` showed it with the caller's MAC and 0 clients).
- `units`: the MAC `init_info` `mesh_nodes` reports for an unconfigured unit nearby is not its sticker MAC; it is now
  `seen_mac` (text: `MAC*` with a footnote), never `lan_mac`. Labels still match it.

**Smaller**

- HTTP 5xx and non-JSON replies raise `NotReady` (a `RouterError`). The router's `msg` in errors is sanitised like
  other router text. Private files are fsynced before the rename.
- Docs: `docs/API-NOTES.md` "Setup endpoints" (call table, final form with `bw160`, key/IV, nonce, input rules, the
  wizard's multipart final call), README (English, zh-TW), skill, `llms.txt`, `CLAUDE.md`.

## 0.4.0 - 2026-12-14

Every way we used to tell units apart is now a command.

- `units [--all]`: one row per Xiaomi unit the router shows: label, role (main / satellite / standalone / factory),
  LAN MAC (the sticker MAC), WAN MAC, hardware, model, firmware, country, inited, WAN mode and address (main),
  backhaul (satellite: wired, or the band when the router names one, else `wireless`), and the unconfigured units
  `init_info` lists nearby (MAC, setup SSID, hardware, RSSI). Public `init_info` and `topo_graph` only; with a saved
  session also the LAN MACs (device list) and the main router's WAN, and it never logs in by itself (like the extras of
  `status`). `--all` reads every router in `routers.json`, each with its own session, and merges rows by LAN MAC; a
  router that does not answer is listed with its error. Without sessions a satellite that is also in `routers.json`
  shows twice (no MAC to merge on). The WAN MAC comes from `xqnetwork/wan_info` (unverified on RN06 2.0.83); when that
  call fails, `errors` says "WAN MAC not reported".
- `where [--iface IF] [--arp]`: run on any host. Finds the default gateway (macOS `route -n get default` /
  `ipconfig getoption IF router`, `arp -n`; Linux `ip -4 route`, `ip -4 neigh`; fixed argv, no shell), asks the
  gateway's public `init_info` (plain HTTP, 3 s, follows a factory unit's redirect to `router.miwifi.com`) and says
  which unit it is: label, LAN MAC, hardware, firmware, country, factory or set up. Not a Xiaomi router: the MAC vendor
  from the OUI table. `--arp` lists this host's ARP table with labels and Xiaomi OUIs (which MAC holds which IP, e.g. on
  a shared ISP segment). ARP cannot tell whether a unit is plugged into the ISP gateway or into a switch behind it.
- `label MAC NAME`, `label rm MAC`, `label list`: local names by MAC in `~/.config/xiaomi-router/labels.json` (dir 700,
  file 600, written by rename). Shown in `devices` (a LABEL column when any is set), `mesh` and `mesh --clients`,
  `units`, `where`, `whois` (JSON `label`). `units` finds a unit's label on its LAN or its WAN MAC; the other commands
  match the MAC they show (label the WAN MAC too for `where --arp`). Plain `mesh` reads node MACs for labels only when
  labels exist and a session is saved, without logging in.
- MCP: `units`, `where`, `label_list` (READ); `label_set`, `label_rm` (WRITE, the local file only; plan unless
  `confirm: true`). MAC arguments are checked against a pattern.
- `mesh` JSON nodes gain `mac` and `label`; topo_graph nodes gain `version` (empty on the BE3600 read live).
- Skill: field notes on identifying units (sticker MAC, WAN vs LAN MAC, ARP limits, fixed-IP ISP lines, factory
  units' open setup Wi-Fi).

## 0.3.2 - 2026-12-14

- `init router|wired-ap` on a factory unit now sends what the router's own first-run wizard sends, read from the wizard
  source (firmware 2.0.61). Not yet run on a real unit. In order: the wizard's own login (factory password, `init=1`,
  `privacy=1`: accepts Xiaomi's user agreement and privacy policy, as the wizard's checkbox does; one try, never
  retried), `misystem/set_location` and `set_language`, the WAN call, `misystem/vas_switch`, then the final call.
- The WAN call is `xqnetwork/set_wan_new` (the old `xqnetwork/set_wan` was a guess) with the wizard's fields for DHCP,
  static and PPPoE. PPPoE then waits up to 60 s on `misystem/pppoe_status` (connected, or the error code: 691 bad
  account or password, 678 no answer); `--no-wait-pppoe` skips the wait. A non-zero code stops before the final call,
  so the unit stays in factory state.
- The final call sends `update` as true/false like the wizard's checkbox.
- New `init` flags: `--country CODE` (default: the country code the router reports), `--language LANG` (default
  `en`), `--no-wait-pppoe`.
- `endpoints --init --fetch DIR`: saves `/init.html`, the scripts it loads and every chunk in the webpack manifest into
  a new directory (700, files 600), never run; at most 200 files / 64 MiB. `--grep` then searches the saved files.
- `endpoints --grep REGEX --chars N` (default 300, 20 to 5000): on long minified lines, one entry per match with N
  characters each side and the column (`line:col:`).
- Still unverified (public sources only): `--timezone`, the `wireless-relay` calls, and the post-init `wan static` and
  `lan set`.
- `lan set --dhcp-start/--dhcp-end` now sends `xqnetwork/set_lan_dhcp` with the LAN page's fields (lease time, limit,
  DNS and gateway options kept as the router reports them), as a GET like the page. Before, the range went to
  `xqnetwork/lan_dhcp`, which only reads, so it never changed. A range needs a /24.
- `lan set` sends `xqnetwork/set_lan_ip` as a GET like the router's page and waits up to 240 s for the restart that
  follows; the check also compares the DHCP range when one was given.
- `lan`: the DHCP range end is computed from `start` + `limit` (RN06 2.0.83 sends no `end`; it showed null).
- `wan static` and `lan set` are no longer marked UNVERIFIED: their calls match the router's own settings pages
  (`web/setting/wan`, `web/setting/lannetset`, read on firmware 2.0.83). Not yet run on a unit.

## 0.3.1 - 2026-12-14

- `devices`, `mesh --clients`, `watch`: read the router's `typeDict` when its keys are bracketed (`["mesh"] : 0`, as
  RN06 firmware 2.0.83 writes it). 0.3.0 missed that form, fell back to the old published mapping and showed wrong
  link types with a `?` (a wired NAS as `2.4G?`).

## 0.3.0 - 2026-12-14

From real use on a live router.

- `devices --find TEXT` (name, IP or MAC substring) and `devices --node NAME|IP`.
- `mesh --clients`: each node with its devices (via the radio MAC), node MAC, backhaul and signal; wired devices apart
  ("port not reported"); JSON too.
- `watch IP|MAC|NAME [--gone] [--wait SECONDS] [--interval SECONDS]`: waits for a device to appear or leave; exit 0, or
  1 on timeout. One session for all polls; the usual single re-login on a 401, then it stops. The limit is `--wait`
  because `--timeout` is the global per-request limit.
- `endpoints PAGE --grep REGEX [--context N]`: page code around matches. `stok=...` and long hex keys are masked
  unconditionally, in every output of `endpoints` (text and JSON), with tests.
- `wan`: mode in words, ISP-side gateway, link up/down, uptime when given; no PPPoE credentials.
- `status`: a `health:` line (firmware, uptime, WAN, mesh wired/wireless, devices online, port forwards, UPnP) with a
  valid session; the extra reads never log in.
- Several routers: per-router password files and sessions (`routers/<host>.password`, `routers/<host>.stok`; the
  default router still reads `admin.password` and keeps the single `stok`), `routers.json` registry with `routers
  list|add|rm` and `--router NAME|URL`, `credentials` lists every known router.
- `lan`, `mode` (standalone router vs mesh), `mesh` says when the router is not part of a mesh, `dhcp add --auto`.
- Writes (UNVERIFIED endpoints, public sources; plans warn): `wan static IP/MASK GW DNS...`, `lan set IP/PREFIX
  [--dhcp-start --dhcp-end]` (the address moves last; the new address is checked), `mesh scan|add|status`
  (endpoint names seen live in the router UI).
- `init status|router|wired-ap|wireless-relay|mesh-node`: the first-run wizard from the CLI (DHCP / static / PPPoE WAN,
  Wi-Fi merged or per band, admin password, LAN, timezone). Passwords from mode-600 files only, refuses an initialised
  router (`--force-reinit` for the first three), `--save-password`, `endpoints --init` for the factory pages.
  `--no-mesh-autojoin` and `mesh remove` are not implemented (no endpoint seen).
- First-run wizard, from the router's own `init.js` (firmware 2.0.61): `init router` / `wired-ap` send
  `misystem/set_router_normal` / `set_router_lanap_init` with the wizard's exact fields (nonce, `oldPwd`, AES `newPwd` /
  `newPwd256`, `routerPwd`); pure-Python AES-128-CBC checked against NIST vectors and `openssl`; the wizard's admin
  password rule; `--router-name`, `--auto-upgrade`. `--lan` is refused (the form has none): use `lan set` after.
  WAN static / PPPoE, timezone and relay calls are marked `[UNVERIFIED]` in the plan.
- `--host-header NAME` (auto `router.miwifi.com` after a factory unit's redirect), `--via SSH_DEST` and `--proxy-command
  CMD` (`%h %p`) for routers only another machine can reach.
- The port-forward and DHCP API module (xqsystem / xqnetwork) is read from the router's own NAT / LAN page.
- Discovery: `candidates`, `nearby [--xiaomi] [--open]`, `whois`, `ports`, `topology` (and the MCP tools).
- Runbook "Add a router for three Macs" in the README (en, zh-TW) and the skill.
- MCP: `mesh_clients`, `watch` (timeout at most 170 s), `endpoints_grep`, and `find` / `node` on `devices`.

## 0.2.1 - 2026-12-14

- `devices`: the `type` to connection mapping is read from the router's own home page (`typeDict`: mesh 0, wired 1,
  2g 2, 5g 3, 5gGame 4, 5g2 5, 6g 6, guest 7, mlo 8, iot 9 on RN06 2.0.83) instead of the old published table (which
  showed Ethernet clients as 2.4G and 5G clients as guest). Cached per router and firmware in `typedict.json` (600);
  without a `typeDict` the old mapping is used and marked `?` / `connection_source: "published"`. Requests send
  `mlo=1` like the page.
- `devices`: NODE column and `node`, `node_ip`, `node_match` in JSON: the mesh node a wireless device is attached to,
  from `parent` (a node radio MAC) matched to the satellites' own entries (first five octets, then nearest last octet;
  `unsure` when two are equally near). Wired devices show `-`. `is_ap` is true for any `isap` other than 0 (satellites
  report 8).
- docs/API-NOTES.md: `devicelist` verified live, with `typeDict`, `mlo` and the node matching.

## 0.2.0 - 2026-12-14

Presentation, agent skills, and a hardening pass after an independent review.

- Demo media: `docs/assets/demo.gif` / `.mp4` (vhs, the real CLI against the test suite's fake router with invented
  data), `agent-demo.gif` / `.mp4` and `agent-demo.zh-TW.*` (a scripted agent session, clearly a simulation),
  `social-preview.png`. Recipes and tool versions: `docs/assets/demo/README.md`.
- Skills (`skills/`): `xiaomi-router` and `home-network-port-forward` in the Agent Skills format, with
  `install.sh` / `install.ps1`.
- README rewritten (badges, demo, agent prompt, MCP config for Claude Code / Cursor / Antigravity, safety), README in
  Traditional Chinese (`README.zh-TW.md`), `llms.txt`, `AGENTS.md` / `CLAUDE.md`.
- Login: the refusal record is keyed by credential source and a SHA-256 fingerprint of the password (never the
  password), independent of the router address; default ports and a trailing dot in the host are folded. One record per
  source and password. An unreadable or truncated `login-refused.json` fails closed. Records are written by rename.
- Login: attempts are serialized across processes with a lock file; after the lock, a session another run saved is used.
  Parallel runs make one attempt.
- Login: a request that got no reply is recorded as pending and not retried automatically; `login --retry-stored` tries
  the stored password once more. A 5xx or non-JSON reply is no verdict on the password: not recorded, still no retry in
  the same run.
- Writes: the read-back compares the whole table before and after (`portfwd add|rm`, `dhcp add|rm`); anything else
  that changed is `NOT VERIFIED`. A failure after a request went out returns `applied: true`, `verified: false` and
  the error (CLI and MCP) so it is not applied twice.
- Keychain: a read-back mismatch deletes the item. Control characters in names from the router are replaced before
  printing (also UPnP mappings, status fields). `credentials` reports automatic login off for a password file that is
  empty, readable by others or not UTF-8. `TOKEN_RE` uses `fullmatch`; an invalid-URL error never echoes the token path.
  `_int` handles overflow. A non-UTF-8 password file reports "not valid UTF-8", not a byte.
- Tests: the apply-time port guard, a real subprocess MCP check, every write tool without `confirm`, a literal
  `security -i` input check, the demo shim, the skills' frontmatter, `skills/install.sh`.
- The fake router's mesh nodes are named `mesh_node_000N`.
- Not done: tying MCP `confirm` to a digest of the plan (the plan is recomputed on `confirm: true`; the agent
  instructions require showing it first).

## 0.1.0 - 2026-12-14

First release, grown from an earlier single-file prototype.

- `status` and `mesh` without login (`xqsystem/init_info`, `misystem/topo_graph`); `status` adds uptime, CPU,
  memory and devices online when a session is saved.
- `login`: the MiWiFi nonce login (sha256 when `newEncryptMode` is 1, else sha1), one request per run, never retried.
  Password from `~/.config/xiaomi-router/admin.password` (a password manager or a 600 file), else the macOS
  keychain (`login --save-to-keychain`), else typed. `login --forget`, `credentials status`, `stok-from-safari`,
  `logout`.
- Automatic login: a command that needs a session and has none, or gets code 401, logs in once with the stored
  password and repeats the request once. A refused stored password is recorded (`login-refused.json`) and not tried
  again until it changes.
- Reads: `devices`, `wan` (no PPPoE password), `wifi` (no Wi-Fi passwords), `portfwd list`, `dhcp list`, `upnp status`.
- Writes with plan, confirmation (`--yes` / typed y / `--dry-run` / exit 3) and read-back: `portfwd add|rm|apply`
  (`--no-apply` batches; applying restarts the router firewall for about 20 s), `dhcp add|rm`, `upnp on|off`,
  `reboot` (waits for the router to go down and answer again).
- The session token file `stok` stays one line, as the earlier prototype reads it; `stok.router` records which
  router it belongs to (with a hash of the token, so a token the prototype rewrote counts for the default router).
- After `redirect_apply` the read-back waits up to 30 s for the router to answer again (firewall restart).
- `endpoints`: lists the `api/...` paths pages of the router's own web UI reference.
- `mcp`: stdio MCP server with the same actions as READ/WRITE tools; writes apply only with `confirm: true`.
- Offline tests against a fake router (`tests/run_offline.sh`, Python 3 and 3.8).
