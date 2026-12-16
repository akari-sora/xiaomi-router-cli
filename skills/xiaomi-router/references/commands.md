# Commands and output

All commands accept `--json`. Without a session, the public reads work (`status`, `mesh`, `candidates`, `mode`,
`init status`, `units` with fewer fields; `units` never logs in), and `where` / `label` need no router session; the
rest log in once automatically.

| Command | What you get | Notes |
|---|---|---|
| `status` | model, firmware, country, login hash, mesh size; with a session also uptime, CPU, memory, devices online and a `health:` line (JSON: `health`, `summary`) | no login |
| `mesh` | nodes: name, IP, model, role (main / satellite), link (wired / wireless), clients | no login |
| `credentials status` | where a login would take the password from, whether a session exists, whether automatic login is on | never shows the password |
| `devices [--find TEXT] [--node NAME\|IP]` | name, MAC, IPs, connection (wired / 2.4G / 5G / 6G / guest / mesh, mapped from the router's own page; a trailing `?` and `connection_source: "published"` mean the old published mapping was used), `node` (the mesh node a wireless device is attached to; a Wi-Fi client with an empty `parent` is on the main router, `node_match: "main"`; `-` / null for wired; `NAME?` or `unsure` when ambiguous), time online, `vendor` (JSON) | |
| `wan` | type, address, gateway, DNS, status (0: no address yet), `connected`, `port` {`link`, `speed_mbps`} (text `port:`; the physical link) | no PPPoE password |
| `wifi` | SSID, on/off, band, channel, bandwidth, encryption, hidden | no Wi-Fi passwords, only whether one is set |
| `api ENDPOINT [KEY=VALUE ...]` | the reply of one GET, every secret masked (JSON: `endpoint`, `params`, `reply`, `masked`, `known_read`) | only known read endpoints with their own parameters (docs/API-NOTES.md "0.5.0 endpoints"); anything else exit 2, nothing sent. `--i-know-this-is-read-only` is for a person who checked the endpoint: do not add it yourself |
| `diag export FILE` | masked snapshot of 17 read endpoints into a new file (600); `errors[]` lists endpoints that answered an error | `--dry-run` reads and writes nothing |
| `firmware [check]` | `installed`, `update_available`, `version`, masked `reply` | never upgrades |
| `audit` | `status` (worst item), `summary` {`pass`, `warn`, `fail`, `skip`}, `items[]` {`id` wifi_chip / firmware / upnp / port_forwards / wifi_security / unknown_devices / wan, `status`, `title`, `hint`, `evidence[]`}, `scope`; exit 1 when an item is FAIL | read-only; `wifi_chip` is a table lookup by hardware code (unknown = SKIP; any MediaTek row = WARN, firmware only); a failed read is SKIP, never PASS; not an attack detector |
| `audit fix [--only upnp,unknown_devices] [--block MAC]` | write: `plan[]`, `results[]` {`action`, `applied`, `verified`}, `not_sent[]`, `after` {item: status}, `notes[]` | every sub-plan (TARGET UNIT, requests) shown before one confirmation; stops at the first write that fails or is not verified; `upnp off` when UPnP is on, `block` only for a named MAC that is unknown now (else exit 2, nothing sent); never touches firmware, Wi-Fi security, port forwards, WAN |
| `audit --notify-url-file F [--watch SECONDS]` | `notify[]`: baseline recorded / posted / nothing new | POSTs new unknown devices and new FAIL items; state `audit-state.json` (600) moves only after a post succeeded; the URL comes from a 600 file, never argv, never printed or saved; no redirects; `--watch` (>= 10 s) runs until interrupted, exit 4 when the session expires (ask a person to `login`) |
| `led [status\|on\|off]` | `led` true / false; on/off is a write | partly inferred call |
| `block [list]`, `block MAC`, `unblock MAC` | `blocked[]` {`mac`, `name`, `ips`}; block / unblock are writes (`xqsystem/set_mac_filter wan=0/1`, read back from `authority.wan`) | refused for this host's MAC and mesh nodes; offline device: `verified: null` |
| `wifi set [--band 2g\|5g\|all] [--ssid N] [--password-file F] [--hidden on\|off] [--radio on\|off] [--band-steering on\|off] [--allow-no-wifi] [--from-wifi]` | write: plan shows `POST xqnetwork/set_all_wifi ...` with `pwd<N>=<kept ...>` / `<new, from F>`; a split with a change shows two requests (`(1: split)`, `(2: the change ...)`) and `result` is then `{split: {...}, change: {...}}`, each with `need_confirm` when the router asked for the DFS wait (one request: `result.need_confirm`); nothing to change: `plan: null`, `applied: false`, nothing sent | every Wi-Fi client drops (twice for a split with a change); exit 2 when this host is on that Wi-Fi unless `--from-wifi`; `--radio` needs one `--band`, and `--band-steering off` when band steering is on; refused: a radio off while a satellite has a wireless or unknown backhaul, every radio off without `--allow-no-wifi` from a host listed as wired, a name / password / hidden change on a radio that is or goes off; a failure after request 1 reports `applied: true` |
| `admin-password set --new-password-file F` | `--dry-run`: the plan (`[NOT SENT]`); without it: exit 1, `error` "refused" | never sends `set_name_password` |
| `config backup FILE [--keys K1,K2]` | `file`, `bytes`, `keys` (the items the router's page offers) | a write: plan, then `--yes` (exit 3 without); the file holds passwords; never read it |
| `bandwidth`, `bandwidth test` | `down_bytes_s`, `up_bytes_s`; test (write): `result.download_test`, `result.upload_test` | the test saturates the line |
| `qos [status]` | `enabled`, `mode`, `band`, `devices` | |
| `portfwd list` | single-port and port-range rules: name, protocol, external port, destination IP:port | |
| `portfwd add NAME PORT\|A-B IP [--to PORT] [--proto ...] [--no-apply]`, `portfwd rm PORT\|A-B` | write; a range `A-B` maps to the same ports (`add_range_redirect`, the router's own 2.0.61 page call, verified live on RN06 2.0.61; `--to` refused). Refused before sending: overlap with any rule for the same protocol, a listed rule it cannot read, an IP outside the router's LAN (or the router's own, the network or broadcast address), port 0. `rm` takes a range by its first port; a port inside a range is refused; a port that starts a single rule and a range needs `--proto` or `A-B` | MCP: `port_end` |
| `dhcp list` | reservations MAC -> IP | |
| `upnp status` | on/off and the mappings devices opened | |
| `endpoints [PAGE...] [--grep REGEX --context N --chars N] [--init --fetch DIR]` | debug: `api/...` paths a router web page references; `--grep` prints code around matches (`--chars N` on long minified lines); `--init --fetch DIR` saves the factory wizard's page, scripts and chunks into a new directory, never run | tokens (`stok=`), long hex keys and quoted values under pass / pwd / psk / token / secret / key names always masked |
| `mesh --clients` | nodes with their devices; MAC, backhaul, signal; wired devices listed apart (port not reported) | login |
| `watch TARGET [--gone] [--wait N] [--interval N]` | waits for a device to appear/leave; exit 0, or 1 on timeout | one session, one login at most |
| `track TARGET... [--for N] [--every N]` | `devices[]`: `connected_since`, `reconnects[]` {`time`, `after_s`}, `gaps_s`, `period` {`seconds`, `regular`, `within_s`, `close`, `of`}, `gone[]`, `links_seen`, `no_timer`, `reads_without_timer`, `ambiguous`, `summary`; `events[]` (also live on stderr); `note`; `error` and exit 1 when no target was seen | one session, one login at most; a new connection is a reconnect or a roam; a name matching two devices exits 2 |

## Write output (`--json`)

```json
{"plan": {"summary": "...", "requests": ["POST xqsystem/add_redirect ..."], "note": "WARNING: ..."},
 "applied": false, "verified": null, "dry_run": true}
```

- `--dry-run`: `dry_run: true`, nothing sent, exit 0.
- No `--yes`, no terminal: `error: "confirmation needed..."`, exit 3.
- Applied: `applied: true`, `verified: true|false`, `check` says what the read-back found.
- Failed after a request went out: `applied: true`, `verified: false`, `error` set. Do not repeat the write.

## Examples

```bash
xiaomi-router --no-input --json portfwd add mail-smtp 25 192.168.31.25 --dry-run
xiaomi-router --no-input --json portfwd add mail-smtp 25 192.168.31.25 --yes
xiaomi-router --no-input --json portfwd rm 25 --yes
xiaomi-router --no-input --json portfwd add vms 40000-40010 192.168.31.50 --dry-run   # a range: same ports, no --to
xiaomi-router --no-input --json portfwd rm 40000 --yes                               # a range, by its first port
xiaomi-router --no-input --json dhcp add 02:00:00:00:00:25 192.168.31.25 --name mail-server --yes
```

## Several routers, discovery, setup

| Command | Notes |
|---|---|
| `--router NAME\|URL`, `routers list\|add NAME URL\|rm NAME` | names in `routers.json`; each router has its own `routers/<host>.password` and session |
| `lan [set IP/PREFIX --dhcp-start N --dhcp-end M]` | `set` moves the admin address and restarts the router (calls from its own LAN page, fw 2.0.83, verified live on an RN06): tell the person first; `--dhcp-*` only with a /24 |
| `wan static IP/MASK GATEWAY DNS...` | changes the WAN: internet and session may drop (call from its own WAN page, fw 2.0.83, not yet run) |
| `wan port [auto\|fixed N\|all-lan]` | the WAN port role (JSON `wan_port` {`mode`, `mode_name`, `port`, `label`}, `ports[]` {`port`, `label`, `speed`, `service`}); a change restarts the router's network and moving the WAN to this host's port cuts it off (fixed N verified live on RN06 2.0.61). On a static-IP line auto-sensing never picks a WAN: use `fixed N`, and `init --wan static` needs `--wan-port N`. MCP `wan_port_get` / `wan_port_set` |
| `mode` | standalone router vs mesh main router vs relay / AP |
| `candidates`, `nearby [--xiaomi] [--open]`, `whois IP\|MAC\|NAME`, `ports`, `topology` | read-only discovery |
| `units [--all]` | one row per unit (JSON `units[]`: `label`, `role` main / satellite / standalone / factory / nearby, `name`, `ip`, `lan_mac` + `lan_mac_source` (main: `xqnetwork/lan_info`; never devicelist's top-level `mac`, which is the asking host's), `seen_mac` + `seen_mac_source` (a unit nearby: the MAC `init_info` `mesh_nodes` reports, NOT its sticker MAC; text: `MAC*` with a footnote), `wan_mac_guess` (an RN06 factory unit: 44:F7:70:70 + the 4 hex digits ending its setup SSID, a guess), `vendor`, `wan_mac`, `wan_link`, `wan_speed_mbps`, `hardware`, `model`, `firmware`, `country`, `inited`, `mode`, `wan_mode`, `wan_ip`, `backhaul`, `parent`, `ssid`, `rssi`, `router`); `session` none / valid / expired. Never logs in: MACs and WAN need a saved session. `--all`: every router in `routers.json` (`routers[]` with `error` / `exit_code` for one that failed), merged by LAN MAC (or seen MAC) |
| `where [--iface IF] [--arp] [--probe]` | on this host: `gateway` {`ip`, `iface`, `mac`, `label`, `vendor`, `registry_name`, `kind` xiaomi / isp-router / isp-or-home-gateway / home-router / unknown, `kind_note`}, `xiaomi`, `unit` {`hardware`, `firmware`, `country`, `inited`, `factory`, `lan_mac`, `label`} from the gateway's public `init_info`; `--probe`: `probe` {`http` {`status`, `server`, `title`, `redirect`}, `upnp` {`answered`, `server`, `location`, `description`}}; `--arp`: `arp[]` {`ip`, `mac`, `iface`, `label`, `xiaomi`, `vendor`, `gateway`}. ARP cannot tell "plugged into the ISP gateway" from "into a switch behind it" |
| `oui MAC`, `oui update` | `vendor`, `prefix`, `registry` (MA-L / MA-M / MA-S), `source` (ieee / built-in), `local`, `multicast`; update: `counts`, `entries` | the cache is `cache/oui.tsv` |
| `probe IP [--for N]` | `iface`, `tries`, `unknown_tries`, `spacing_s`, `macs` (more than one: two hosts on one address), `outages[]` {`since`, `until`, `seconds`}, `longest_s` | root (clears ARP); otherwise exit 2 with the `sudo` command; no router |
| `listen [--iface IF] [--seconds N]` | `sources[]` per MAC: `vendor`, `label`, `frames`, `kinds` (lldp, cdp, stp, dhcp-client, dhcp-server, pppoe-server, pppoe-client, arp, ssdp, mdns, ipv6-router, llc-xid), `ips`, `lldp`, `cdp`, `stp`, `dhcp`, `pppoe`, `vlans`, `unknown_ethertypes[]` {`ethertype`, `frames`, `per_s`}, `notes[]` | root (tcpdump); otherwise exit 2 with the `sudo` command |
| `scan [--wait S]` | `responders[]`: `ip`, `mac`, `label`, `vendor`, `name`, `model`, `found_by` (mdns, ssdp), `services`, `hosts`, `ssdp` | no root, no login |
| `modem [--iface IF]` | `addresses[]` {`ip`, `route`, `answered`, `status`, `title`, `server`}, `alias_commands` {`macos`, `linux`} {`add`, `remove`} | prints the commands, never runs them |
| `label [list]`, `label MAC NAME`, `label rm MAC` | local names by MAC in `labels.json` (600); shown by `devices`, `mesh`, `units`, `where`; `units` matches a unit's LAN or WAN MAC, the others the MAC they show (label the WAN MAC too for `where --arp`); `--dry-run` writes nothing |
| `mesh scan`, `mesh add MAC`, `mesh status` | add an unconfigured node from the main router |
| `dhcp add MAC --auto` | the next free address outside the DHCP pool |
| `lan set IP/PREFIX [--dhcp-start N --dhcp-end M]` | refuses unless the router's own `web/setting/lannetset` page uses `set_lan_ip` (and `set_lan_dhcp` with `--dhcp-*`); that page read and the DHCP read log in with the stored password even with `--dry-run`. Refuses a subnet that overlaps the WAN subnet. The plan says whether this run can reach the new address (`REACH:`; with `--via` it reads the jump host's addresses). `set_lan_ip` is sent once, never after a new login. Waits for the new address (through any non-200 reply; a second tunnel with `--via` / `--proxy-command`; stops when another routerId answers, before sending it the session); `verified: null` ("applied, not checked") when the read-back needs a login; moves `routers/<old>.{password,stok,unit}` to the new address when the same `routerId` answers (`admin.password` and `admin.unit` are copied and stay). Never bare while two units share an address: `--via` and `--expect-router-id` |
| `init status`, `init router\|wired-ap\|wireless-relay\|mesh-node` | first-run wizard for a factory unit; passwords only from files (admin: 10-63 ASCII, no spaces, 3 of lower/upper/digit/symbol; Wi-Fi: 8-63 ASCII, no spaces, 10+ and 3 classes when `complexPwd` or `wifi_complexPwd` is 1; SSID at most 28 bytes; `--country` must be in `xqsystem/country_code`). Reads key/iv from the factory unit's own wizard script (`/static/js/init.<hash>.js`) and refuses before sending anything when they are not the wizard's. `init router` / `wired-ap` send the wizard's own calls (factory login, `--country` / `--language`, `check_wan_type` (bw160 "1" unless 160 MHz unsupported; `--no-bw160`), `set_ps_service` opt=clean, `set_wan_new`, PPPoE wait unless `--no-wait-pppoe`, `vas_switch` (a refusal is a warning), final call; 50 s per call, 90 s final; then waits for `inited` 1 up to 90 s + `cac_time`), read from firmware 2.0.61 source (router mode with a DHCP WAN verified live on a factory RN06, the other modes and WAN types not yet run); `--timezone`, relay and mesh-node are UNVERIFIED. **One factory login per unit**: a record per `routerId` in `~/.local/state/xiaomi-router/init-started/` refuses a second `init`; one `init` at a time. Stopped before the final call: `--resume` continues with the kept wizard token (no factory login). The final call refused with the unit still at `inited` 0: nothing changed, factory login used up (factory reset or owner-approved `--init-was-interrupted`). After a final call that may have been taken: never again, the admin password is probably the new one, `login`. `--save-password` saves (bound to the routerId) as soon as the final call is sent, takes it back on a refusal, and refuses to replace a stored password (`--replace-password-file`). Follows the final reply's `ip` when the unit moves its LAN. Timeout at least 600 s. `--force-reinit` is refused. Always `--dry-run`, show the plan (it changes the Wi-Fi name and password: tell the person), then `lan set` for the subnet |
| `--host-header NAME`, `--via user@host`, `--proxy-command "CMD %h %p"` | reach a factory unit (auto `router.miwifi.com`) or a router only another machine can reach. Prefer `--via` / `--proxy-command` to a loopback port forward: through one, a set-up unit answers only with `--host-header <its LAN address>` (HTTP 502 / 400 otherwise; the error names the address when the CLI learned it), and after `lan set` the forward must be re-pointed to the new address |
| `--expect-router-id ID` | refuse, before any login or change, unless the unit answering reports this `routerId` (`init status` shows it); every write plan names its `TARGET UNIT`. MCP: `lan_set` takes `expect_router_id` |

### Runbook: add a router for three Macs

1. Physical: WAN port to the switch/modem for the new WAN, never into the mesh's LAN; factory-reset a unit that joined a mesh.
2. `init status` says `factory`; next to an existing router at 192.168.31.1 follow docs/RUNBOOK-NEW-UNIT.md; then `init router --ssid ... --wifi-password-file ... --admin-password-file ... --save-password --replace-password-file` (`--dry-run` first; secrets are files the person creates), then `lan set 192.168.50.1/24` and `wan static IP/PREFIX GW DNS` (`lan set` verified live, `wan static` not yet run: dry run, ask).
3. `routers add NAME http://192.168.50.1`; verify with `wan`, `lan`, `mode`, `ports`.
4. `dhcp add MAC --auto --name NAME` for each Mac, then `portfwd add ... --dry-run` for VM ports (ask before `--yes`).
