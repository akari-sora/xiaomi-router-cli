---
name: xiaomi-router
description: Operate a Xiaomi (MiWiFi) router from the terminal with the `xiaomi-router` CLI or its MCP server - status, firmware check, mesh nodes, devices, WAN, Wi-Fi name / password, a security check (audit), port forwarding, DHCP reservations, UPnP, blocking a device, LED, backup, reboot - and identify any network (gateway kind, bridged ISP line, MAC vendors, mDNS / SSDP devices, layer-2 survey). Use for Xiaomi router, MiWiFi, BE3600, RN06, 192.168.31.1, "open a port on my router", port forward, DHCP reservation, "who is on my network", "is my router secure", "security check", "which unit is which", "change the Wi-Fi password", "block this device", "what is my gateway / modem", mesh satellite, UPnP, "restart the router", or when `xiaomi-router` or its MCP tools appear. Covers login rules that avoid locking the admin account, plan / confirm / verify for writes, and what never to do.
license: MIT
compatibility: Needs Python 3.8+ and a machine on the router's LAN (the web API is LAN-only). No third-party packages. macOS keychain is optional.
metadata:
  repo: https://gitlab.com/aa22396584/xiaomi-router-cli
---

# Xiaomi router through `xiaomi-router`

`xiaomi-router` (alias `xr`) is a stdlib-only Python CLI and stdio MCP server for MiWiFi routers. Run it as `xiaomi-router`
(installed or on PATH) or `bin/xiaomi-router` from the repository. Global options work before or after the command:
`--json`, `--no-input`, `--yes`, `--dry-run`, `--router URL` (default `http://192.168.31.1`, or `$XIAOMI_ROUTER_URL`).

Always pass `--no-input` and `--json` when you drive it as an agent, so nothing waits on a prompt and you can parse results.

## Rules that protect the router

1. **One login, never a retry.** The router locks the admin login after repeated wrong passwords (public projects
   report four failed logins in a row trigger a temporary lockout). Commands log in by themselves, once, with the
   stored password. Exit code 4 means "no session or refused": stop and tell the person. Do not loop, do not try
   another password, do not guess.
2. **You never see or ask for the password.** It lives in `~/.config/xiaomi-router/admin.password` (mode 600) or the macOS
   keychain. `credentials status` tells you whether a stored password exists and whether automatic login is on.
   If none is stored, a person runs `xiaomi-router login` in a terminal. Do not ask for the password in chat.
3. **Never print or relay secrets, never dump raw replies.** Wi-Fi and PPPoE passwords are never shown by the tool;
   do not work around that. `misystem/newstatus` (and `wifi_detail_all`, `pppoe_status`) carry passwords in clear: to
   read any endpoint use `api ENDPOINT` (or MCP `api_get`), which masks every secret, never curl or a raw request.
   `api` sends only known read endpoints (this firmware also writes through harmless-looking GETs); never add
   `--i-know-this-is-read-only` on your own. `diag export` writes a masked snapshot for support. Session tokens
   (`stok`) are secrets too. A `config backup` file
   holds the router's passwords: never open, print or send it.
4. **There is no reset, shutdown or firmware-upgrade command, and you must not build one** from raw HTTP; `api`
   refuses calls that change the router or act (including `login`).
5. Stay on the LAN address the person gave you. `--router` points at the main router or a satellite; a satellite's
   `status` and `mesh` describe that node only.

## First look (no login needed)

```bash
xiaomi-router --json status     # model, firmware, mesh size; with a session also a one-line `health` summary
xiaomi-router --json mesh       # main router and satellites
xiaomi-router --json credentials status
```

Router unreachable (exit 6): you are probably not on its LAN, or the address is wrong. Say so; do not scan the network.

## Several routers and first-time setup

`--router NAME|URL` picks the router (`routers list` shows the names). Each router has its own session and password
file, so never reuse one router's credentials for another. For a factory-state unit, `init status` and `candidates` say
what is there; `init router|wired-ap` sends the router's own wizard calls (from firmware 2.0.61 source; router mode with a DHCP WAN verified live on a factory RN06, the other modes and WAN types not yet run; it logs in with the factory password, one try, and accepts Xiaomi's user agreement and privacy policy like the wizard's checkbox). A unit gets one factory login: `init` records it (by `routerId`, in `~/.local/state/xiaomi-router/init-started/`, whatever config dir or address spelling) and refuses a second run on that unit. Stopped before the final call: `--resume` (same arguments) goes on with the kept wizard token, no new factory login. Never pass `--init-was-interrupted` without the owner's approval; after a "final call was refused (code N), nothing changed" it is the only way short of a factory reset; after any error that says "do not run init again", log in with the new admin password instead. Run `init` in the background with a timeout of at least 600 s and never stop it. Every factory unit is `192.168.31.1`: `init` never sends a stored password or session there; a stored password or session bound to another unit (`routerId`), or any of them at a unit in factory state, is not sent (exit 4); an unbound one is never sent to `192.168.31.1` until the person runs the `login` the error prints. Every write plan starts with `TARGET UNIT` (routerId, hardware, name): read it, and pass `--expect-router-id ID` (from `init status`) whenever two units can answer at one address. **A new unit next to an existing Xiaomi router at 192.168.31.1, through a jump host: follow docs/RUNBOOK-NEW-UNIT.md step by step** (bind the existing router's credentials with `login` first; `--via` on every command for the new unit; `--dry-run` pre-flight; `--save-password --replace-password-file`; a temporary alias on the jump host before `lan set`; never a bare `lan set`). `wan static` and `lan set` send what the router's own settings pages send (firmware 2.0.83; `lan set` verified live, `wan static` not yet run; `lan set` restarts the router). `init --timezone`, `wireless-relay` and `mesh add` are **unverified**. Always
`--dry-run`, show the whole plan, get a yes, and check each step afterwards. They read passwords only from mode-600
files that the person creates; never put a password in a command line or in chat. The runbook "Add a router for three
Macs" is in [references/commands.md](references/commands.md).

## Identify units (no login)

`units` lists every unit the router shows, one row each: label, role (main / satellite / standalone / factory),
LAN and WAN MAC (with a saved session), hardware, firmware, country, WAN (main), backhaul (satellite) and the
unconfigured units nearby; `units --all` covers every router in `routers.json`. `where [--arp]` runs on the machine in
question and says which unit is its gateway (factory or set up), or the vendor when it is not a Xiaomi router; it asks
only that machine's own gateway. `label MAC NAME`, `label rm MAC`, `label list` keep local names (a file on this
machine; nothing is sent to a router). Field notes:

- Name units by their sticker (LAN) MAC, not by IP: label each once (`label MAC A`). The setup Wi-Fi ends with the
  sticker MAC's last digits. The MAC `units` shows for an unconfigured unit nearby (`seen_mac`, `MAC*`) is what
  `init_info` reports, not the sticker MAC (live: another last octet); the main router's own MAC comes from
  `lan_info`, never from the device list's top-level `mac` (that is the asking host's).
- The WAN MAC differs from the LAN MAC; it is what the ISP side sees in ARP. `units` finds a label on either MAC;
  `devices`, `mesh` and `where` match the MAC they show, so label the WAN MAC with the same name as well.
- ARP (`where --arp`) shows who owns an IP, not whether a unit is plugged straight into the ISP gateway or into a
  switch behind it: ask the person for the physical wiring.
- On a fixed-IP ISP line where the ISP gateway does the dialling, every device behind it uses its own static IP
  (`wan static`), not PPPoE.
- A factory unit broadcasts an OPEN setup Wi-Fi (`<hardware>_minet_<id>`) and nearby phones or Macs may join it by
  themselves: that shows up as unexpected clients, not as cables.

## Identify the network (any router, any ISP)

- `where --probe`: the gateway's kind. A Xiaomi unit; another home router (vendor); or an **ISP-side router**
  (Ericsson / Redback, Juniper, Nokia / Alcatel-Lucent, or Cisco / Huawei / ZTE / unknown at a non-home address): then
  the ISP line is bridged and the modem is a layer-2 device ARP cannot see. `--probe` reads the web title, `Server`
  and the UPnP description, without credentials.
- `oui MAC` (vendor, local / multicast flags); `oui update` once loads the IEEE registries so every vendor guess uses
  them (one HTTPS download from standards-oui.ieee.org: ask first on a metered line).
- `scan`: mDNS / SSDP responders (name, model, vendor). `modem`: well-known modem addresses, and the temporary-address
  commands to reach a bridged modem (print them for the person; do not run them).
- `listen --seconds N` needs root (tcpdump). Without root it exits 2 and prints the `sudo` command: give that to the
  person; do not run sudo yourself unless they asked. It shows LLDP / CDP neighbours, STP root, DHCP requests (a router
  WAN port on DHCP, e.g. an unconfigured unit), PPPoE servers (the ISP side), unknown ethertypes with their rate.
- For an RN06 factory unit, `units` shows `wan_mac_guess` (a guess from two units): label it to spot the unit in
  `where --arp` / `listen`.

## Reads (log in automatically)

`devices` (`--find TEXT`, `--node NAME|IP`; a Wi-Fi client with an empty parent is on the main router's radios), `mesh --clients`, `wan` (with the WAN port's link and speed), `wifi`, `portfwd list`, `dhcp list`, `upnp status`, `firmware check` (never upgrades), `audit` (security posture: Wi-Fi chip by hardware code, firmware, UPnP, port forwards, Wi-Fi encryption, unknown devices, WAN port role; PASS / WARN / FAIL / SKIP; posture only, not an attack detector; `audit fix --dry-run` then show the plan before `--yes`; it blocks only devices named with `--block`), `led`, `block list`, `bandwidth`, `qos`, `api ENDPOINT [K=V]` (masked), `endpoints` (debug; `--grep [--chars N]` masks tokens; `--init --fetch DIR` saves a factory unit's wizard files), `watch IP|MAC|NAME [--gone] [--wait N]` to wait for a device to appear or leave (one session, one login at most; keep `--wait` under 170 s in MCP), and `track DEVICE CONTROL [--for N]` for a device that keeps dropping (new connections from the router's timer, the gaps, a fixed period or not; `sudo xiaomi-router probe IP` next to it tells a roam from a drop; the steps are in references/troubleshooting.md). Output fields and examples:
[references/commands.md](references/commands.md).

## Writes: plan, confirm, verify

Writes are `portfwd add|rm|apply`, `dhcp add|rm`, `upnp on|off`, `reboot`, `wifi set`, `led on|off`, `block` /
`unblock`, `bandwidth test` (and the setup writes above). `admin-password set` only plans (`--dry-run`): tell the
person to change it on the router's page. Follow this order every time:

1. **Plan**: run the command with `--dry-run --json --no-input`. It reads the router, refuses conflicts (port already
   forwarded, MAC or address already reserved, rule missing) and prints every request it would send. Nothing is sent.
2. **Show the person the plan** in plain words: what changes, the address and port, and any `note` (see below).
3. **Ask, and wait.** A write needs an explicit yes from the person for this specific change. A general "go ahead and
   fix my network" is not a yes for opening a port to the internet.
4. **Apply**: the same command with `--yes` instead of `--dry-run`.
5. **Verify**: read `verified` in the output. `verified: true` (exit 0) means the router was read again and shows the
   change and nothing else changed. `NOT VERIFIED` (exit 1) means look with a read command before doing anything else;
   if `applied` is `true`, the router may have changed, so do not apply again.

Exit 3 with `--no-input` and no `--yes` means "confirmation needed": the plan is in the output; that is the safe outcome.

### Port forwarding

- `portfwd add NAME PORT|A-B IP [--to PORT] [--proto tcp|udp|both] [--no-apply]` (a range `A-B` goes to the same ports:
  no `--to`; refused when it overlaps a rule for the same protocol or the IP is outside the router's LAN)
- `portfwd rm PORT|A-B [--proto ...] [--no-apply]` (removes only rules that exist, by their external port; a range by its
  first port; a port inside a range is refused)
- `portfwd apply`
- **Applying restarts the router firewall.** Connections through the router (SSH, VPN, calls, downloads) drop for about
  20 seconds, and the read-back waits up to 30 s for the router. Warn the person before `--yes`, and do not start long
  transfers or remote sessions through the router at that moment.
- Several changes: pass `--no-apply` to each `add` / `rm`, then one `portfwd apply`.
- Decide whether the port should be open at all first: see the `home-network-port-forward` skill. Prefer a tunnel or VPN
  for admin services (SSH, databases, web admin pages, remote desktop).
- The target should be a device with a DHCP reservation (`dhcp list` / `dhcp add MAC IP`), or the rule will break
  when the device gets another address.

### DHCP reservations, UPnP, reboot

- `dhcp add MAC IP [--name NAME]`, `dhcp rm MAC`: the device gets the address at its next renewal.
- `upnp on` lets LAN devices open WAN ports by themselves; turning it on is a security decision, ask first.
  `upnp off` drops the mappings devices opened.
- `reboot [--wait SECONDS]`: Wi-Fi and LAN drop for a minute or two and the session ends; run `reboot` last, and never
  as a way to "fix" a failed write.

### Wi-Fi, blocking, LED, speed test, backup

- `wifi set [--band 2g|5g|all] [--ssid NAME] [--password-file F] [--hidden on|off] [--radio on|off]
  [--band-steering on|off] [--allow-no-wifi]`: **every Wi-Fi client drops and must rejoin** (with the new name /
  password; twice when the bands are split together with another change: split first, then the change). Say so
  before `--yes`. It refuses when this machine is on that Wi-Fi (exit 2); `--from-wifi` only when the person accepts
  losing the connection. A radio goes off only when no satellite uses a wireless backhaul; every radio off only with
  `--allow-no-wifi` from a wired host and the person's yes. If it reports NOT VERIFIED or APPLIED PARTLY, read `wifi`
  and report; do not send it again. The new password comes from a mode-600 file the person writes; never in chat or
  argv.
- `block MAC` / `unblock MAC`: the device loses / regains internet access but stays on the LAN. Refused for this
  machine's own MAC and for mesh nodes.
- `bandwidth test` saturates the internet line for up to a minute: ask, and not during calls or transfers.
- `config backup FILE` saves a file holding the router's passwords (600): tell the person where it is; never read it.

## MCP server

`xiaomi-router mcp` (stdio). READ tools: `status`, `mesh`, `mesh_clients`, `credentials_status`, `devices`, `watch`, `track`,
`wan`, `wifi`, `portfwd_list`, `dhcp_list`, `upnp_status`, `endpoints`, `endpoints_grep`, `units`, `where` (`probe`),
`label_list`, `api_get` (masked), `firmware_check`, `audit` (report only), `led_status`, `block_list`, `bandwidth`, `qos_status`,
`oui_lookup`, `scan`, `modem`, `listen` and `probe` (root: normally exit 2 with the sudo command). WRITE tools: `portfwd_add`,
`portfwd_rm`, `portfwd_apply`, `dhcp_add`, `dhcp_rm`, `upnp_set`, `reboot`, `wifi_set`, `led_set`, `block`, `unblock`,
`bandwidth_test`, `admin_password_set` (plan only), `label_set`, `label_rm`, `diag_export`, `config_backup`,
`oui_update` (the last five write local files only, still `confirm: true`).

- A WRITE tool without `confirm: true` only returns the plan. Call it that way first, show the plan, and set
  `confirm: true` only after the person said yes.
- Every WRITE tool that talks to the router takes `expect_router_id` (from `init_status`): pass it whenever two units
  can answer at one address. The server's own `--host-header`, `--via` / `--proxy-command` and `--expect-router-id`
  (set where the server is configured) apply to every call that talks to the router.
- Results carry `_meta.exit_code`; the codes are the CLI's. There is no login tool; on exit code 4 ask the person to
  run `xiaomi-router login`.
- If a result has `applied: true` and `verified: false`, do not call the write again; read the state and report.

## Exit codes

0 success (write: applied and verified, or a dry run) - 1 failure, conflict, not verified, not confirmed -
2 usage error - 3 input needed (confirmation or password) - 4 not logged in, session expired or login refused -
6 router unreachable - 130 interrupted.

## Never

- Guess, brute-force or "try a few" passwords; retry a refused login; log in from several processes at once.
- Run `portfwd rm` with port 0 or any raw delete: the router's firmware treats it as "delete every rule".
- Open a port, enable UPnP, change the Wi-Fi, block a device, run a speed test or reboot without the person's yes for
  that change.
- Dump a raw router reply (curl, a browser fetch, a script): use `api`, which masks secrets.
- Put the password, tokens or Wi-Fi keys in a command line, chat, log or commit.
- Contact a router the person did not name.

More: [references/commands.md](references/commands.md) (every command, output, JSON keys),
[references/troubleshooting.md](references/troubleshooting.md) (exit codes in practice, locked login, session problems, a device that keeps dropping off Wi-Fi).
Related skills: `xiaomi-router-setup` (a new or factory unit, step by step, and moving hosts behind it),
`network-identify` (the read-only identify commands in depth), `home-network-port-forward` (whether to open a port).
