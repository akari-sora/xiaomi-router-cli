---
name: xiaomi-router-setup
description: Set up a new or factory-reset Xiaomi (MiWiFi) router safely with the `xiaomi-router` CLI - the first-run wizard (`init`) with one factory login per unit, `--expect-router-id`, a `--dry-run` first, `--wan-port` on static-IP lines and `--resume` after a stop - then its LAN subnet (`lan set`), DHCP reservations, port-forward ranges and a static WAN address, and move hosts from an ISP segment behind it without losing them. Use for "set up a new router", "factory reset", "init", "first-run wizard", "new unit next to my router", "both answer at 192.168.31.1", "static IP line", "fixed public IP", "move my servers behind the router", "cut over", or a router that shows its setup wizard. Not for day-to-day reads and single changes on a router that is already set up: the `xiaomi-router` skill covers those.
license: MIT
compatibility: Needs Python 3.8+, the `xiaomi-router` CLI and a machine (or a jump host reachable over SSH) cabled to the new unit's LAN. Passwords only from files (mode 600).
metadata:
  repo: https://gitlab.com/aa22396584/xiaomi-router-cli
---

# Setting up a Xiaomi router with `xiaomi-router`

Every factory Xiaomi unit answers at `192.168.31.1`, often next to an existing router at the same address, and the
factory login may be sent **once** per unit. Work through these steps in order, read every plan, and stop on anything
unexpected. Pass `--no-input --json` when you drive it as an agent. Every write prints a plan; `--dry-run` sends nothing;
`--yes` applies. Ask the person before every `--yes`.

## Rules that are never bent

1. **One factory login per unit.** `init` records it (by the unit's `routerId`, in
   `~/.local/state/xiaomi-router/init-started/`) before it is sent and refuses a second one. Never delete that record
   yourself, never pass `--init-was-interrupted` without the owner's approval.
2. **Never "run init again" after the final call went out.** When `init` says the final call was sent (any message with
   "do not run init again"), the admin password is probably the new one: `init status` until it says `initialised`,
   then `login`. Re-running `init` on a set-up unit is refused anyway.
3. **Which unit.** Read the `TARGET UNIT` line of every plan. Once you know the new unit's `routerId` (`init status`),
   pass `--expect-router-id ID` on every command for it: another unit at the same address is refused before any login.
4. **Secrets from files only.** The person writes the admin, Wi-Fi and PPPoE passwords to files (mode 600). Never put a
   password on the command line, in chat or in a plan you show.
5. **Long, uninterrupted runs.** `init` waits for the unit to restart: give it a timeout of at least 600 s, run it in the
   background, never stop it after the final call.

## 1. Identify the unit and reach it

```sh
xiaomi-router --router http://192.168.31.1 init status     # factory or initialised, routerId, hardware, firmware
```

If an existing router also answers at `192.168.31.1`, reach the new unit through a host cabled to it: `--via
user@jumphost` (an `ssh -L` for the run) or `--proxy-command "ssh user@jumphost -W %h:%p"`, on every command. Prefer
these to a port forward you open yourself: through a loopback forward a set-up unit answers only when the `Host` header
is its LAN address (`--host-header`, see the `xiaomi-router` skill). The full sequence for that case is
docs/RUNBOOK-NEW-UNIT.md in the repository.

## 2. `init`: dry run, then once

```sh
NEW="--router http://192.168.31.1 --via user@jumphost --expect-router-id NEW_ID"
xiaomi-router $NEW init router --country TW --wan dhcp \
  --ssid MyWifi --wifi-password-file wifi.pw --admin-password-file admin.pw \
  --save-password --replace-password-file --dry-run
```

Check in the plan: `TARGET UNIT ... factory state ... (matches --expect-router-id)`, `key/iv: the wizard's own`, the
country, and that no Wi-Fi password rule is reported. Then the same command with `--yes`, in the background.

- **Static-IP line** (no DHCP or PPPoE server on the ISP side): the unit's WAN/LAN auto-sensing never picks a WAN port
  there, the uplink stays in its LAN bridge and its DHCP server answers on the ISP's segment. Pass `--wan static
  IP/PREFIX --gateway GW --dns A[,B]` **and** `--wan-port N` (the port the ISP line is plugged into; `wan port` on a
  set-up unit lists them). The plan warns when `--wan-port` is missing. Moving the WAN onto the port your own host (or
  jump host) uses cuts that link.
- **Stopped before the final call** (a WAN call refused, PPPoE failed, the link dropped): fix the cause, then the same
  command with `--resume`. It goes on with the kept wizard token, no second factory login; a WAN-port call already
  sent is not sent again (only the wait).
- **Final call refused (code N), nothing changed**: the factory login is used up. A factory reset (then delete the
  record the message names), or an owner-approved `--init-was-interrupted`.
- `init` routes, modes and messages: [references/setup-steps.md](references/setup-steps.md).

## 3. After `init`

```sh
xiaomi-router $NEW login                                   # the saved password, bound to NEW_ID
xiaomi-router $NEW lan set 192.168.50.1/24 --dhcp-start 100 --dhcp-end 200 --dry-run
```

- `lan set` moves the admin address and restarts the unit. Before it, give the jump host a temporary address in the new
  subnet (the plan's `REACH:` line says whether this run can reach the new address). `set_lan_ip` is sent once; never
  send `lan set` a second time because the check timed out: read `init status` at the new address first.
- Then use the new address: `--router http://192.168.50.1 --via user@jumphost --expect-router-id NEW_ID`.
- Reservations: `dhcp add MAC IP --name NAME` (or `--auto` for the next free address outside the pool).
- Port-forward ranges: `portfwd add NAME 40000-40010 192.168.50.20` maps the range to the same ports (no `--to`); it is
  refused on any overlap, for an address outside the LAN, the router's own address, the network or broadcast address.
  Batch several with `--no-apply`, then one `portfwd apply` (the firewall restarts, about 20 s).
- A static WAN on a set-up unit: `wan port fixed N` first on a static-IP line, then `wan static IP/MASK GW DNS`.

## 4. Moving hosts from an ISP segment behind the new router (cutover)

Hosts that sit on the ISP's segment with static addresses (one of them often holds the public address the router is to
take) move one at a time, each with a way back. Details and example commands: [references/cutover.md](references/cutover.md).

1. **Plan the addresses first**: each host's LAN address (a `dhcp add` reservation) and the forwards it needs. The
   router keeps a DHCP or no WAN until step 4.
2. **Per host, with an automatic revert**: schedule a job on the host that restores its current static configuration
   after a few minutes, switch the host to DHCP, and move its cable to a LAN port of the router. When it has its
   reserved address and answers through the router (and through the jump host), cancel the revert. If it does not come
   back, the revert brings it back on the ISP segment by itself.
3. Never move the host you are working from, or the jump host, without its own revert in place.
4. **The router takes the WAN address only after the host that held it has moved** and answers on the LAN: then
   `wan port fixed N` (static-IP line) and `wan static IP/MASK GW DNS`, then the port forwards for the services that
   must stay reachable. Taking an address another host still holds breaks both.
5. Check from outside (another network) that every forwarded service answers, and record what changed.

## What this skill never does

- No second factory login, no `--init-was-interrupted` and no factory reset without the owner.
- No `init` re-run after the final call, no `lan set` re-send, no write without a plan the person has seen.
- No password in arguments, chat or logs; no real addresses or names in anything you publish.
