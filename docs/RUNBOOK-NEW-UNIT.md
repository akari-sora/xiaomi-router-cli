# Runbook: set up a new unit next to (or behind) your existing Xiaomi router

The case this covers: **your existing router** answers at `192.168.31.1` on the network this machine is on, and **the
new unit** is in factory state, also at `192.168.31.1`, on its own LAN. You reach the new unit through **a jump host**:
a machine with one leg on the new unit's LAN (an Ethernet cable into one of its LAN ports) that you can SSH to from
here. Every factory Xiaomi unit answers at `192.168.31.1`, so the address alone never tells you which unit a command
reaches. This runbook keeps the two apart.

**What was tested.** Written for a Xiaomi BE3600 (`RN06`) on firmware 2.0.61: the factory unit's page, wizard script
and `init_info` were read on such a unit (read-only), and `init` sends what that firmware's own wizard sends (read from
its source). `lan set` sends what the 2.0.83 settings page sends. Neither has been run end-to-end on a unit yet, and
other models and firmware are untested: run every step with `--dry-run` first and read the plan.

The factory login may be sent **once** per unit. `init` keeps a record per unit (by its `routerId`) in
`~/.local/state/xiaomi-router/init-started/` and refuses a second factory login, whatever config dir or address
spelling a later run uses.

## 0. Before you start

- `xiaomi-router --version` says 0.4.2 or later.
- The jump host takes your SSH key without a prompt (`ssh -o BatchMode=yes user@jumphost true` works) and is cabled to
  a LAN port of the new unit. Not over the new unit's Wi-Fi: `init` changes the Wi-Fi name and password, and the jump
  host would lose its link in the middle of the run.
- **The new unit's WAN port: choose one** (`init router` with a DHCP WAN has run on a factory RN06; the two cablings
  below have not been compared on a unit):
  - *Plugged into your existing network.* Its WAN gets an address in `192.168.31.0/24`, the same subnet as its own
    LAN, and the unit may move its LAN to another subnet by itself during `init`. `init` follows that move (it reads
    the final reply's `ip`, says `the unit moved its LAN to ...`, and moves the saved password with it), but this run
    checks the new address only from an address in that subnet: the check may time out (see step 6).
  - *Unplugged until step 9.* No subnet clash. Without a cable the wizard's own guide page goes to its "no cable"
    page, whose "choose another way" button leads to the WAN-type choice (chunk 12, `rechoose` to `/error2`), so a
    DHCP WAN set without a cable is a path the wizard itself offers; `init` sends the same `set_wan_new` either way.
    This option is untested on a unit.
- The files: the new admin password, the Wi-Fi password (and a PPPoE password if you use one), each in a file of its
  own with mode 600. Passwords are never taken from the command line.

## 1. One config, one address form, the jump host everywhere

- **One config dir for the whole procedure.** Use the default (`~/.config/xiaomi-router`), or export one
  `XIAOMI_ROUTER_CONFIG_DIR` in the shell and keep it for every step. With `XIAOMI_ROUTER_CONFIG_DIR` set, keychain
  items are not used at all.
- **One `--router` form:** `--router http://192.168.31.1`, never `router.miwifi.com` or `192.168.31.1:80`. Stored
  passwords and sessions are kept per address as written.
- **`--via user@jumphost` on every command for the new unit** (or `--proxy-command "ssh user@jumphost -W %h:%p"`).
  Without it, `192.168.31.1` is your existing router.
- **Prefer `--via` / `--proxy-command` to a port forward you open yourself** (`ssh -L 8080:192.168.31.1:80`, then
  `--router http://127.0.0.1:8080`). Through them the CLI connects to the real LAN address, so the unit gets its own
  address as the `Host` header, and `lan set` opens a tunnel to the new address and follows the move. Through a
  loopback forward, a set-up unit answers only when the `Host` header is its LAN address (RN06 2.0.61, seen live:
  HTTP 502 for `Host: 127.0.0.1:8080`, 400 for `router.miwifi.com`): pass `--host-header 192.168.31.1` after `init`,
  and after `lan set` re-point the forward to the new address's port 80 and pass `--host-header` with the new address.
  The error names `--host-header` and, when this CLI learned it through that forward, the LAN address.

The examples below use these shell variables:

```sh
NEW="--router http://192.168.31.1 --via user@jumphost"    # the new unit
OLD="--router http://192.168.31.1"                        # your existing router (no jump host)
NEWER="--router http://192.168.50.1 --via user@jumphost --expect-router-id NEW_ID"   # the new unit after lan set
```

## 2. Bind your existing router's credentials first

A stored password or session that is not bound to a unit is never sent to `192.168.31.1` by itself.

```sh
xiaomi-router $OLD login          # binds the stored password and the new session to your existing router
xiaomi-router $OLD credentials    # password file, keychain, session, auto-login
xiaomi-router $OLD init status    # note its routerId: OLD_ID
```

## 3. Identify the new unit

```sh
xiaomi-router $NEW init status    # state: factory; routerId: NEW_ID; device RN06, firmware 2.0.61
```

`NEW_ID` must differ from `OLD_ID`, and the state must be `factory`. If you see your existing router here, the jump
host's route to `192.168.31.1` goes to your existing network, not to the new unit: fix that first (on the jump host,
`ip route get 192.168.31.1` or `route -n get 192.168.31.1` must name the interface cabled to the new unit). Pass
`--expect-router-id NEW_ID` from now on: a command then refuses, before any login or change, when another unit
answers.

## 4. Pre-flight: `--dry-run`

Run the exact command you will run for real, with `--dry-run`. It sends tokenless reads only (`init_info`, the unit's
page and wizard script, `country_code`):

```sh
xiaomi-router $NEW --expect-router-id NEW_ID init router --country TW --wan dhcp \
  --ssid MyWifi --wifi-password-file wifi.pw --admin-password-file admin.pw \
  --save-password --replace-password-file --dry-run
```

Read the plan and check:

- `TARGET UNIT: http://192.168.31.1 = routerId NEW_ID, RN06 ..., factory state (inited 0) (matches
  --expect-router-id)`. A plan that says `routerId NOT REPORTED` means the record and the saved password are bound to
  the hardware only: stop and look first.
- `key/iv: the wizard's own, read from /static/js/init.<hash>.js (Encrypt)`. Anything else is refused anyway.
- `Country TW: in the unit's list`. The unit reports a default country (for example `US`); pass `--country` for the
  one you mean.
- The stored passwords it names for `192.168.31.1` (`admin.password`, a keychain item): with `--save-password
  --replace-password-file` the new unit's password goes to `routers/192.168.31.1.password`, bound to `NEW_ID`, and your
  existing router's `admin.password` stays as it is (bound to `OLD_ID`).
- No error about the Wi-Fi password: when the unit asks for a complex one (`init_info` `complexPwd` 1), it needs 10 or
  more characters with 3 of lower case, upper case, digits, symbols, and no spaces.

## 5. Run `init`

Run it in the background with a timeout of **at least 600 s**, and do not stop it once it has started (an agent's
default tool timeout is often shorter):

```sh
nohup xiaomi-router $NEW --expect-router-id NEW_ID init router --country TW --wan dhcp \
  --ssid MyWifi --wifi-password-file wifi.pw --admin-password-file admin.pw \
  --save-password --replace-password-file --yes > init.log 2>&1 &
```

`init` holds a lock for the whole run: a second `init` on this machine refuses at once. The saved password is written
as soon as the final call is sent, so it is there even when the reply is lost.

## 6. When it does not end with `verified`

| What `init` says | What it means | What to do |
|---|---|---|
| a usage error, `not the wizard's own`, `does not offer the country`, `another init is running`, `Not that unit` | nothing was sent | fix it and run the same command again |
| `the factory login ... was refused` | the unit did not take `admin` / `admin`: it may not be in factory state | `init status`; factory-reset the unit (hold the reset button), **delete the record the message names** (`~/.local/state/xiaomi-router/init-started/NEW_ID.json` and `.token`), start again from step 3 |
| `init stopped before its final call` (a WAN call refused, PPPoE failed, interrupted) | the unit had its factory login and stays in factory state; the wizard token is kept next to the record | fix the cause, then the same command with `--resume` (no new factory login). `--resume` says when the unit no longer takes the token: then factory-reset and delete the record and `.token`, or (owner-approved) `--init-was-interrupted` |
| `the final call was refused (code N), nothing changed` | the unit still reports `inited` 0: the admin password is still the factory one, and the factory login is used up | factory-reset and delete the record and `.token`, or (owner-approved) `--init-was-interrupted`; the saved password was taken back |
| anything after the final call went out (`do not run init again ...`; no `inited` 1 in time; interrupted) | the unit has probably taken the new settings | **do not run `init` again.** `xiaomi-router $NEW init status` until it says `initialised`, then `xiaomi-router $NEW login` (the saved password is used) |
| after that, `init status` still says `factory` 10 minutes later | the final call never reached the unit (for example the tunnel broke as it was sent): the admin password is still the factory one, and the factory login is used up | factory-reset the unit, delete the record and `.token` the earlier error named, start again from step 3. Never `--init-was-interrupted` here: `init` refuses it once the final call may have gone out |
| `the unit moved its LAN to ...` | its WAN was in its LAN's subnet; the admin address is the one shown, and the saved password moved with it | use that address from now on; reach it from an address in that subnet (step 8) |
| `another unit answers at ...` after the final call | a unit with another routerId (or hardware) answers there | check which unit it is (`init status`, its label, its Wi-Fi name). If it is the new unit and its routerId changed with the wizard (not yet seen), remove the `.unit` file the message names and run `login` once |

## 7. Before `lan set`

```sh
xiaomi-router $NEW --expect-router-id NEW_ID login     # the saved password, bound to NEW_ID: checks it works
xiaomi-router $NEW endpoints setting/lannetset --grep 'set_lan_(ip|dhcp)' --chars 600
```

Compare the fields the unit's own LAN page sends with the ones in [API-NOTES.md](API-NOTES.md) ("From the router's own
settings pages"): `set_lan_ip` with `ip`, `mask`; `set_lan_dhcp` with `leasetime`, `start`, `end`, `limit`, `ignore`,
`dns1`, `dns2`, `router`. `lan set` refuses anyway when the page does not use those calls, but read the fields too.

Choose a LAN subnet that is neither your existing router's (`192.168.31.0/24`) nor the new unit's WAN subnet. `lan
set` refuses an overlap with the WAN subnet the unit reports.

## 8. `lan set`, with a temporary alias on the jump host

After `lan set` the new unit answers at its new address, and the jump host reaches it only from an address in the new
subnet: otherwise only once its DHCP lease from the unit renews, which can take longer than the check waits. Give the
jump host a temporary alias in the new subnet **before** `lan set`:

```sh
# on the jump host (Linux; eth1 = the interface cabled to the new unit)
sudo ip addr add 192.168.50.250/24 dev eth1
# on the jump host (macOS; en7 = that interface)
sudo ifconfig en7 alias 192.168.50.250 255.255.255.0
```

Then, from here:

```sh
xiaomi-router $NEW --expect-router-id NEW_ID lan set 192.168.50.1/24 --dhcp-start 100 --dhcp-end 200 --dry-run
```

Check the plan: the `TARGET UNIT` line names `NEW_ID`; `REACH: the jump host has 192.168.50.250 in 192.168.50.0/24`;
`WAN subnet ...: no overlap` (or no WAN address yet). Then the same with `--yes`. **Never run a bare `lan set`
(without `--via` and `--expect-router-id`) while two units answer at `192.168.31.1`:** it would change whichever unit
answers. Once the same routerId answers at the new address, the stored password, session and binding move to it.

Until they have moved, `routers/192.168.31.1.password` is the new unit's (bound to `NEW_ID`), so commands to your
existing router that need a login stop with exit 4 (its saved session still serves the others). Leave that file: it
moves away with this step, and then your existing router's `admin.password` is used again.

`set_lan_ip` is sent once. **Never send `lan set` a second time** because of one of these:

| What `lan set` says | What it means | What to do |
|---|---|---|
| `... through a loopback port forward ...: re-point the forward to 192.168.50.1:80` | `lan set` ran through a forward you opened (not `--via`); the forward still points at the old address | re-point the forward to `192.168.50.1:80` (its far end needs an address in the new subnet), then the `xiaomi-router --router http://127.0.0.1:PORT --host-header 192.168.50.1 lan` the message prints |
| `the router did not answer at http://192.168.50.1 within ...` | it may have kept the old address, or this run cannot reach the new one yet | from the jump host (with the alias): `xiaomi-router --router http://192.168.50.1 --via user@jumphost init status`; else `xiaomi-router $NEW init status` (the old address). Then move the files by hand (below) |
| `applied; the router answers at ...; ... not checked: log in there` | the unit answers at the new address, the session did not survive the restart | `xiaomi-router $NEWER login`, then `xiaomi-router $NEWER lan` (step 9) |
| `another unit answers at ...` | a unit with another routerId answers at the new address: nothing was sent to it | find out which unit that is before anything else |
| `stored password and session not moved: ...` | the routerId at the new address could not be matched | check `init status` there; if it reports `NEW_ID`, move `routers/192.168.31.1.password`, `.unit` and `.stok` to `routers/192.168.50.1.*` by hand |

## 9. Verify

Keep the alias until these pass:

```sh
xiaomi-router $NEWER init status       # initialised
xiaomi-router $NEWER lan               # 192.168.50.1/24, DHCP 192.168.50.100 - 192.168.50.200
xiaomi-router $NEWER credentials       # password file present, auto-login on
xiaomi-router $OLD credentials         # your existing router: unchanged
xiaomi-router routers add annex http://192.168.50.1
```

Then remove the alias (`sudo ip addr del 192.168.50.250/24 dev eth1`, or `sudo ifconfig en7 -alias 192.168.50.250`)
and let the jump host renew its lease. Now plug the new unit's WAN port in, and check `xiaomi-router $NEWER wan`.
