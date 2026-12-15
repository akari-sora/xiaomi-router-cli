# `init` and setup: what each step sends and what to do when it stops

`init router` sends the router's own wizard calls, in this order (every one is in the plan):

1. The factory login (`admin`, `init=1`, `privacy=1`), once per unit, recorded before it is sent.
2. `misystem/set_location` (`--country`) and `misystem/set_language` (`--language`, default `en`).
3. `xqnetwork/check_wan_type` (read only: whether 160 MHz is supported).
4. `misystem/set_ps_service` (the WAN-type page's "no VLAN").
5. With `--wan-port N`: `misystem/set_ps_service service=wan mode=1 wan_port=N` (port N checked against
   `get_ps_map` first; skipped when the unit already reports it), then 10 s and a wait of up to 180 s until
   `get_ps_service` reports it (the unit restarts its network).
6. `xqnetwork/set_wan_new` (DHCP, static or PPPoE; PPPoE waits for the dial-up, as the wizard does).
7. `misystem/vas_switch` (automatic upgrade on or off; the wizard ignores its answer).
8. The final call (`misystem/set_router_normal`): Wi-Fi name and password, admin password. Then a wait until the unit
   reports `inited` 1 (at the final reply's LAN address when the unit moved its LAN).

| What `init` says | What to do |
|---|---|
| a usage error, `Not that unit`, `another init is running` | nothing was sent: fix it, run the same command |
| `the factory login ... was refused` | not in factory state? `init status`; factory reset, delete the named record, start again |
| `init stopped before its final call` | fix the cause, same command with `--resume` |
| `--wan-port N: the unit lists the ports ...` | pick a listed port, `--resume` |
| `the unit did not report WAN port N within ...` | reconnect the host or jump host (another LAN port or the Wi-Fi), `--resume` (it only waits) |
| `the final call was refused (code N), nothing changed` | factory reset and delete the record, or owner-approved `--init-was-interrupted` |
| anything with `do not run init again` | `init status` until `initialised`, then `login` |
| `the unit moved its LAN to ...` | use that address; reach it from an address in that subnet |

Other modes: `init wired-ap` (access point), `init mesh-node --main NAME|URL` (a satellite added from the main router).
`init wireless-relay` and `--timezone` are unverified: their steps are marked `[UNVERIFIED]` in the plan.
