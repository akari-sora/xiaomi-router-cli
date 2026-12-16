# Troubleshooting

| Symptom | Meaning | What to do |
|---|---|---|
| exit 6, "did not answer" | not on the router's LAN, wrong address, or the router is restarting (after `portfwd apply` or `reboot`) | check the address; after a write wait up to ~30 s; do not scan |
| exit 4, "not logged in" and no stored password | nothing to log in with | ask the person to run `xiaomi-router login` in a terminal |
| exit 4, "refused the password" | the stored password is wrong; the router counts failures and locks the login | stop. The refusal is recorded, so nothing retries it. The person fixes the stored password (rewrite the file, or `login --save-to-keychain`) |
| exit 4, "got no answer / no reply" | a login request was sent and no reply came, so it may have been counted | stop; `login --retry-stored` (person only) tries it once more |
| exit 4, "session has expired" right after a login | the router rejected the new token | do not loop; report |
| exit 1, "already forwarded" | the external port is taken (also inside a range) | choose another port or `portfwd rm` the old rule (with the person's yes) |
| exit 1, NOT VERIFIED | the read-back did not match, or something else changed too | read `portfwd list` / `dhcp list`; report both states |
| exit 3 | confirmation or password needed and input is off | show the plan, ask, rerun with `--yes` |
| "password file ... readable by other users" | file mode is too open | `chmod 600` it (a person's decision) |

## A device keeps dropping off Wi-Fi

Measure first, change nothing yet. The router shows when, not why.

1. `xiaomi-router track DEVICE CONTROL --for 900`: DEVICE is the one that drops, CONTROL another Wi-Fi client on the
   same node. At the same time, as root: `sudo xiaomi-router probe DEVICE_IP --for 900`.
2. Read the two together:

| What you see | What it means |
|---|---|
| new connections on a fixed period (say every ~180 s), `probe` shows no drop | a roam or re-association on a timer (the mesh steering the client, the client's roaming scan, a key rekey): short stalls, not outages |
| new connections and `probe` drops of several seconds | real disconnects: read the reason on the client (step 3) |
| `probe` drops of several seconds while `track` shows no new connection | the client stays associated but its traffic stalls: usually power saving in the client's driver or how it handles the router's buffered frames; turn the adapter's power saving off first |
| only DEVICE, CONTROL steady | the client (driver, power saving, roaming setting) or how it gets on with this router; not the whole router |
| every client | the router or a node: firmware, backhaul, channel |
| the node or band in `devices` changes between reads | not evidence: the list flips `parent` and `type` even for a client that stays on one radio |

3. The client's own record of why:
   - Windows, as administrator: `netsh wlan show wlanreport` (an HTML report with every disconnect and its reason, in
     `C:\ProgramData\Microsoft\Windows\WlanReport\wlan-report-latest.html`), `netsh wlan show interfaces` (signal,
     band, BSSID), `netsh wlan show drivers` (driver version and date).
   - macOS: `log show --last 1h --predicate 'process == "airportd"'` (`roamed from BSSID ... to ...` is a roam,
     `isUp:NO` a drop), `system_profiler SPAirPortDataType` (channel, signal, rate).
   - Linux: `journalctl -u NetworkManager -u wpa_supplicant` (`CTRL-EVENT-DISCONNECTED reason=N`, `Connection to AP
     ... lost`), `iw dev IFACE link`.
4. Fixes, least invasive first:
   - A desktop that never moves: a cable. That ends it.
   - On the client: the Wi-Fi driver from the chip maker (Intel, MediaTek, Realtek, Qualcomm); the adapter's power
     saving off; on Intel adapters under Windows, Roaming Aggressiveness at its lowest.
   - Keep the client on one band from the client's side (2.4 GHz is slower but steadier at range; NetworkManager:
     `nmcli connection modify NAME 802-11-wireless.band bg`). Some Linux MediaTek MT7925 driver versions lose
     particular access points on 5 GHz; 2.4 GHz is the known workaround.
   - Do not pin a client to one BSSID on a mesh that steers with 802.11v: the mesh keeps steering it to another node
     and the pinned one deauthenticates it, in a loop.
   - Router-side changes (`wifi set`: split the bands, turn a radio off) drop every client: last, planned, after
     `--dry-run`.
