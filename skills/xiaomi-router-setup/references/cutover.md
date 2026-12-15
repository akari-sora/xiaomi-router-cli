# Cutover: hosts from an ISP segment to the router's LAN

The example uses documentation values only: ISP segment `203.0.113.8/29` (gateway `203.0.113.9`), a host at
`203.0.113.10` that holds the address the router is to take, the router's new LAN `192.168.50.0/24`. Replace them with
the real ones on the machine you work on, never in anything you publish.

## Before the first host

- The router is set up (`init`), reachable on its LAN, with its LAN subnet set (`lan set`) and a DHCP or no WAN.
- For each host: its MAC, its reserved LAN address (`xiaomi-router dhcp add MAC 192.168.50.20 --name host-a`), and
  the forwards it will need (`portfwd add ... --no-apply` later).
- A second way into each host (a console, the jump host, a person next to it).

## One host, with an automatic revert

macOS (the interface's service name from `networksetup -listallnetworkservices`):

```sh
# 1. the way back, in the background: in 10 minutes restore the static configuration
nohup sh -c 'sleep 600; networksetup -setmanual "Ethernet" 203.0.113.10 255.255.255.248 203.0.113.9' >/dev/null 2>&1 &
echo $! > /tmp/revert.pid
# 2. switch to DHCP, then move the cable to a LAN port of the router
networksetup -setdhcp "Ethernet"
# 3. it has 192.168.50.20 and answers through the router: cancel the way back
kill "$(cat /tmp/revert.pid)"
```

Linux with NetworkManager (connection name from `nmcli con show`):

```sh
nohup sh -c 'sleep 600; nmcli con mod wired ipv4.method manual ipv4.addresses 203.0.113.10/29 ipv4.gateway 203.0.113.9; nmcli con up wired' >/dev/null 2>&1 &
echo $! > /tmp/revert.pid
nmcli con mod wired ipv4.method auto ipv4.addresses "" ipv4.gateway "" && nmcli con up wired
kill "$(cat /tmp/revert.pid)"            # only after the host answers at its reserved address
```

Check from the router's side: `xiaomi-router devices --find host-a` (or `whois 192.168.50.20`), and from the jump host
that the service answers on the new address. If anything is off, do nothing: the revert restores the host.

## The router takes the WAN address last

Only when the host that held `203.0.113.10` answers on the LAN:

```sh
xiaomi-router wan port                                   # which port is the WAN; auto-sensing picks none on a static line
xiaomi-router wan port fixed 4 --dry-run                 # the port the ISP line is in; then --yes
xiaomi-router wan static 203.0.113.10/29 203.0.113.9 203.0.113.53 --dry-run   # then --yes
xiaomi-router portfwd add host-a-web 443 192.168.50.20 --no-apply --yes
xiaomi-router portfwd add host-a-range 40000-40010 192.168.50.20 --no-apply --yes
xiaomi-router portfwd apply --yes                        # the firewall restarts, about 20 s
```

Then check from outside the network that each forwarded service answers, and write down what changed.
