---
name: home-network-port-forward
description: Decide whether and how to expose a home or small-office service to the internet through router port forwarding - weigh the risk, prefer a tunnel or VPN, check ISP and CGNAT limits, forward safely, test from outside, and document the rule. Use when someone says "open port", "port forward", "expose my server", "reach my NAS / camera / game server / mail server from outside", "why can't I connect from outside", or asks about CGNAT, DMZ or UPnP. For Xiaomi (MiWiFi) routers it applies the changes with the `xiaomi-router` CLI (see the `xiaomi-router` skill); other routers are described step by step for the person to do.
license: MIT
compatibility: Works for any router as advice. Applying changes automatically needs the `xiaomi-router` CLI and a Xiaomi MiWiFi router on the LAN.
metadata:
  repo: https://gitlab.com/aa22396584/xiaomi-router-cli
---

# Port forwarding at home, done deliberately

Opening a port publishes a service to the whole internet, where it is scanned within minutes. Work through these steps
in order and stop where the answer changes.

## 1. Should this port be open at all?

Ask what needs to reach what, and from where. Then prefer, in this order:

1. **Nothing open.** A VPN to the router or a mesh VPN (WireGuard, Tailscale) gives access to every LAN service with no forwarded port.
2. **An outbound tunnel** (Cloudflare Tunnel, SSH reverse tunnel) for a web service: the service dials out, no inbound port.
3. **A forward**, only for what has to accept connections from strangers (a public web server, a mail server, a game server).

Never forward admin or data services directly: SSH with passwords, RDP, VNC, databases, NAS admin pages, camera and
router web UIs, SMB, Docker or Kubernetes APIs. Use a VPN or tunnel for those. Details: [references/checklist.md](references/checklist.md).

## 2. Can a forward work here?

- **CGNAT / no public IP**: if the router's WAN address is private (10.x, 172.16-31.x, 192.168.x, 100.64-127.x) or
  differs from what an outside "what is my IP" site shows, forwards cannot work; use a tunnel. On a Xiaomi router,
  `xiaomi-router wan` shows the WAN address.
- **ISP blocks**: many ISPs block inbound 25 (mail), and some 80 / 443 / 445 on home lines.
- **Double NAT**: another router in front of this one needs its own forward, or bridge mode.

## 3. Prepare the target

- Give the device a fixed LAN address: a DHCP reservation (Xiaomi: `xiaomi-router dhcp add MAC IP --name NAME`).
- Patch it, remove default accounts, require keys or strong passwords, and enable its own firewall.
- Use a non-default external port when the service allows it; it reduces noise, it is not security.

## 4. Forward (smallest possible rule)

One external port to one device, the narrowest protocol (`tcp` or `udp`, not `both`). No DMZ, no port ranges
unless the application really needs them. UPnP stays off unless the person decides otherwise.

On a Xiaomi router, follow the `xiaomi-router` skill: `--dry-run` plan, the person's yes, apply with `--yes`, read the
`verified` result. Warn that applying restarts the firewall: connections drop for about 20 seconds.

On other routers: give the person the exact fields (name, protocol, external port, internal IP, internal port) for the
router's "Port forwarding / Virtual server" page.

## 5. Test from outside

From a network that is not this one (phone on mobile data, not Wi-Fi), or an external port checker, connect to
`PUBLIC_IP:PORT`. A test from inside the LAN proves nothing (hairpin NAT differs). Check the service logs for the test connection.

## 6. Document and keep it small

Record what, why, the date and how to undo it (`xiaomi-router portfwd rm PORT --yes`). Review forwards now and then with
`portfwd list`; remove what nothing uses.

## Never

Forward a port the person did not ask for, to a device nobody patches, or for a service reachable by password alone;
enable UPnP or a DMZ to "make it work"; or skip the outside test and call it done.
