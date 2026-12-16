"""Argument parsing and output for `xiaomi-router`."""

from __future__ import annotations

import argparse
import json
import os
import sys
import traceback

from . import __version__, admin, audit, client, commands, discover, netid, oui, track
from .client import Router
from .errors import RouterError, UsageError, set_no_input

COMMANDS = {
    "status": (commands.status, "model, firmware, mesh size (no login); with a saved session also uptime, CPU, "
                                "memory and devices online"),
    "mesh": (commands.mesh, "mesh nodes: main router and satellites with IP, model, link, clients (no login); "
                            "--clients lists the devices under each node (login)"),
    "login": (commands.login, "log in once and keep the session token (~/.config/xiaomi-router/stok, mode 600). "
                              "Password from admin.password, else the keychain, else typed; one try, never retried"),
    "logout": (commands.logout, "end the session on the router and delete the token file"),
    "stok-from-safari": (commands.stok_from_safari, "macOS: take the session token from a logged-in Safari tab"),
    "credentials": (commands.credentials, "credentials status: password file, keychain item, session, automatic "
                                          "login on/off (never shows the password)"),
    "devices": (commands.devices, "devices on the network: name, MAC, IP, link, mesh node, time online "
                                  "(--find TEXT, --node NAME|IP to filter)"),
    "watch": (commands.watch, "wait until a device (IP, MAC or name) appears on the network, or with --gone "
                              "disappears; exit 0 when it does, 1 on timeout"),
    "track": (track.track, "how often devices start a new connection (a reconnect or a roam to another node or "
                           "band): polls the device list (--every 10 s, --for 600 s), reports each one from the "
                           "router's connection timer, the gaps and whether they keep a fixed period (Ctrl-C stops "
                           "early and still reports)"),
    "wan": (commands.wan, "WAN: mode, address, gateway, DNS, link, uptime (no PPPoE password) | static IP/MASK "
                          "GATEWAY DNS... (changes the WAN: the session may end) | port [auto|fixed N|all-lan] (the "
                          "WAN port role; a change restarts the router's network)"),
    "lan": (commands.lan, "LAN: address, subnet, DHCP range | set IP/PREFIX [--dhcp-start N --dhcp-end M] (moves "
                          "the admin address)"),
    "candidates": (discover.candidates, "unconfigured Xiaomi units nearby that the router lists in init_info (no login)"),
    "nearby": (discover.nearby, "Wi-Fi networks the router hears, flagged xiaomi / factory / open / this-mesh "
                                "(--xiaomi, --open filter; login)"),
    "whois": (discover.whois, "one device's full picture: connection, node, vendor guess, DHCP reservation, port "
                              "forwards, host name"),
    "ports": (discover.ports, "physical ports: WAN link speed, LAN port link states, wired satellites"),
    "topology": (discover.topology, "WAN, ports, mesh nodes with their clients and the unconfigured units nearby"),
    "units": (discover.units, "every Xiaomi unit in view, one row each: label, role (main / satellite / standalone / "
                              "factory), LAN MAC, hardware, firmware, country, WAN (main) or backhaul (satellite), "
                              "unconfigured units nearby. --all: every router in routers.json. Never logs in: MACs "
                              "and WAN need a saved session"),
    "where": (discover.where, "run on any host: which unit is this host's gateway (its MAC, label, hardware, firmware, "
                              "factory or set up, country), or what it is when it is not a Xiaomi router (another "
                              "home router, an ISP-side router: then the ISP line is bridged); --probe fingerprints it "
                              "(web title, Server, UPnP); --arp lists this host's ARP table with labels and vendors"),
    "oui": (oui.oui_command, "MAC vendor lookup: oui MAC (longest IEEE prefix; locally administered / multicast "
                             "flagged) | oui update (download the IEEE MA-L, MA-M, MA-S registries into a local cache)"),
    "listen": (netid.listen, "passive layer-2 survey of this host's segment with tcpdump (needs root): per source MAC "
                             "its vendor, label and what it sent (LLDP, CDP, STP, DHCP, PPPoE, ARP, SSDP, mDNS, unknown "
                             "ethertypes with their rate)"),
    "scan": (netid.scan, "active, no root: the mDNS and SSDP responders on this host's LAN with name, model, vendor, "
                         "label"),
    "modem": (netid.modem, "try the well-known modem management addresses and print how to reach a bridged modem "
                           "(temporary address commands, not run)"),
    "probe": (track.probe, "how long a LAN host stays unreachable: clears and re-asks ARP about once a second "
                           "(needs root; no router, writes no file; Windows answers ARP even when it drops ping)"),
    "label": (commands.label, "local labels for units and devices, by MAC (labels.json, this machine only): list | "
                              "MAC NAME | rm MAC. Shown by devices, mesh, units and where"),
    "mode": (commands.mode, "what this router is: standalone router, mesh main router, relay, access point (no login)"),
    "routers": (commands.routers, "named routers in routers.json: list | add NAME URL | rm NAME (no secrets)"),
    "init": (commands.init, "first-run setup of a factory unit, the wizard's modes: status | router | wired-ap | "
                   "wireless-relay | mesh-node (passwords from files only)"),
    "wifi": (commands.wifi, "Wi-Fi networks: SSID, on/off, band, channel, security (passwords are never shown) | set "
                            "[--band 2g|5g|all] [--ssid NAME] [--password-file F] [--hidden on|off] (Wi-Fi clients "
                            "drop and rejoin)"),
    "api": (admin.api, "read-only passthrough: GET one known read endpoint (api/MODULE/METHOD) with the session and "
                       "print the reply with every secret masked; anything else is refused (see --help)"),
    "diag": (admin.diag, "export FILE: a masked JSON snapshot of the router's read endpoints for support (new file, "
                         "mode 600)"),
    "firmware": (admin.firmware, "check: is a firmware update available (xqsystem/check_rom_update; never upgrades)"),
    "led": (admin.led, "the router's LED: status | on | off"),
    "block": (admin.block, "block a device's internet access: block MAC | block list (it stays on the LAN)"),
    "unblock": (admin.unblock, "allow a blocked device's internet access again: unblock MAC"),
    "admin-password": (admin.admin_password, "set --new-password-file F: plan a change of the admin password "
                                             "(--dry-run only in this version: the request build is not known)"),
    "config": (admin.config, "backup FILE [--keys K1,K2]: save the router's settings backup (new file, mode 600; it "
                             "holds the router's passwords)"),
    "bandwidth": (admin.bandwidth, "WAN traffic now (down / up) | test: run the router's speed test (saturates the "
                                   "line; confirm)"),
    "qos": (admin.qos, "QoS: status (on/off, mode, band)"),
    "portfwd": (commands.portfwd, "port forwarding: list | add NAME PORT|A-B IP [--to PORT] [--proto tcp|udp|both] "
                                  "| rm PORT|A-B [--proto ...] | apply (a range A-B maps to the same ports; add/rm "
                                  "apply at once unless --no-apply; applying restarts the router firewall, "
                                  "connections drop for about 20 s)"),
    "dhcp": (commands.dhcp, "DHCP reservations: list | add MAC IP [--name NAME] | rm MAC"),
    "audit": (audit.audit, "read-only security-posture check: Wi-Fi chip lookup, firmware, UPnP, port forwards, Wi-Fi "
                           "security, unknown devices, WAN port | fix [--only ITEMS] [--block MAC] | --notify-url-file F "
                           "[--watch SECONDS] (posture and exposure only; not an attack detector)"),
    "upnp": (commands.upnp, "UPnP: status | on | off"),
    "reboot": (commands.reboot, "reboot the router and wait until it answers again"),
    "endpoints": (commands.endpoints, "debug: the api/... endpoints pages of the router's own web UI reference "
                                      "(default: home and prosetting/nat, upnp, dmz, ddns)"),
    "mcp": (None, "Model Context Protocol server on stdin/stdout (for AI agents)"),
}

EPILOG = """Writes (portfwd add|rm|apply, dhcp add|rm, upnp on|off, reboot, wifi set, led on|off, block, unblock,
bandwidth test, config backup, ...) print a plan; --yes or a typed y applies it,
--dry-run sends nothing, --no-input (or no terminal) without --yes exits 3. After applying, the router is read again
and the result is reported as verified or not (exit 1 when not).

Login: the password comes from ~/.config/xiaomi-router/admin.password (a 600 file, e.g. from a password manager), else the
macOS keychain item (`login --save-to-keychain`), else it is typed. When a command needs a session and there is none
or the router answers 401, it logs in once with the stored password and repeats the request once. A refused stored
password is recorded and not tried again until it changes (the router locks the login after repeated failures).

Exit codes: 0 ok, 1 failure or not verified, 2 usage, 3 input needed, 4 not logged in / session expired / login
refused, 6 router unreachable, 130 interrupted."""

GLOBAL_FLAGS = ("--json", "--yes", "--dry-run", "--no-input")
GLOBAL_VALUES = ("--router", "--timeout", "--expect-router-id")
# commands that ask no one router (or many): no --expect-router-id
NO_UNIT = ("routers", "label", "where", "listen", "scan", "modem", "oui", "probe")  # (`mcp` takes it as a server-wide pin)


def _init_parser(sp) -> None:
    a = sp.add_subparsers(dest="init_mode", metavar="mode")
    a.required = True
    a.add_parser("status", help="factory or initialised, and what the wizard offers")
    for mode, help_text in (("router", "router mode"), ("wired-ap", "wired relay / access point"),
                            ("wireless-relay", "join an upstream Wi-Fi"), ("mesh-node", "become a mesh satellite")):
        m = a.add_parser(mode, help=help_text)
        m.add_argument("--force-reinit", action="store_true",
                       help="refused for router / wired-ap / wireless-relay: the wizard's final call encrypts the new "
                            "admin password with the factory password as the old one, wrong on a set-up router "
                            "(factory-reset the unit instead); mesh-node needs a factory unit anyway")
        m.add_argument("--save-password", action="store_true",
                       help="store the admin password in routers/<host>.password (mode 600), bound to this unit's "
                            "routerId, as soon as the final call is sent (taken back when it is refused); refused when "
                            "a stored password for that address exists")
        m.add_argument("--replace-password-file", action="store_true",
                       help="with --save-password: replace (or, for 192.168.31.1, shadow) the stored password of this "
                            "address (another unit may have used it)")
        if mode == "mesh-node":
            m.add_argument("--main", metavar="NAME|URL", help="the main router that adds this unit")
            m.add_argument("--mac", metavar="MAC", help="this unit's MAC (default: the one `mesh scan` finds)")
            m.add_argument("--locate", metavar="TEXT")
            m.add_argument("--wait", type=float, default=180, metavar="SECONDS")
            continue
        m.add_argument("--admin-password-file", metavar="FILE",
                       help="file holding the new admin password (10-63 ASCII characters without spaces, at least 3 "
                            "of lower case, upper case, digits, symbols)")
        m.add_argument("--init-was-interrupted", action="store_true",
                       help="send the factory login again to a unit an earlier init logged in to and that stopped "
                            "before its final call, or whose final call was refused with the unit still in factory "
                            "state (owner-approved only; refused when the final call may have been taken)")
        m.add_argument("--resume", action="store_true",
                       help="go on after an earlier init stopped before its final call, with that run's wizard token "
                            "(kept next to its record, mode 600): no second factory login. A token the unit no longer "
                            "takes stops it, nothing sent")
        m.add_argument("--no-bw160", action="store_true",
                       help="send bw160=0 (default: \"1\" unless xqnetwork/check_wan_type reports 160 MHz "
                            "unsupported, as the wizard does)")
        m.add_argument("--router-name", metavar="NAME", help="the router's name (default: the Wi-Fi name)")
        m.add_argument("--auto-upgrade", action="store_true", help="turn automatic firmware upgrade on (default off)")
        m.add_argument("--admin-password-same-as-wifi", action="store_true")
        m.add_argument("--lan", metavar="IP/PREFIX", help="LAN address (router: moves the admin address)")
        m.add_argument("--no-mesh-autojoin", action="store_true", help=argparse.SUPPRESS)
        m.add_argument("--country", metavar="CODE", help="the wizard's location, two letters (default: the country "
                                                         "code the router reports)")
        m.add_argument("--language", metavar="LANG", help="the wizard's language (default en)")
        if mode == "wireless-relay":
            m.add_argument("--upstream-ssid", metavar="NAME")
            m.add_argument("--upstream-password-file", metavar="FILE")
            m.add_argument("--upstream-encryption", default="mixed-psk", metavar="TYPE")
        if mode in ("router", "wired-ap", "wireless-relay"):
            m.add_argument("--ssid", metavar="NAME", help="Wi-Fi name (of this router)")
            m.add_argument("--wifi-password-file", metavar="FILE")
            m.set_defaults(merge_bands=None)
            m.add_argument("--merge-bands", dest="merge_bands", action="store_true", help="one name for 2.4 and 5 GHz")
            m.add_argument("--no-merge-bands", dest="merge_bands", action="store_false",
                           help="separate 2.4 / 5 GHz networks (--ssid-5g, --wifi-password-5g-file)")
            m.add_argument("--ssid-5g", metavar="NAME")
            m.add_argument("--wifi-password-5g-file", metavar="FILE")
        if mode == "router":
            m.add_argument("--wan", nargs="+", metavar="MODE", help="dhcp | static IP/PREFIX | pppoe (default dhcp)")
            m.add_argument("--wan-port", type=int, metavar="N",
                           help="make port N the fixed WAN port first (misystem/set_ps_service service=wan mode=1 "
                                "wan_port=N, then a wait for the network restart); needed with --wan static: "
                                "auto-sensing never picks a WAN port without DHCP or PPPoE on the line")
            m.add_argument("--gateway", metavar="GW", help="with --wan static")
            m.add_argument("--dns", metavar="A[,B]", help="with --wan static")
            m.add_argument("--pppoe-user", metavar="USER")
            m.add_argument("--pppoe-password-file", metavar="FILE")
            m.add_argument("--no-wait-pppoe", action="store_true",
                           help="do not wait for the PPPoE dial-up before the final call (the wizard waits)")
            m.add_argument("--timezone", metavar="TZ", help="e.g. CST-8")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="xiaomi-router", description="CLI for Xiaomi routers (MiWiFi / LuCI web API).",
                                epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version="xiaomi-router %s" % __version__)
    p.add_argument("--router", metavar="URL", default=os.environ.get("XIAOMI_ROUTER_URL") or client.DEFAULT_ROUTER,
                   help="router address (default: $XIAOMI_ROUTER_URL or %s)" % client.DEFAULT_ROUTER)
    p.add_argument("--host-header", metavar="NAME", help="send this Host header (a factory unit wants "
                   "router.miwifi.com; that is used automatically after its redirect)")
    p.add_argument("--via", metavar="SSH_DEST", help="reach the router through `ssh -L` to this host (opened for "
                   "the run, closed at exit)")
    p.add_argument("--proxy-command", metavar="CMD", help="reach the router through a command that connects "
                   "stdin/stdout to it, like ssh ProxyCommand (%%h and %%p are the router's host and port), e.g. "
                   "\"ssh user@jumphost -W %%h:%%p\"")
    p.add_argument("--expect-router-id", metavar="ID",
                   help="refuse (before any login or change) unless the unit answering reports this routerId (`init "
                        "status` shows it); every write's plan names the unit it goes to. Use it whenever "
                        "two units can answer at one address (every factory unit is 192.168.31.1)")
    p.add_argument("--timeout", type=float, default=15.0, help="seconds per HTTP request (default 15)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--yes", action="store_true", help="apply writes without asking")
    p.add_argument("--dry-run", action="store_true", help="writes: print the plan, send nothing")
    p.add_argument("--no-input", action="store_true",
                   help="never prompt: exit 3 instead (also XIAOMI_ROUTER_NO_INPUT=1, and when stdin is not a "
                        "terminal)")
    sub = p.add_subparsers(dest="cmd", metavar="command")
    sub.required = True
    for name, (_, help_text) in COMMANDS.items():
        sp = sub.add_parser(name, help=help_text, description=help_text)
        if name == "login":
            g = sp.add_mutually_exclusive_group()
            g.add_argument("--save-to-keychain", action="store_true",
                           help="type the password and, after a successful login, store it in the macOS login "
                                "keychain (service xiaomi-router, account = router host) for unattended use")
            g.add_argument("--retry-stored", action="store_true",
                           help="try the stored password once more although a login with it was refused or got "
                                "no reply before (only when you know why)")
            g.add_argument("--forget", action="store_true", help="delete the keychain item (no login)")
        elif name == "credentials":
            sp.add_argument("action", nargs="?", choices=["status"], default="status")
        elif name == "portfwd":
            a = sp.add_subparsers(dest="action", metavar="action")
            a.add_parser("list", help="single-port and port-range rules")
            add = a.add_parser("add", help="forward a WAN port (or a port range) to a LAN address")
            add.add_argument("name", metavar="NAME")
            add.add_argument("port", metavar="PORT", help="external (WAN) port, or a range A-B (forwarded to the same "
                                                          "ports on IP)")
            add.add_argument("ip", metavar="IP", help="LAN address in the router's LAN, e.g. 192.168.31.20")
            add.add_argument("--to", metavar="PORT", help="internal port (default: the same as PORT; not for a "
                                                          "range)")
            add.add_argument("--proto", choices=list(commands.PROTO), default="tcp")
            rm = a.add_parser("rm", help="remove the rule(s) with this external port (a range by its first port, "
                                         "or A-B)")
            rm.add_argument("port", metavar="PORT")
            rm.add_argument("--proto", choices=list(commands.PROTO), default=None)
            for x in (add, rm):
                x.add_argument("--no-apply", action="store_true",
                               help="save the change without redirect_apply (batch several, then `portfwd apply`)")
            a.add_parser("apply", help="make saved rules active (restarts the router firewall: connections through "
                                       "the router drop for about 20 s)")
        elif name == "dhcp":
            a = sp.add_subparsers(dest="action", metavar="action")
            a.add_parser("list", help="reserved addresses (MAC -> IP)")
            add = a.add_parser("add", help="reserve an address for a MAC")
            add.add_argument("mac", metavar="MAC")
            add.add_argument("ip", metavar="IP", nargs="?", help="LAN address (or --auto)")
            add.add_argument("--auto", action="store_true", help="reserve the next free address instead of IP")
            add.add_argument("--name", help="label shown in the router's list")
            rm = a.add_parser("rm", help="remove the reservation of a MAC")
            rm.add_argument("mac", metavar="MAC")
        elif name == "upnp":
            sp.add_argument("action", nargs="?", choices=["status", "on", "off"], default="status")
        elif name == "audit":
            sp.add_argument("action", nargs="?", choices=["fix"], help="fix: plan, confirm and apply the writes "
                            "the audit can compose (upnp off, block named unknown devices), then read back")
            sp.add_argument("--only", metavar="ITEMS", help="fix: comma-separated items (upnp, unknown_devices)")
            sp.add_argument("--block", action="append", metavar="MAC", help="fix: block this unknown device's "
                            "internet access (repeatable)")
            sp.add_argument("--notify-url-file", metavar="F", help="POST JSON to the http(s) URL in file F (mode 600: "
                            "a webhook URL usually carries a token) when a new unknown device appears or an item turns "
                            "FAIL (state in audit-state.json, mode 600; the first run is a baseline)")
            sp.add_argument("--watch", type=int, metavar="SECONDS", help="repeat every SECONDS (10 or more), with "
                            "--notify-url-file, until interrupted")
        elif name == "endpoints":
            sp.add_argument("pages", nargs="*", metavar="PAGE", help="e.g. prosetting/nat or home")
            sp.add_argument("--grep", metavar="REGEX", help="print the page code around lines matching REGEX "
                                                            "(session tokens are always masked)")
            sp.add_argument("--context", type=int, default=2, metavar="N", help="lines around a match (default 2)")
            sp.add_argument("--init", action="store_true", help="the first-run (init) pages of a factory unit, "
                                                                "fetched without a login")
            sp.add_argument("--fetch", metavar="DIR", help="with --init: save /init.html, the scripts it loads and "
                                                           "every chunk the webpack manifest lists into the new "
                                                           "directory DIR (never run); --grep then searches them")
            sp.add_argument("--chars", type=int, default=300, metavar="N",
                            help="--grep on long (minified) lines: N characters around each match (default 300)")
        elif name == "wifi":
            a = sp.add_subparsers(dest="action", metavar="action")
            a.add_parser("show", help="the Wi-Fi networks (default)")
            st = a.add_parser("set", help="change the Wi-Fi name, password, hidden flag, a radio on/off or band "
                              "steering (xqnetwork/set_all_wifi)",
                              description="Change the Wi-Fi name, password or hidden flag, turn one radio on or "
                                          "off (--radio with --band 2g|5g) or split / merge the bands "
                                          "(--band-steering), with the router's own Wi-Fi page call "
                                          "(xqnetwork/set_all_wifi). Everything not given is sent as the router "
                                          "reports it. Every Wi-Fi client drops and has to rejoin; refused when this "
                                          "host is on that Wi-Fi unless --from-wifi. A radio goes off only when no "
                                          "satellite uses a wireless backhaul; every radio off only with "
                                          "--allow-no-wifi from a wired host. Nothing to change: nothing sent.")
            st.add_argument("--band", choices=["2g", "5g", "all"], default="all",
                            help="which radios to change (default all; with band steering on only all)")
            st.add_argument("--ssid", metavar="NAME", help="new Wi-Fi name (1-28 bytes)")
            st.add_argument("--password-file", metavar="FILE",
                            help="file (mode 600) holding the new Wi-Fi password (8-63 ASCII characters, no spaces)")
            st.add_argument("--hidden", choices=["on", "off"], help="hide the network name (on) or show it (off)")
            st.add_argument("--radio", choices=["on", "off"], help="turn the --band 2g or 5g radio on or off (with band "
                            "steering on, add --band-steering off)")
            st.add_argument("--band-steering", choices=["on", "off"], help="one network for every band (on) or "
                            "separate 2.4 / 5 GHz networks (off)")
            st.add_argument("--from-wifi", action="store_true",
                            help="run although this host is on this router's Wi-Fi (it will lose the connection)")
            st.add_argument("--allow-no-wifi", action="store_true",
                            help="allow a change that leaves every Wi-Fi radio off (only from a host the router lists "
                                 "as wired)")
        elif name == "api":
            sp.add_argument("endpoint", metavar="ENDPOINT", help="MODULE/METHOD, e.g. misystem/newstatus")
            sp.add_argument("params", nargs="*", metavar="KEY=VALUE",
                            help="query parameters (only those a known read endpoint takes: misystem/devicelist mlo, "
                                 "xqsystem/portforward ftype)")
            sp.add_argument("--i-know-this-is-read-only", action="store_true",
                            help="send an endpoint that is not on the list of known reads (never with KEY=VALUE, never "
                                 "one whose name says it changes something): this firmware also writes through GET "
                                 "requests, so only when you know this one reads")
        elif name == "diag":
            sp.add_argument("action", choices=["export"])
            sp.add_argument("file", metavar="FILE", help="a new file (never overwritten)")
        elif name == "firmware":
            sp.add_argument("action", nargs="?", choices=["check"], default="check")
        elif name == "led":
            sp.add_argument("action", nargs="?", choices=["status", "on", "off"], default="status")
        elif name == "block":
            sp.usage = "%(prog)s MAC | %(prog)s list"
            sp.add_argument("words", nargs="*", metavar="MAC|list")
        elif name == "unblock":
            sp.add_argument("mac", metavar="MAC")
        elif name == "admin-password":
            sp.add_argument("action", choices=["set"])
            sp.add_argument("--new-password-file", metavar="FILE",
                            help="file (mode 600) holding the new admin password (10-63 ASCII characters without "
                                 "spaces, 3 of lower case, upper case, digits, symbols)")
        elif name == "config":
            sp.add_argument("action", choices=["backup"])
            sp.add_argument("file", metavar="FILE", help="a new file (never overwritten)")
            sp.add_argument("--keys", metavar="K1,K2", help="only these backup items (default: every item the "
                                                            "router's page offers)")
        elif name == "bandwidth":
            sp.add_argument("action", nargs="?", choices=["show", "test"], default="show")
        elif name == "qos":
            sp.add_argument("action", nargs="?", choices=["status"], default="status")
        elif name in ("wan", "lan"):
            a = sp.add_subparsers(dest="action", metavar="action")
            a.add_parser("show", help="show the current state")
            if name == "wan":
                st = a.add_parser("static", help="use a static WAN address (e.g. a fixed public IP)")
                st.add_argument("ip_mask", metavar="IP/MASK", help="203.0.113.10/29 or 203.0.113.10/255.255.255.248")
                st.add_argument("gateway", metavar="GATEWAY")
                st.add_argument("dns", nargs="+", metavar="DNS", help="one or two DNS servers")
                pt = a.add_parser("port", help="the WAN port role: show | auto | fixed N | all-lan (a change restarts "
                                               "the router's network)",
                                  description="The WAN port role (misystem/get_ps_service, get_ps_map): fixed port, "
                                              "WAN/LAN auto-sensing, or all ports LAN. auto-sensing picks a WAN port "
                                              "only where a DHCP or PPPoE server answers: on a static-IP line use "
                                              "`fixed N`.")
                pt.add_argument("setting", nargs="*", metavar="auto|fixed N|all-lan", help="nothing (or show): read")
            else:
                st = a.add_parser("set", help="change the LAN address (moves the admin address)",
                                  description="Change the LAN address (moves the admin address). Before the plan it "
                                              "reads the router's own LAN page (web/setting/lannetset) and, with "
                                              "--dhcp-*, the DHCP settings; both log in with the stored password when "
                                              "there is no session, also with --dry-run.")
                st.add_argument("cidr", metavar="IP/PREFIX", help="e.g. 192.168.50.1/24")
                st.add_argument("--dhcp-start", type=int, metavar="N", help="first DHCP host number")
                st.add_argument("--dhcp-end", type=int, metavar="M", help="last DHCP host number")
        elif name == "nearby":
            sp.add_argument("--xiaomi", action="store_true", help="only networks whose BSSID is a Xiaomi OUI")
            sp.add_argument("--open", action="store_true", help="only networks without encryption")
        elif name == "whois":
            sp.add_argument("target", metavar="IP|MAC|NAME")
        elif name == "units":
            sp.add_argument("--all", action="store_true",
                            help="every router in routers.json (each with its own saved session), one row per unit")
        elif name == "where":
            sp.description = help_text + ". " + discover.ARP_NOTE + "."
            sp.add_argument("--iface", metavar="IF", help="the gateway of this interface (default: the default route)")
            sp.add_argument("--arp", action="store_true",
                            help="also list this host's ARP table: IP, MAC, label, Xiaomi OUI or not (which MAC holds "
                                 "which IP, e.g. the public IPs on a shared ISP segment; see the limit above)")
            sp.add_argument("--probe", action="store_true",
                            help="fingerprint the gateway, read-only and without credentials: GET / (title, Server "
                                 "header; redirects followed only on the same address) and a unicast UPnP M-SEARCH "
                                 "(friendlyName, manufacturer, model from its description on the gateway itself)")
        elif name == "oui":
            sp.usage = "%(prog)s MAC | %(prog)s update"
            sp.add_argument("words", nargs="+", metavar="MAC|update")
        elif name == "listen":
            sp.add_argument("--iface", metavar="IF", help="the interface (default: the default route's)")
            sp.add_argument("--seconds", type=int, default=30, metavar="N", help="how long to listen (default 30, "
                                                                                 "at most 600)")
        elif name == "scan":
            sp.add_argument("--wait", type=float, default=3.0, metavar="SECONDS",
                            help="how long to collect answers (default 3)")
        elif name == "modem":
            sp.add_argument("--iface", metavar="IF", help="the interface the modem would be on (default: the default "
                                                          "route's)")
        elif name == "label":
            sp.usage = "%(prog)s [list] | %(prog)s MAC NAME | %(prog)s rm MAC"
            sp.add_argument("words", nargs="*", metavar="WORDS",
                            help="no words or `list`: every label; MAC NAME: set; rm MAC: remove. --dry-run shows "
                                 "the change only. `units` finds a unit's label on its LAN or its WAN MAC; devices, "
                                 "mesh and where match the MAC they show (give the WAN MAC the same label to see a "
                                 "unit in `where --arp` on the ISP side)")
        elif name == "routers":
            a = sp.add_subparsers(dest="action", metavar="action")
            a.add_parser("list", help="known routers")
            ad = a.add_parser("add", help="name a router address")
            ad.add_argument("name", metavar="NAME")
            ad.add_argument("url", metavar="URL")
            ad.add_argument("--note", help="a free-text label")
            rm = a.add_parser("rm", help="forget a name (files are not touched)")
            rm.add_argument("name", metavar="NAME")
        elif name == "init":
            _init_parser(sp)
        elif name == "devices":
            sp.add_argument("--find", metavar="TEXT", help="only devices whose name, IP or MAC contains TEXT")
            sp.add_argument("--node", metavar="NAME|IP", help="only devices attached to this mesh node")
        elif name == "mesh":
            sp.add_argument("action", nargs="?", choices=["scan", "add", "status", "remove"],
                            help="scan: unconfigured nodes nearby | add MAC | status of an add | remove (not implemented)")
            sp.add_argument("target", nargs="?", metavar="MAC")
            sp.add_argument("--locate", metavar="TEXT", help="mesh add: label for the node's place")
            sp.add_argument("--wait", type=float, default=180, metavar="SECONDS",
                            help="mesh add: wait this long for the node to join (default 180)")
            sp.add_argument("--clients", action="store_true",
                            help="list the devices under each node (needs a login)")
        elif name == "watch":
            sp.add_argument("target", metavar="IP|MAC|NAME", help="IP or MAC exactly, or part of the name")
            sp.add_argument("--gone", action="store_true", help="wait until the device is gone instead")
            sp.add_argument("--wait", type=float, default=300, metavar="SECONDS",
                            help="give up after this long (default 300; --timeout is the per-request limit)")
            sp.add_argument("--interval", type=float, default=10, metavar="SECONDS")
        elif name == "track":
            sp.add_argument("targets", nargs="+", metavar="IP|MAC|NAME",
                            help="up to 8 devices: IP or MAC exactly, or part of the name")
            sp.add_argument("--for", dest="duration", type=float, default=600, metavar="SECONDS",
                            help="how long to track (default 600, at most 86400)")
            sp.add_argument("--every", type=float, default=10, metavar="SECONDS",
                            help="seconds between reads of the device list (default 10, at least 5)")
        elif name == "probe":
            sp.add_argument("ip", metavar="IP", help="an IPv4 address on this host's LAN segment")
            sp.add_argument("--for", dest="duration", type=float, default=600, metavar="SECONDS",
                            help="how long to probe (default 600, at most 86400)")
        elif name == "reboot":
            sp.add_argument("--wait", type=int, default=240, metavar="SECONDS",
                            help="wait up to this long for the router to go down and answer again (0: do not wait)")
    return p


def parse_args(argv: list | None = None) -> argparse.Namespace:
    """Global options work before or after the command."""
    argv = list(sys.argv[1:] if argv is None else argv)
    found, values, rest, i = set(), {}, [], 0
    while i < len(argv):
        a = argv[i]
        if a == "--":
            rest += argv[i:]
            break
        if a in GLOBAL_FLAGS:
            found.add(a)
        elif a in GLOBAL_VALUES and i + 1 < len(argv):
            values[a] = argv[i + 1]
            i += 1
        elif a.split("=", 1)[0] in GLOBAL_VALUES and "=" in a:
            k, v = a.split("=", 1)
            values[k] = v
        else:
            rest.append(a)
        i += 1
    front = [x for k, v in values.items() for x in (k, v)]
    args = build_parser().parse_args(front + sorted(found) + rest)
    if getattr(args, "action", None) is None and args.cmd in ("portfwd", "dhcp", "routers"):
        args.action = "list"
    if getattr(args, "action", None) is None and args.cmd in ("wan", "lan", "wifi"):
        args.action = "show"
    if (args.cmd in ("where", "listen", "scan", "modem", "oui", "probe") or getattr(args, "all", False)) and \
            (args.via or args.proxy_command):
        raise UsageError("--via / --proxy-command reach one router; `%s` runs on this host%s" % (
            args.cmd, " and `units --all` asks each router in routers.json directly" if args.cmd == "units" else ""))
    if args.expect_router_id is not None and (args.cmd in NO_UNIT or getattr(args, "all", False)):
        raise UsageError("--expect-router-id checks the one router a command talks to; `%s` does not talk to one"
                         % args.cmd)
    if args.cmd == "reboot" and args.wait < 0:
        raise UsageError("--wait must be 0 or more")
    if args.timeout <= 0:
        raise UsageError("--timeout must be more than 0")
    args.router = client.normalize_router(client.resolve_router(args.router))
    return args


def run_command(args) -> tuple:
    """(lines, data, exit code) of the command in `args`, on a Router set up from the global options: --host-header,
    a tunnel for --via / --proxy-command (closed afterwards), --expect-router-id checked before anything else is sent.
    The CLI and every MCP tool call go through here."""
    router = Router(args.router, args.timeout)
    router.host_header = args.host_header
    tunnel = None
    try:
        if args.via or args.proxy_command:
            from . import tunnel as _tunnel
            tunnel = _tunnel.open_tunnel(args.router, args.via, args.proxy_command)
            router.connect_url = tunnel.url
        if args.expect_router_id is not None:
            commands.expect_unit(router, args.expect_router_id)
        result = COMMANDS[args.cmd][0](router, args)
        router.note_lan()
        return result
    finally:
        if tunnel:
            tunnel.close()


def main(argv: list | None = None) -> int:
    try:
        args = parse_args(argv)
        if args.cmd == "mcp" and args.expect_router_id is not None and \
                not commands.ROUTER_ID_RE.fullmatch(args.expect_router_id):
            raise UsageError("--expect-router-id must be a routerId as `init status` shows it")
    except UsageError as e:
        print("xiaomi-router: %s" % e, file=sys.stderr)
        return 2
    if args.no_input:
        set_no_input(True)
    if args.cmd == "mcp":
        from .mcp import serve
        return serve(sys.stdin, sys.stdout, args.router, args.timeout, host_header=args.host_header, via=args.via,
                     proxy_command=args.proxy_command, expect_router_id=args.expect_router_id)
    try:
        lines, data, rc = run_command(args)
    except RouterError as e:
        print("xiaomi-router: %s" % e, file=sys.stderr)
        return e.exit_code
    except KeyboardInterrupt:
        return 130
    except UnicodeDecodeError:
        print("xiaomi-router: %s failed: input is not valid UTF-8" % args.cmd, file=sys.stderr)
        return 1
    except Exception as e:  # a bug, or a reply shape no check caught: report it without a traceback
        if os.environ.get("XIAOMI_ROUTER_DEBUG"):
            traceback.print_exc()
        print("xiaomi-router: %s failed: %s: %s (XIAOMI_ROUTER_DEBUG=1 shows the traceback)"
              % (args.cmd, type(e).__name__, e), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print("\n".join(lines))
    if rc == 3 and data.get("error"):
        print("xiaomi-router: " + data["error"], file=sys.stderr)
    return rc
