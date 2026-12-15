# Exposure checklist

| Service | Direct forward? | Better |
|---|---|---|
| SSH | only with keys, no passwords, on a hardened host | VPN, or SSH over a tunnel |
| RDP / VNC / remote desktop | never | VPN |
| NAS admin page, camera, router UI | never | VPN or tunnel |
| SMB / NFS / AFP | never | VPN |
| Databases, Redis, Docker API | never | stay on the LAN |
| Web site (public) | yes, 80/443 to a patched reverse proxy | tunnel (no inbound port) |
| Mail (25) | yes, if the ISP allows it and the server is not an open relay | a relay service for sending; 25 inbound only for a real mail server |
| Game server | yes, the exact UDP/TCP port | a hosted server |
| WireGuard | yes, one UDP port | the simplest safe forward |

Before opening: the service is patched, has no default credentials, logs connections, and a person owns it.
After opening: test from outside, watch the logs for a day, set a reminder to review.
