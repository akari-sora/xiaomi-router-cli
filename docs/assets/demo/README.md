# Demo media

Everything under `docs/assets` (`demo.gif/.mp4`, `agent-demo.gif/.mp4`, `agent-demo.zh-TW.gif/.mp4`,
`social-preview.png`) is generated from this folder. The data is invented: LAN addresses are Xiaomi's factory range
192.168.31.x, the WAN address is in 198.51.100.0/24 (RFC 5737), names and MACs (02:00:00:...) are made up. No real
router is contacted.

| File | What |
|---|---|
| `demo_router.py` | the test suite's fake MiWiFi router (`tests/fakerouter.py`) with demo data, on 127.0.0.1, state kept in the process |
| `xiaomi-router` | shim: runs the real CLI against it and prints the simulated address as 192.168.31.1; `where` gets canned macOS route / ARP answers (gateway 192.168.31.1, MAC 02:00:00:00:00:01) and asks the simulated router; `where --probe`, `scan`, `listen`, `modem`, `oui update` and `mcp` are refused |
| `setup.sh` | sourced by the tapes: starts the router, demo password file, prompt |
| `demo.tape` | `status`, `wan port`, `ports`, `portfwd add vms 40000-40010 192.168.31.60` (`--dry-run`, then `--yes`), `portfwd list`, `where` |
| `agent-sim.py` | a **scripted** agent session (canned text, not a model) forwarding the port range 40000-40010 to `vm-host`; each command in it is really run through the shim |
| `agent-demo.tape`, `agent-demo.zh-TW.tape` | record `agent-sim.py en` / `zh-TW` |

Re-record (about a minute each, from `docs/assets`):

```sh
cd docs/assets
vhs demo/demo.tape                 # demo.gif, demo.mp4
vhs demo/agent-demo.tape           # agent-demo.gif, agent-demo.mp4
vhs demo/agent-demo.zh-TW.tape
```

## Tools used

| Tool | Version | Source |
|---|---|---|
| vhs | v2.0.0 (dda4e9d) | github.com/charmbracelet/vhs release `vhs_2.0.0_Darwin_arm64.tar.gz`, sha256 checked against `checksums.txt`. v2 renders the terminal itself: no ttyd, no browser |
| ffmpeg | 9.0 static, arm64 | the binary inside the `imageio-ffmpeg` 0.8.2 macOS arm64 wheel from PyPI, sha256 checked against PyPI's digest (113f7c0b...) |
| Pillow | via `uv run --with pillow` | `social-preview.png` (1280x640), drawn with Menlo / Helvetica Neue / STHeiti |
| Python | 3.9 / 3.8 | the shim and the router |

Installed without sudo into `~/.local/bin`. Theme Catppuccin Mocha, the same family as synology-nas-cli's media.
