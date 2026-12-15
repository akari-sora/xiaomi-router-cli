#!/usr/bin/env python3
"""Demo only: a SCRIPTED terminal session that looks like an AI agent (Claude Code style) forwarding a port range
on a router. The agent's words are canned text; the command output is real: each command below is run for real through
`demo/xiaomi-router` against the simulated router (demo_router.py). Nothing here is a live model or a real router.

    agent-sim.py [en|zh-TW]
"""
import subprocess
import sys
import textwrap
import time

LANG = sys.argv[1] if len(sys.argv) > 1 else "en"
B, D, R = "\033[1m", "\033[2m", "\033[0m"
MAUVE, GREEN, YELLOW, BLUE, GREY = "\033[38;5;183m", "\033[38;5;151m", "\033[38;5;223m", "\033[38;5;111m", "\033[38;5;245m"
WIDTH = 132

T = {
    "en": {
        "banner": "Simulation: scripted terminal, simulated router (192.168.31.x demo data). Not a live model.",
        "prompt": "forward ports 40000-40010 to my VM host",
        "t1": "I'll start read-only: what is already forwarded, and which device is the VM host.",
        "t2": "The VM host is vm-host at 192.168.31.60 (reserved address). No rule overlaps 40000-40010. "
              "Dry run first, nothing is sent:",
        "plan": [
            "Plan",
            "- Forward tcp 40000-40010 on the WAN to the same ports on 192.168.31.60 (one range rule, vms).",
            "- Applying restarts the router firewall: connections through the router drop for about 20 s.",
            "",
            "Before you say yes",
            "- All 11 ports are reachable from the internet: only services meant to be public should listen there.",
            "- A range keeps the port numbers; for another inside port use a single-port rule with --to.",
            "- For SSH or admin pages, a tunnel or VPN is safer than a forward.",
            "",
            "Apply this rule?",
        ],
        "answer": "yes, apply it",
        "t3": "Applying, the router reads the rule back before I call it done:",
        "t4": "One more read to be sure the rest of the table is untouched:",
        "done": [
            "Done and verified: tcp 40000-40010 on the WAN now goes to vm-host (192.168.31.60), same ports.",
            "The other three rules are unchanged. To undo: xiaomi-router portfwd rm 40000-40010 --yes",
        ],
        "end": "END OF SIMULATION",
    },
    "zh-TW": {
        "banner": "模擬畫面：腳本演出的終端機、模擬的路由器（192.168.31.x 示範資料），不是真的 AI 模型。",
        "prompt": "幫我把 40000-40010 埠轉到我的 VM 主機",
        "t1": "我先只讀取：目前轉了哪些埠，哪一台是 VM 主機。",
        "t2": "VM 主機是 vm-host（192.168.31.60，已保留位址），沒有規則與 40000-40010 重疊。先 dry run，什麼都不會送出：",
        "plan": [
            "計畫",
            "- 把 WAN 的 tcp 40000-40010 轉到 192.168.31.60 的相同埠（一條範圍規則，名稱 vms）。",
            "- 套用會重啟路由器防火牆：經過路由器的連線會斷約 20 秒。",
            "",
            "你同意之前",
            "- 這 11 個埠都會對網際網路開放：只讓本來就要公開的服務在上面監聽。",
            "- 範圍規則不改埠號；內部要用別的埠，請用單一埠規則加 --to。",
            "- SSH 或管理頁面用隧道或 VPN 比轉發安全。",
            "",
            "要套用這條規則嗎？",
        ],
        "answer": "好，套用",
        "t3": "套用中，路由器讀回規則確認後我才會說完成：",
        "t4": "再讀一次，確認其他規則沒被動到：",
        "done": [
            "完成並已驗證：WAN 的 tcp 40000-40010 現在轉到 vm-host（192.168.31.60）的相同埠。",
            "其他三條規則沒變。要還原：xiaomi-router portfwd rm 40000-40010 --yes",
        ],
        "end": "模擬結束",
    },
}[LANG]


def out(s="", end="\n"):
    sys.stdout.write(s + end)
    sys.stdout.flush()


def typed(s, delay=0.035):
    for ch in s:
        out(ch, "")
        time.sleep(delay)


def say(text):
    out("%s●%s %s" % (GREEN, R, text))
    out()


def tool(cmd, shown=None):
    out("%s●%s %sBash%s(%s)" % (GREEN, R, B, R, shown or cmd))
    time.sleep(0.5)
    p = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, stdin=subprocess.DEVNULL)
    lines = []
    for raw in (p.stdout + p.stderr).splitlines():
        lines += textwrap.wrap(raw, WIDTH - 6, subsequent_indent="  ", drop_whitespace=False) or [""]
    for i, line in enumerate(lines):
        out("  %s%s%s %s" % (GREY, "⎿" if i == 0 else " ", R, line))
        time.sleep(0.08)
    out()
    time.sleep(1.2)


def main():
    out("%sClaude Code%s %s(simulation)%s" % (B, R, GREY, R))
    out("%s%s%s\n" % (YELLOW, T["banner"], R))
    out("%s─%s" % (GREY, "─" * (WIDTH - 1)))
    out("%s❯%s " % (B, R), "")
    time.sleep(0.8)
    typed(T["prompt"])
    time.sleep(0.6)
    out("\n%s─%s\n" % (GREY, "─" * (WIDTH - 1)))
    time.sleep(0.8)
    say(T["t1"])
    tool("xiaomi-router portfwd list")
    tool("xiaomi-router devices --find vm")
    say(T["t2"])
    tool("xiaomi-router portfwd add vms 40000-40010 192.168.31.60 --dry-run")
    for line in T["plan"]:
        out(("  " + line) if line else "")
        time.sleep(0.15)
    out()
    time.sleep(1.5)
    out("%s─%s" % (GREY, "─" * (WIDTH - 1)))
    out("%s❯%s " % (B, R), "")
    time.sleep(0.8)
    typed(T["answer"])
    time.sleep(0.6)
    out("\n%s─%s\n" % (GREY, "─" * (WIDTH - 1)))
    time.sleep(0.6)
    say(T["t3"])
    tool("xiaomi-router portfwd add vms 40000-40010 192.168.31.60 --yes")
    say(T["t4"])
    tool("xiaomi-router portfwd list")
    for line in T["done"]:
        out("%s●%s %s" % (GREEN, R, line))
    out()
    time.sleep(1.5)
    out("%s%s%s" % (YELLOW, T["end"], R))


main()
