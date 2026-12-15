# Records docs/assets/demo.gif and demo.mp4: `cd docs/assets && vhs demo/demo.tape` (https://github.com/charmbracelet/vhs).
# `demo/xiaomi-router` runs the real CLI against the test suite's simulated MiWiFi router (tests/fakerouter.py, invented data).
Output demo.gif
Output demo.mp4

Set Shell bash
Set FontSize 16
Set Width 1280
Set Height 640
Set Padding 20
Set Margin 24
Set MarginFill "#11111b"
Set BorderRadius 12
Set WindowBar Colorful
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms
Set Framerate 24

Hide
Type "source demo/setup.sh"
Enter
Sleep 1500ms
Show

Type "# 1. The router: no login needed"
Enter
Type "xiaomi-router status"
Sleep 300ms
Enter
Sleep 2.5s
Type "clear"
Enter

Type "# 2. Which port is the WAN, and what is plugged in where"
Enter
Type "xiaomi-router wan port"
Sleep 300ms
Enter
Sleep 3s
Type "xiaomi-router ports"
Sleep 300ms
Enter
Sleep 3s
Type "clear"
Enter

Type "# 3. Forward a port range: plan first, nothing is sent"
Enter
Type "xiaomi-router portfwd add vms 40000-40010 192.168.31.60 --dry-run"
Sleep 300ms
Enter
Sleep 4s
Type "clear"
Enter

Type "# 4. Apply: plan, apply, read back"
Enter
Type "xiaomi-router portfwd add vms 40000-40010 192.168.31.60 --yes"
Sleep 300ms
Enter
Sleep 5s
Type "xiaomi-router portfwd list"
Sleep 300ms
Enter
Sleep 3s
Type "clear"
Enter

Type "# 5. On any machine: which device is my gateway?"
Enter
Type "xiaomi-router where"
Sleep 300ms
Enter
Sleep 3.5s
