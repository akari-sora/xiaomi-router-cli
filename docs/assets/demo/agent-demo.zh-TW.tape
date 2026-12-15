# Records docs/assets/agent-demo.zh-TW.gif and .mp4: `cd docs/assets && vhs demo/agent-demo.zh-TW.tape`.
# SIMULATION: demo/agent-sim.py plays a scripted "agent" session; the command output is the real CLI against the simulated router.
Output agent-demo.zh-TW.gif
Output agent-demo.zh-TW.mp4

Set Shell bash
Set FontSize 15
Set Width 1440
Set Height 900
Set Padding 20
Set Margin 24
Set MarginFill "#11111b"
Set BorderRadius 12
Set WindowBar Colorful
Set Theme "Catppuccin Mocha"
Set Framerate 20
Set TypingSpeed 10ms

Hide
Type "source demo/setup.sh"
Enter
Sleep 1500ms
Type "clear; python3 -B demo/agent-sim.py zh-TW"
Enter
Show
Wait+Screen@120s /模擬結束/
Sleep 3s
