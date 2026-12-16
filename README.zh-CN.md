# xiaomi-router-cli

**用终端管理小米路由器，也能交给 AI 代理：状态、Mesh、连接设备、Wi-Fi、端口转发、DHCP 保留地址、UPnP 等。每个变更都先列计划、确认后才执行，并重新读取验证；也能辨认身边任何网络（网关类型、MAC 厂商、局域网设备、第二层监听）。**

[English](README.md) · [繁體中文](README.zh-TW.md) · [简体中文](README.zh-CN.md)

[![Releases](https://img.shields.io/badge/releases-GitLab-fc6d26)](https://gitlab.com/aa22396584/xiaomi-router-cli/-/releases) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

代码仓库、版本与问题反馈：https://gitlab.com/aa22396584/xiaomi-router-cli

![xiaomi-router：status、WAN 端口、ports、端口范围转发的计划与应用、where（模拟路由器）](docs/assets/demo.gif)

`xiaomi-router` 是小米路由器（MiWiFi / LuCI 网页 API）的命令行工具，也是一个 stdio MCP 服务器。只用 Python 标准库，Python 3.8 以上就能跑，不必安装任何软件包。实机测试对象是 Xiaomi Router BE3600（RN06，固件 2.0.83）加上 Mesh 子节点；其他 MiWiFi 固件用同一系列 API，差异见 [docs/API-NOTES.md](docs/API-NOTES.md)。

与小米无关。“Xiaomi”“MiWiFi”是小米公司的商标。本页的示范视频都是模拟的路由器与虚构的数据。

- [交给你的 AI 代理](#交给你的-ai-代理)
- [安装](#安装)
- [快速开始](#快速开始)
- [登录与凭据](#登录与凭据)
- [命令](#命令)
- [写入：计划、确认、验证](#写入计划确认验证)
- [更多路由器设置](#更多路由器设置)
- [辨认网络](#辨认网络)
- [选项、环境变量、文件](#选项环境变量文件)
- [退出码](#退出码)
- [MCP 服务器](#mcp-服务器)
- [安全](#安全)
- [代理技能](#代理技能)
- [测试](#测试)

## 交给你的 AI 代理

把下面这段贴给 Claude Code、Codex、Cursor、Gemini CLI 或任何会用工具的代理，在路由器所在的局域网内的机器上执行：

```text
用 ~/xiaomi-router-cli（bin/xiaomi-router）把 40000-40010 端口转到我的 VM 主机 192.168.31.60。先给我看计划，我同意再应用。
```

![一句话交给 AI 代理：读取路由器、列出计划、询问、应用、验证（模拟：脚本驱动的终端、模拟路由器）](docs/assets/agent-demo.zh-TW.gif)

这段录屏是**模拟**：脚本驱动的终端（不是真的 AI 模型），执行的是真的 CLI，对象是带有虚构数据的假路由器。英文版是 [`docs/assets/agent-demo.gif`](docs/assets/agent-demo.gif)。

代理会先读取（`portfwd list`、`devices`），用 `--dry-run` 跑写入命令，把计划和约 20 秒的防火墙重启告诉你，等你同意后才用 `--yes` 应用，并报告 `verified`。教代理这套流程的技能放在 [`skills/`](skills/)（[安装](#代理技能)）。

## 安装

直接用源代码（不必安装）：

```sh
git clone https://gitlab.com/aa22396584/xiaomi-router-cli.git ~/xiaomi-router-cli
~/xiaomi-router-cli/bin/xiaomi-router status       # bin/xr 是短别名
```

或 `pip install ~/xiaomi-router-cli`，得到 `xiaomi-router` 和 `xr` 两个命令。

必须在路由器的局域网内的机器上执行，路由器的网页 API 只开放局域网。

## 快速开始

```sh
xiaomi-router status                 # 型号、固件、Mesh 节点数（不用登录）
xiaomi-router mesh                   # 主路由与子节点（不用登录）
xiaomi-router login                  # 一次就好，见下节
xiaomi-router devices                # 谁在网络上
xiaomi-router wifi                   # SSID、频段、信道（绝不显示密码）
xiaomi-router portfwd                # 端口转发规则
xiaomi-router portfwd add nas-https 8443 192.168.31.20 --to 443 --dry-run
xiaomi-router --json dhcp list       # 任何命令都能加 --json 取得机器可读输出
```

路由器地址默认 `http://192.168.31.1`（小米出厂默认）。连别台路由器或 Mesh 子节点，用 `--router URL` 或环境变量 `XIAOMI_ROUTER_URL`。子节点的 `status`、`mesh` 只描述那个节点。

## 登录与凭据

路由器登录用 nonce 哈希：密码本身不会送出，只送 `sha256(nonce + sha256(password + key))`（旧固件用 sha1，由 `xqsystem/init_info` 的 `newEncryptMode` 决定），`key` 与 `deviceId` 从登录页读取。登录成功得到 session token（`stok`），存在 `~/.config/xiaomi-router/stok`（目录 700、文件 600）。密码不会被打印或写进 log，连长度都不显示。

小米路由器连续登录失败会锁住管理员登录，所以：

- **每次执行最多一次登录请求**，绝不自动重试。被拒时退出码为 4，并明说。
- `login` 的密码依序取自：
  1. `~/.config/xiaomi-router/admin.password`：权限 600、结尾不换行的文件，可由密码管理器写入，或手动创建 600 文件。其他用户可读的文件会被拒绝。
  2. macOS 登录钥匙串，项目 service `xiaomi-router`、account 为路由器主机（例如 `192.168.31.1`）。`login --save-to-keychain` 问一次密码、登录成功后才存。密码经 stdin 交给 `/usr/bin/security`，不进命令行参数。设了 `XIAOMI_ROUTER_CONFIG_DIR` 时完全不用钥匙串。通过 SSH 时登录钥匙串回 -25308，同一个 `security` 调用会改以一次性 LaunchAgent 在图形界面 session 执行一次。`login --forget` 删除项目。其他系统没有钥匙串。
  3. 手动输入（`getpass`），只在终端。`--no-input` 或没有终端时，在送出任何东西之前就以退出码 3 结束。
- **自动登录**：命令需要 session 却没有，或路由器回 401（超时）时，用存好的密码（1 或 2）登录一次，再重送一次请求。
- **被拒绝的密码**：记录在 `~/.config/xiaomi-router/login-refused.json`，以来源（文件或钥匙串）加上密码的 SHA-256 指纹为键（不存密码本身），与路由器地址无关。那组密码之后不会被自动尝试，一般的 `login` 也不会（直接以退出码 4 结束、不跳输入提示），直到密码改变：重写文件，或用 `login --save-to-keychain`（一定问你输入新密码）。登录请求送出却没收到回复时也一样记录（可能已被计数）；`login --retry-stored` 会再试存好的密码一次。服务器错误或非 JSON 的回复不会被记录（它不代表密码有问题），但本次执行仍不重试。无法读取的 `login-refused.json` 视为“全部被拒”，直到有人删除它。
- 登录请求在进程之间以锁文件排队（配置目录内）：平行执行只会有一次尝试，其他进程使用它存下的 session。
- `credentials status` 显示密码文件、钥匙串项目、session，以及自动登录是否开启，绝不显示密码。
- `stok-from-safari`（macOS）从已登录路由器的 Safari 标签页取 token，并检查它。
- `logout` 在路由器上结束 session，并删除 token 文件。

`status` 与 `mesh` 永远不登录。

## 命令

| 命令 | 功能 | 需登录 |
|---|---|---|
| `status` | 型号、固件、国家、登录哈希、Mesh 大小；有 session 时另有运行时间、CPU、内存、在线设备数，以及一行 `health:` 摘要（固件、运行时间、WAN 通断、Mesh 节点有线／无线数、设备、端口转发数、UPnP）。建议最先执行 | 否 |
| `mesh [--clients]` | Mesh 节点：名称、IP、型号、角色、连接方式（有线／无线）、连接设备数。`--clients`（需登录）列出每个节点下的设备，加上节点 MAC、回程、信号；有线设备另列（路由器不报告它接在哪个端口） | 否（`--clients` 需要） |
| `login [--save-to-keychain \| --retry-stored \| --forget]` | 见上节 | - |
| `logout` | 结束 session、删除 token 文件 | - |
| `stok-from-safari` | 从已登录的 Safari 标签页取 token（macOS） | - |
| `credentials [status]` | 登录会从哪里取密码；自动登录开或关 | 否 |
| `devices [--find TEXT] [--node NAME\|IP]` | 名称、MAC、IP、连接方式（有线 / 2.4G / 5G / 6G / 访客 / Mesh…，依路由器自己网页的 `type` 对照；只能用旧的公开对照时加 `?`）、无线设备连在哪个 Mesh 节点（`parent` 为空的 Wi-Fi 设备连在主路由自己的无线；有线显示 `-`；对不上或有歧义时显示 `unsure` 或 `NAME?`）、上线时间；JSON 另有 MAC 厂商 `vendor`。`--find` 比对名称、IP、MAC（不分大小写的子字符串）；`--node` 只留下连在该节点的设备 | 是 |
| `wan` | 连接方式（PPPoE / DHCP / 固定地址）、地址、ISP 端网关、DNS、是否已连上（`status` 0 只表示还没有地址）、API 有提供时的运行时间，以及 WAN 端口：网线连接与速率（`wan_link`、`get_wan_status` 的 `wanSpeed`）；不含 PPPoE 账号密码 | 是 |
| `wifi` | SSID、开关、频段、信道、带宽、加密、隐藏；绝不显示密码，只说有没有设 | 是 |
| `wifi set [--band 2g\|5g\|all] [--ssid NAME] [--password-file F] [--hidden on\|off] [--radio on\|off] [--band-steering on\|off] [--allow-no-wifi] [--from-wifi]` | 用设置页自己的调用改 Wi-Fi 名称、密码（从文件读，权限 600）或隐藏，开关单一频段（`--radio` 搭配 `--band 2g` 或 `5g`），或拆分／合并频段（`--band-steering`）；没指定的项目照路由器报告的值送回。**所有 Wi-Fi 设备都会断线并需重新连上。**这台主机连在该 Wi-Fi 上时拒绝，除非加 `--from-wifi`。有卫星走无线回程时不关任何频段；全部频段都关只能加 `--allow-no-wifi`，而且要从路由器列为有线的主机执行。拆分频段又同时改东西时分两次发送（先拆，再改：固件会忽略拆频请求里的开关变更，并把 5 GHz 改名为 `<名称>_5G`）。合并时会说明哪些网络消失、哪些频段会跟着重新开启。没有要改的就不发送。读回时确认频段合一状态、每个频段的开关与其他网络。见[更多路由器设置](#更多路由器设置)。 | 是 |
| `api ENDPOINT [KEY=VALUE ...] [--i-know-this-is-read-only]` | 只读直通：用 session GET 一个已知的只读端点（`api/MODULE/METHOD`），回复里的秘密全部遮蔽；其他端点在送出前就拒绝 | 是 |
| `diag export FILE` | 把 17 个只读端点的遮蔽后 JSON 快照写进新文件（600），给技术支持用 | 是 |
| `firmware [check]` | 有没有新固件（`xqsystem/check_rom_update`）；绝不升级 | 是 |
| `audit` / `audit fix [--only ITEMS] [--block MAC]` / `audit --notify-url-file F [--watch SECONDS]` | 只读安全检查，每项一个 PASS / WARN / FAIL / SKIP：Wi-Fi 芯片（按硬件代码查表）、固件、UPnP、端口转发、Wi-Fi 加密、没标签也没保留的设备、WAN 口角色；`fix` 关 UPnP 并屏蔽你指定的设备（计划、确认、验证）；`--notify-url-file` 把新情况发到 webhook。见[安全检查](#安全检查audit) | 是 |
| `led [status]` / `led on` / `led off` | 路由器的指示灯 | 是 |
| `block MAC` / `unblock MAC` / `block [list]` | 屏蔽或恢复某台设备的上网（它仍在局域网内）；这台主机自己的 MAC 与 Mesh 节点会被拒绝 | 是 |
| `admin-password set --new-password-file F` | 规划更改管理员密码；这一版**只能 `--dry-run`**（网页组请求的方式不明） | - |
| `config backup FILE [--keys K1,K2]` | 把路由器设置备份（网页自己提供的项目）存成新文件（600）；文件内含路由器的密码 | 是 |
| `bandwidth` / `bandwidth test` | 目前 WAN 流量（下／上）／路由器的测速（会占满线路最多一分钟；先计划、再确认） | 是 |
| `qos [status]` | QoS 开关、模式、带宽 | 是 |
| `portfwd [list]` | 单端口与端口范围规则 | 是 |
| `portfwd add NAME PORT\|A-B IP [--to PORT] [--proto tcp\|udp\|both] [--no-apply]` | 把 WAN 端口，或范围 `A-B`（转到相同的端口），转到路由器局域网内的地址（范围用 `add_range_redirect`，已在 RN06 2.0.61 实机验证） | 是 |
| `portfwd rm PORT\|A-B [--proto ...] [--no-apply]` | 删除该外部端口的规则（范围规则用起始端口，或完全相符的 `A-B`） | 是 |
| `portfwd apply` | 让已保存的规则生效 | 是 |
| `dhcp [list]` | DHCP 保留地址（MAC -> IP） | 是 |
| `dhcp add MAC IP\|--auto [--name NAME]` / `dhcp rm MAC` | 保留／释放地址（`--auto`：DHCP 范围之外下一个空地址） | 是 |
| `upnp [status]` / `upnp on` / `upnp off` | UPnP 状态与局域网设备开的对应 | 是 |
| `reboot [--wait SECONDS]` | 重启，等到路由器断线再响应（默认 240 秒） | 是 |
| `endpoints [PAGE...] [--grep REGEX [--context N] [--chars N]] [--init [--fetch DIR]]` | 调试：列出路由器自己网页引用的 `api/...` 路径；加 `--grep` 则打印符合行附近的网页代码（`--chars N`：遇到很长的压缩行，每个符合处前后各打印 N 个字符）；`--init --fetch DIR` 把出厂机器的第一次设置向导页面、script 与 chunk 存进新目录（不执行），供 `--grep` 搜索。session token（`stok=...`）与长十六进制密钥一律遮蔽 | 是 |
| `track IP\|MAC\|NAME... [--for 秒] [--every 秒]` | 最多 8 台设备多久开始一次新连接（重新连接，或漫游到另一个节点或频段：路由器两种情况都会把连接计时器归零）：每 `--every` 秒（默认 10）读一次设备列表、共 `--for` 秒（默认 600），事件实时打印到 stderr，最后列出每台的新连接、间隔，以及间隔是否固定（固定代表计时器，不是信号）。列表上的节点与频段即使设备没动也会跳，所以只计数、不当成漫游。同一个节点再追一台当对照组；名称匹配到两台时退出码 2，一台都没看到时退出码 1；Ctrl-C 可提前结束并照样输出结果 | 是 |
| `watch IP\|MAC\|NAME [--gone] [--wait 秒] [--interval 秒]` | 等到设备出现在设备列表（`--gone` 则等它消失），打印时间；成功退出码 0，超时 1（默认 300 秒、每 10 秒查一次）。整个过程共用一个 session，最多登录一次。（`--timeout` 仍是单一请求的超时） | 是 |
| `lan [show]` / `lan set IP/PREFIX [--dhcp-start N --dhcp-end M]` | 局域网地址、子网、DHCP 范围／修改它们（会改变管理地址；先列计划、确认、检查新地址） | 是 |
| `wan static IP/MASK GATEWAY DNS [DNS2]` | 改用固定 WAN 地址（例如固定公网 IP）；计划会警告 session 可能中断 | 是 |
| `wan port [auto\|fixed N\|all-lan]` | WAN 端口角色：固定端口、WAN/LAN 自动检测或全部 LAN，以及每个端口的角色（`get_ps_service`、`get_ps_map`）／修改（`set_ps_service`；路由器会重启网络；`fixed N` 只接受它列出的端口）。线路上没有 DHCP 或 PPPoE（固定 IP 线路）时，自动检测永远选不到 WAN 端口：请用 `fixed N` | 是 |
| `mode` | 这台路由器是什么：独立路由器、Mesh 主路由、中继、AP | 否 |
| `routers [list]` / `routers add NAME URL [--note T]` / `routers rm NAME` | `routers.json` 内的路由器名称（不含秘密），可用 `--router NAME` | 否 |
| `mesh scan` / `mesh add MAC [--locate T] [--wait N]` / `mesh status` | 附近未设置的节点、从主路由加入一个、加入状态 | 是 |
| `candidates` | 从 `init_info` 列出附近未设置（出厂状态）的小米设备 | 否 |
| `nearby [--xiaomi] [--open]` | 路由器听得到的 Wi-Fi，标示 xiaomi / factory / open / this-mesh | 是 |
| `whois IP\|MAC\|NAME` | 单一设备的完整信息：连接、节点、厂商推测、DHCP 保留、端口转发、主机名 | 是 |
| `ports` | WAN 端口角色与物理连接（`get_ps_service`、`get_ps_map`、`wan_link`）、每个端口的角色、LAN 端口连接状态、有线回程的子节点 | 是 |
| `topology` | WAN、端口、Mesh 节点与其设备、附近未设置设备，一次看完 | 是 |
| `units [--all]` | 看得到的每台小米设备各一列：标签、角色（main 主路由／satellite 子节点／standalone 独立／factory 出厂）、LAN MAC（机身贴纸上的 MAC）、WAN MAC、硬件、固件、国家、是否已设置、WAN 方式、地址与端口的连接／速率（主路由）、回程（子节点），以及附近未设置的设备（设置用 SSID、RSSI；RN06 出厂机另有推测的 WAN MAC `wan_mac_guess`）。`--all`：`routers.json` 内每台路由器，每台设备一列。见[辨认设备](#辨认设备) | 否（MAC 与 WAN 要有存好的 session；它绝不自己登录） |
| `where [--iface IF] [--arp] [--probe]` | 在任何主机上执行：这台主机的网关是哪台设备（MAC、标签、硬件、固件、出厂或已设置、国家）；不是小米路由器时说明它是什么：另一台家用路由器，或 ISP 端的路由器（那就代表 ISP 线路是桥接的）。`--probe` 只读地识别它（网页标题、Server 头、UPnP 描述）；`--arp` 列出这台主机的 ARP 表，附标签与厂商。见[辨认网络](#辨认网络) | 否 |
| `oui MAC` / `oui update` | MAC 厂商（取最长的 IEEE 前缀；标示本地管理与多播地址）／把 IEEE MA-L、MA-M、MA-S 登记表下载成本机缓存，所有厂商查询都会用它 | - |
| `probe IP [--for 秒]` | 局域网上一台主机会不会掉、掉多久：大约每秒清掉并重新询问一次 ARP（**需 root**；Windows 挡 ping 也会回 ARP），打印每次断线（连续 2 秒以上没回应才算，省电中的设备不会被误判）与长度，另一个 MAC 回应同一地址时会标出。拒绝本机地址、要经网关的地址与永久 ARP 记录。不碰路由器、不写文件；只发 ARP 与一个发往 port 9 的空 UDP 包。和 `track` 一起跑，就分得出漫游（没断）还是重新连接 | - |
| `listen [--iface IF] [--seconds N]` | 用 `tcpdump` 被动监听这台主机所在网段的第二层（**需 root**）：每个来源 MAC 的厂商、标签与它送了什么（LLDP、CDP、STP、DHCP 请求、PPPoE、ARP、SSDP、mDNS、不明 ethertype 与其频率） | - |
| `scan [--wait S]` | 这台主机局域网上响应 mDNS 与 SSDP 的设备：名称、型号、厂商、标签（不需 root） | - |
| `modem [--iface IF]` | 试连常见的调制解调器管理地址；打印如何连到桥接调制解调器（暂时地址的命令，不会执行） | - |
| `label [list]` / `label MAC NAME` / `label rm MAC` | 依 MAC 为设备取本机名称（`labels.json`，只在这台电脑），`devices`、`mesh`、`units`、`where` 会显示 | - |
| `init status` / `init router\|wired-ap\|wireless-relay\|mesh-node ...` | 用 CLI 做第一次设置向导，见[用 CLI 快速设置](#用-cli-快速设置) | 否（出厂） |
| `mcp` | 以 stdin/stdout 提供 MCP 服务器 | - |

没有恢复出厂、关机或升级固件的命令。

## 写入：计划、确认、验证

每个写入（`portfwd add|rm|apply`、`dhcp add|rm`、`upnp on|off`、`reboot`、`wifi set`、`led on|off`、`block`、`unblock`、`bandwidth test`、`config backup`，以及先前的 `lan set`、`wan static`、`mesh add`）都照这个流程：

1. 先读取目前状态，有冲突就在送出任何东西之前停下：端口已被转发、MAC 或地址已被保留、要删的规则或保留不存在。
2. 打印计划：摘要与将送出的每个请求。
3. 要有 `--yes` 或输入 `y` 才执行。`--dry-run` 什么都不送（退出码 0）。`--no-input` 或没有终端又没 `--yes` 时退出码 3（加 `--json` 时输出含计划）。
4. 重新读取路由器，比对变更前后整张表，报告 `verified`（退出码 0）或 `NOT VERIFIED`（退出码 1）。若送出请求之后某一步失败，输出会写 `applied: true`、`verified: false` 与错误：再试之前先读取路由器。

端口转发：`redirect_apply` 会重启路由器防火墙，经过路由器的连接（SSH、VPN、通话、下载）会断约 20 秒，计划里会写明。要改多笔时，每笔 `add` / `rm` 加 `--no-apply`，最后执行一次 `portfwd apply`。`rm` 只会对找得到的规则送出删除，并带着它的端口：公开的旧固件 LuCI 代码里，`delete_redirect` 的 port 为 0 或没带时会删光全部规则。应用之后，读回最多等 30 秒让路由器再次响应。

端口范围：`portfwd add NAME 40000-40010 192.168.31.50` 送出路由器页面自己的 `add_range_redirect`（`name`、`proto`、`fport`、`tport`、`ip`；读自固件 2.0.61 的 `web/prosetting/nat`，已在 RN06 2.0.61 实机验证）；路由器把范围转到相同的端口，所以不接受 `--to`。`add` 会拒绝与同协议任何规则重叠的端口或范围（`both` 与两者都重叠）、路由器局域网以外的地址（`xqnetwork/lan_info`；单端口也一样）以及 port 0。`portfwd rm 40000` 删除从 40000 开始的范围（带这个端口的 `delete_redirect`）；范围内但不是起始端口的端口会被拒绝，并写出是哪个范围。`add` 也拒绝路由器自己的地址以及局域网的网络地址与广播地址；路由器列出读不懂的规则（没有端口、范围没有结尾、未知的协议）时一律拒绝，并写出是哪条。`rm P` 而 P 同时是单端口规则与范围的起始端口（不同协议）时，要加 `--proto` 或用 `P-B`。

`reboot` 无法像其他命令那样读回确认。它在不需登录的 `init_info` 停止响应、之后又在 `--wait` 秒内恢复响应时，才算验证成功。`--wait 0` 不等待。

## 多台路由器

每台路由器各有自己的 session 与密码文件，所以一台的 session 绝不会送到另一台：

| 文件（在 `~/.config/xiaomi-router`） | |
|---|---|
| `routers/<host>.password` | 该路由器的管理员密码（600）。`admin.password` 只用于默认路由器（`http://192.168.31.1`） |
| `routers/<host>.stok` | 该路由器的 session token（600）。默认路由器另外保留早期原型读取的单行 `stok` |
| `routers.json` | `{名称: {url, note}}`，不含秘密 |

```sh
xiaomi-router routers add annex http://192.168.50.1 --note "三台 Mac 用的路由器"
xiaomi-router --router annex status          # 名称或网址都可以
xiaomi-router credentials                    # 列出所有已知的路由器
```

拒绝记录以存好的密码（指纹）为单位，所以在一台被拒的错误密码，也不会送到另一台。

## 辨认设备

不必逐台登录，就能知道哪台是哪台：

```sh
xiaomi-router units                       # 路由器看得到的每台设备：主路由、子节点、附近的出厂设备
xiaomi-router label 02:00:00:00:00:01 A   # 用机身贴纸上的（LAN）MAC 为设备命名
xiaomi-router units --all                 # routers.json 内每台路由器，每台设备一列
xiaomi-router where                       # 在任何电脑上：我的网关是哪台？出厂还是已设置？
xiaomi-router where --arp                 # 另列这台电脑的 ARP 表，附标签与小米 OUI
```

- `units` 读公开的 `init_info` 与 `topo_graph`（不需登录）：角色、硬件、固件、国家、子节点的回程（有线或无线；路由器有报告时才有频段），以及 `init_info` 列出的附近未设置设备（MAC、设置用 SSID、硬件、RSSI）。有存好的 session 时再加上 LAN MAC（主路由取自 `xqnetwork/lan_info`，子节点取自设备列表），主路由另加 WAN 方式、地址与 WAN MAC。它绝不自己登录。
- `init_info` 为附近未设置设备报告的 MAC **不是**机身贴纸上的 MAC（实测最后一组不同）。`units` 在它后面加 `*` 并附注脚，JSON 放在 `seen_mac`（附 `seen_mac_source`），绝不放进 `lan_mac`；对这个 MAC 设的标签照样比对得到。
- 用机身贴纸上的 MAC（印在机身的 LAN MAC；设置用 Wi-Fi 名称的结尾就是它的末几码）为设备命名，不要用 IP。WAN MAC 是另一个地址，是 ISP 那端看到的。`units` 用两个 MAC 都找得到设备的标签；`devices`、`mesh`、`where` 只比对它们显示的那个 MAC，所以要在 ISP 那端的 `where --arp` 看到设备，请也为 WAN MAC 取同一个标签。
- `where` 读这台主机的默认网关（macOS 用 `route -n get default` 与 `arp`，Linux 用 `ip route` 与 `ip neigh`），再问网关公开的 `init_info`（纯 HTTP，3 秒）。网关不是小米路由器时，显示 MAC 厂商与它是哪一类路由器（见[辨认网络](#辨认网络)）。
- `where --arp` 对照哪个 MAC 持有哪个 IP，例如共用 ISP 网段上的公网 IP。ARP 分不出设备是直接插在 ISP 网关上，还是插在它后面的交换机上：这要有人去看线。

## 更多路由器设置

这些调用取自路由器自己的设置页（BE3600 / RN06，固件 2.0.83；其他型号与固件未经测试）。存下的网页代码没看到的字段，计划会注明“部分推测”（[docs/API-NOTES.md](docs/API-NOTES.md#050-endpoints)）；请先 `--dry-run`。

```sh
xiaomi-router wifi set --ssid Office_Demo --dry-run              # 两个频段同一名称（频段整合开启时）
xiaomi-router wifi set --band 5g --password-file ~/.wifi5.pw     # 从文件（600）读新的 5 GHz 密码
xiaomi-router wifi set --band 2g --hidden on --yes
xiaomi-router block 02:00:00:00:00:31 && xiaomi-router block list && xiaomi-router unblock 02:00:00:00:00:31
xiaomi-router led off
xiaomi-router firmware check
xiaomi-router config backup ~/router-$(date +%F).backup         # 内含路由器密码：请妥善保管
xiaomi-router bandwidth test --dry-run                           # 真正执行时会占满对外线路
xiaomi-router api misystem/newstatus                             # 任何只读端点，秘密已遮蔽
xiaomi-router diag export ~/router-diag.json                     # 给技术支持：已遮蔽、权限 600
```

- `wifi set` 像设置页一样送出 `xqnetwork/set_all_wifi`（`bsd`，以及每个频段的 `on`、`ssid`、`encryption`、`channel`、`bandwidth`、`hidden`、`txpwr`、`pwd`，还有 `user_confirm`）。送出前先读这台路由器自己的 Wi-Fi 设置页，页面组的字段不同就拒绝；没指定的值照路由器报告的送回（设置的信道，不是当下使用的信道）；设置页会先解码的现有密码不原样送回；频段整合开启（单一网络）时所有频段一起改。路由器要求确认 DFS 信道的等待时间（`need_confirm`）时，像设置页一样带 `user_confirm=1` 再送一次。设备列表显示这台主机连在 Wi-Fi 上时拒绝，除非加 `--from-wifi`：变更会让它在中途断线。
- `block` 送 `xqsystem/set_mac_filter mac=MAC wan=0`（`unblock`：`wan=1`），再从设备列表的 `authority.wan` 读回；离线的设备会应用但无法读回。
- `admin-password set` 只列计划：设置页用未读到的代码组出 `oldPwd`、`newPwd`、`newPwd256`、`nonce`，错误的 `oldPwd` 可能算一次登录失败。请在路由器网页上改，再把新密码存给 `login` 用。
- `api` 从设计上就只读：这个固件也会通过名称看不出来的 GET 请求改设置（`misystem/led on=0`、`misystem/qos_mode`、`xqnetwork/set_lan_ip`），所以它只送一份已知只读端点列表里的端点，每个只接受它自己的参数（`misystem/devicelist mlo`、`xqsystem/portforward ftype`；列表见 [docs/API-NOTES.md](docs/API-NOTES.md#050-endpoints)）。其他端点一律拒绝，除非加 `--i-know-this-is-read-only`，而且那时不能带 `KEY=VALUE`，名称含写入动词（`set_`、`add_`、`del`、`reboot`、`login`、`_test`…）的仍然拒绝；MCP 工具没有这个例外。键名像 `pass`、`pwd`、`psk`、`key`、`token`、`secret`、`serial`、`imei`、`username`、`sn` 的值，以及序列号格式的 `id`，都变成 `***`；session token 与长十六进制字符串也一样。`misystem/newstatus` 含明文的 Wi-Fi 密码：绝不要直接转储原始回复，请用 `api`。

## 辨认网络

适用任何路由器、任何 ISP，在你执行的那台电脑上（macOS 或 Linux）：

```sh
xiaomi-router where --probe          # 网关是：小米设备、另一台家用路由器，或 ISP 端的路由器
xiaomi-router oui update             # 做一次：下载 IEEE 登记表，所有厂商推测都用完整列表
xiaomi-router scan                   # 响应 mDNS 或 SSDP 的打印机、电视、音箱…
sudo xiaomi-router listen --seconds 60   # 这个网段上谁在说话（需 root：tcpdump）
xiaomi-router modem                  # 这台主机连得到调制解调器的管理页吗？
```

- `where` 依网关的 MAC 厂商与地址判断类型。电信级路由器厂商（Ericsson / Redback、Juniper、Nokia / Alcatel-Lucent），或地址不在家用范围（10/8、172.16/12、192.168/16）的 Cisco / Huawei / ZTE 或不明厂商，就是 **ISP 端的路由器**：这台主机在 ISP 自己的网段上，所以 ISP 线路是桥接的，调制解调器（如果有）是 ARP 看不到的第二层设备。地址在家用范围的 Cisco / Huawei / ZTE 则是“ISP 提供的家用网关或 ISP 端路由器”。`--probe` 读 `GET /`（状态、`Server`、`<title>`；转址只在同一地址、走 HTTP 时才跟随），并送一次单播 UPnP M-SEARCH，只从网关本身取描述（friendlyName、manufacturer、modelName）。不送任何账号密码，也不做其他事。
- `oui update` 从 standards-oui.ieee.org 以 HTTPS（验证证书、只接受转到 HTTPS、每个文件上限 16 MiB）下载 `oui.csv`（MA-L）、`mam.csv`（MA-M）、`oui36.csv`（MA-S），存成 `~/.config/xiaomi-router/cache/oui.tsv`。查询取最长前缀（MA-S 在 MA-M 内、MA-M 在 MA-L 内）；本地管理的 MAC（随机或虚拟）没有厂商。没有缓存时用小型内置表。
- `listen` 执行 `tcpdump -nn -e -l -v -i IF`（固定参数，不经 shell；`-v` 才会解出 LLDP、CDP、STP 与 DHCP 选项）`--seconds` 秒（默认 30），依来源 MAC 整理：LLDP 机箱／端口／系统名称、CDP 设备／端口／平台、STP 根桥、DHCP 请求（WAN 端口设成 DHCP 的路由器，例如未设置的设备，或 IoT 设备；附主机名与 vendor class）、PPPoE（PADO / PADS：ISP 的接入集中器，附 AC-Name）、ARP 宣告、SSDP、mDNS 名称、802.1Q VLAN、IPv6 路由器通告、802.3 XID，以及不明 ethertype 与其频率（交换机或调制解调器的厂商保活数据包）。不是 root 时以退出码 2 结束，并打印完整的 `sudo` 命令（会带上你的配置目录，好让标签生效）。
- `scan` 送一次 mDNS 查询（服务列表与常见类型，再查它学到的类型）与一次 SSDP M-SEARCH，多播、TTL 1，列出每个响应者的名称、型号、厂商与标签（MAC 取自 ARP 表）。
- `modem` 试连 192.168.100.1、192.168.1.1、192.168.0.1、10.0.0.138、192.168.1.254（这台主机有直接路由时等 2 秒，要经默认网关时只等 0.6 秒），只读网页标题与 `Server`。桥接调制解调器的管理地址在它与路由器之间那条线上：它会打印 macOS 与 Linux 上加入、移除该子网暂时地址的命令，让你在那个网段上自己执行。
- 为找到的东西加标签（`label MAC NAME`）：`where --arp`、`listen`、`scan` 都会显示。RN06 出厂机在 `units` 会有 `wan_mac_guess`（44:F7:70:70 加上设置用 Wi-Fi 名称结尾的 4 个十六进制字：只在两台上看过，是推测）；为那个 MAC 加标签，就能在 ISP 那端认出这台。

## 安全检查（audit）

`audit` 读取路由器的设置，报告安全状态与对外暴露，每项一行：PASS、WARN、FAIL 或 SKIP，附证据与提示。它什么都不改。有任何一项 FAIL 时退出码为 1。读取失败、或回复里没有该项要读的字段，一律是 SKIP，绝不会是 PASS。

```sh
xiaomi-router audit                  # 只读报告
xiaomi-router --json audit           # items[] {id, status, title, hint, evidence}、summary、scope
xiaomi-router audit fix --dry-run    # `audit fix` 会改什么
xiaomi-router audit fix --block 02:00:00:00:00:31   # 关 UPnP、屏蔽一台不明设备：计划、确认、验证
xiaomi-router audit --notify-url-file ~/.config/xiaomi-router/hook.url --watch 600   # 有新情况时通知（网址放在 600 的文件）
```

| 项目 | PASS | WARN / FAIL | SKIP |
|---|---|---|---|
| `wifi_chip` | 表里每台设备都是非 MediaTek 的 Wi-Fi 芯片 | WARN：有一台是 MediaTek Wi-Fi 芯片（见下） | 有一台的硬件代码不在表里 |
| `firmware` | 主路由器说没有更新 | WARN：有更新（请在路由器页面安装；本工具绝不升级） | 路由器没回答 |
| `upnp` | UPnP 关闭 | WARN：开着，列出局域网设备开的映射 | 读取失败 |
| `port_forwards` | 没有规则 | WARN：每条把局域网主机开到外面的规则 | 读取失败 |
| `wifi_security` | 每个开着的网络都是 WPA2 或 WPA3 | WARN：WPA / WPA2 混合、只有 WPA，或允许 TKIP；FAIL：开放或 WEP | 不认识的加密值 |
| `unknown_devices` | 每台在线设备都有标签（`label`）或 DHCP 保留 | WARN：其余的，附 MAC、厂商、名称与节点 | 读取失败 |
| `wan` | WAN 口角色与线路相符 | WARN：固定 IP 线路上开着 WAN/LAN 自动检测 | 不是路由器模式，或读不到 WAN 类型 |

- **`wifi_chip` 是查表，不是探测。** 用每台设备的硬件代码（取自公开的 `init_info` 与 `topo_graph`）查一张每行都附来源的小表：BE3600 系列（RD15、RD16、RN06）是 Qualcomm（IPQ5312 加 QCN6402）。不在表里的代码是 SKIP，绝不会是 PASS；读不到卫星时整项也是 SKIP。MediaTek 的行是 WARN：2026 年 12 月公开的 MediaTek `mt_wifi` 驱动程序漏洞只能靠固件更新修补，据报 Wi-Fi 设置（关 WPS、WPA3、PMF）挡不住。其他型号可在配置目录的 `chips.json` 加行（字段相同：`vendor`、`wifi_gen`、`chips`、`source`（打得开的 http(s) 网址）、`retrieved`）；缺字段的行会被忽略，并在报告中列出。
- **范围**：只看设置状态与对外暴露。不检测攻击或入侵，也不读 WPS（CLI 读的端点没有返回它）。卫星的固件版本在路由器有返回时才会列出（BE3600 2.0.83 不返回），而且路由器只替主路由器回答更新检查。
- **`audit fix`** 只组合 CLI 已有的写入：确认前先列出每一项的计划（TARGET UNIT 与请求），会被拒绝的写入在此时就拒绝，什么都不发；确认一次后，每项照原命令发送并读回，遇到第一个失败或未验证就停：`upnp` 为 WARN 时 `upnp off`，以及每个 `--block MAC`（必须是此刻的不明设备，否则在发送任何东西前就拒绝）各做一次 `block MAC`。不会屏蔽你没指定的设备，也绝不改固件、Wi-Fi 加密、端口转发或 WAN 口：这些项目只打印该怎么做。`--only upnp,unknown_devices` 可缩小范围。应用后会再跑一次检查。
- **`--notify-url-file F`**：跟上次比，有未标签也未保留的设备上线、或有项目变成 FAIL 时，POST JSON（`new_unknown_devices`、`new_fail`、`summary`）。第一次只记录基准、不发送；状态（`audit-state.json`，600，每台路由器一份）只在发送成功后才更新。`--watch SECONDS`（至少 10）重复执行直到中断。网址只从所有者才能读的文件（600：webhook 网址通常含 token）读取，绝不放在命令行，也绝不打印或保存；不跟随重定向（视为发送失败）。`--json` 搭配 `--watch` 时每轮打印一个 JSON 对象。session 过期时以退出码 4 结束（不会自己再登录）；第一轮失败就直接结束，之后读取或发送失败则下一轮再试。
- MCP：`audit` 工具是 READ，只跑报告；`audit fix` 只有 CLI 有。

## 用 CLI 快速设置

`init` 是路由器第一次设置向导的终端版，对象是出厂状态的机器（`init status` 显示 `factory` 与向导提供的模式；`candidates` 找附近的机器）。密码只从**文件**（权限 600）读取，绝不放在参数。输入照向导自己的规则：管理员密码 10-63 个可打印 ASCII 字符、不含空白，大写、小写、数字、符号至少三种；Wi-Fi 密码 8-63 个可打印 ASCII 字符、不含空白（机器报告 `complexPwd` 或 `wifi_complexPwd` 为 1 时要 10 个以上且至少三种）；Wi-Fi 名称最多 28 字节；国家必须在机器的列表里（`xqsystem/country_code`）。已设置过的路由器会被拒绝；`--force-reinit` 也会被拒绝（最后一个调用用出厂密码当旧密码加密新密码）：请改为恢复出厂。每个调用都先列计划（`--dry-run` 逐项显示，秘密已遮蔽）。

**在另一台小米路由器也位于 192.168.31.1 时设置新机器**（通过跳板机）：照 [docs/RUNBOOK-NEW-UNIT.md](docs/RUNBOOK-NEW-UNIT.md)（英文）一步一步做。重点：整个流程用同一个配置目录、同一种 `--router http://192.168.31.1` 写法，对新机器的每个命令都加 `--via user@jumphost`；先对现有路由器 `login` 绑定它存好的密码；用 `init status` 取得新机器的 `routerId`，之后都加 `--expect-router-id`；先 `--dry-run` 检查计划（TARGET UNIT、key/iv 来源、国家、密码规则）；`init` 放后台运行、超时至少 600 秒、送出后不要中断；`lan set` 前先在跳板机加一个新子网的暂时别名。两台机器都在 `192.168.31.1` 时，绝不执行不加 `--via` 与 `--expect-router-id` 的 `lan set`。

**每台机器只做一次出厂登录**：送出出厂登录前，`init` 为这台机器写一笔记录（`~/.local/state/xiaomi-router/init-started/<routerId>.json`，权限 600，以独占方式创建；放在配置目录之外，所以换了 `XIAOMI_ROUTER_CONFIG_DIR` 或地址写法也找得到），送出最后一个调用前再更新；机器报告 `inited` 为 1 后删除。同一时间只跑一个 `init`（锁）。对同一台机器的第二次 `init` 会被拒绝。若上一次在最后一个调用之前就停了，`--resume` 用那次留下的向导 token（存在记录旁，600）从失败的步骤继续，不再做出厂登录；机器不再接受该 token 时就停下。`--init-was-interrupted`（须经拥有者同意）再做一次出厂登录。最后一个调用被以错误码拒绝、机器仍报告 `inited` 0 时：没有任何改变、管理员密码仍是出厂的，但这台机器的出厂登录已用掉：恢复出厂，或 `--init-was-interrupted`。最后一个调用可能已被接受后，即使加这些选项也拒绝：管理员密码多半已是新的，请用它登录。在最后一个调用之后被中断（Ctrl-C、SIGTERM）也会打印同样的建议。只有在刻意恢复出厂后才删除记录。

**存好的密码与 192.168.31.1**：每台出厂机器都在 `192.168.31.1`。`init` 绝不载入或送出这个地址存好的 session 或密码（只用它自己的向导 token）。`--save-password` 在最后一个调用送出时就把新的管理员密码存到 `routers/<host>.password`（600），并绑定这台机器的 `routerId`（存好的密码绝不会送给出厂状态的机器；最后一个调用被拒时会收回）；这个地址已有存好的密码时拒绝（`--replace-password-file` 才允许）。存好的密码、钥匙串项目与 session 各自绑定当时那台机器（`routers/<host>.unit`；共用的 `admin.password` 有自己的 `admin.unit`）。另一台机器或出厂状态的机器响应时都不会送出。没有绑定的（0.4.1 之前的文件）绝不会自动送到 `192.168.31.1`：要明确执行一次 `xiaomi-router --router http://192.168.31.1 login` 绑定（错误信息会打印这个命令）；其他地址则在用它成功一次后绑定。对出厂状态的机器手动 `login` 会被拒绝。每个写入的计划第一行是 `TARGET UNIT`（routerId、硬件、名称、固件）；`--expect-router-id ID` 在任何登录或变更之前拒绝其他机器。设了 `XIAOMI_ROUTER_CONFIG_DIR` 时完全不用钥匙串。

**出厂机器的事前检查**：用 `--dry-run` 执行完全相同的 `init` 命令。它只送不带 token 的读取（`init_info`、机器的页面与其向导 script、`country_code`），并检查正式执行需要的东西：机器的 `routerId`、它自己向导 script 里的 key 与 IV、国家、密码规则。

**送出的内容**：对出厂机器，`init router`（与 `wired-ap`）送出路由器自己向导送的调用，内容取自向导源代码（固件 2.0.61；路由器模式搭配 DHCP WAN 已在出厂 RN06 上**实机验证**，其他模式与 WAN 类型尚未在真机上执行过，请先 `--dry-run`）。送出任何东西之前，先从机器自己的向导 script 读出 key 与 IV（出厂机器提供的是向导页面，不是登录页），并确认就是向导自己的（计划中显示 `key/iv: the wizard's own, read from /static/js/init.<hash>.js`）；出厂登录与最后一个调用的 nonce 设备字段是空的，与向导相同。顺序：向导自己的登录（出厂密码 `admin`、`init=1`、`privacy=1`，即向导里“我同意”的勾选，表示接受小米的用户协议与隐私政策；只试一次，绝不重试）；`misystem/set_location`（`--country`，默认用路由器报告的国家代码）与 `misystem/set_language`（`--language`，默认 `en`）；`xqnetwork/check_wan_type`（只读：除非它报告不支持 160 MHz，`bw160` 送 "1"；读取失败时只警告并送 "1"；`--no-bw160` 送 0）；路由器模式的 `misystem/set_ps_service`（上网方式页的“不设 VLAN”：`service=wantag interface=wan vid=0 opt=clean priority=0 profile=0`）与 WAN 调用 `xqnetwork/set_wan_new`（DHCP、固定 IP 或 PPPoE）；`misystem/vas_switch`（自动更新开或关；向导不看它的响应，所以被拒只是警告）；最后是 `misystem/set_router_normal`（或带 `initialize=1` 的 `set_router_lanap_init`）：Wi-Fi 名称与密码（合并或分频）、路由器名称、`bw160`，以及管理员密码 `nonce` / `oldPwd` / `newPwd` / `newPwd256`（AES-128-CBC，纯 Python，测试中以 NIST 向量与 `openssl` 交叉验证）/ `routerPwd`。最后一个调用的 nonce 时间比登录的晚至少一秒（路由器只接受较晚的）。每个调用最多等 50 秒，最后一个 90 秒，与向导相同。之后 `init` 等 `init_info` 报告 `inited` 为 1（最多 90 秒加上最后响应的 `cac_time`，默认 69），重启期间也继续等。PPPoE 会像向导一样最多等 60 秒让拨号完成（`--no-wait-pppoe` 不等）；账号或密码错误（代码 691）或对方没有响应（678）时，在最后一个调用之前停止，机器维持出厂状态。最后一个调用之后的任何失败都会说：不要再执行 `init`，管理员密码多半已是新的。`lan set` 先读路由器自己的 `web/setting/lannetset` 页，页面没用到那些调用就拒绝；修改后等新地址响应（重启与 HTTP 5xx 期间继续等；有 `--via` / `--proxy-command` 时经第二条通道），新地址读回需要登录时报告“已应用、未检查”，同一个 `routerId` 在新地址响应后，把存好的密码、session 与机器绑定移到新地址（默认路由器的 `admin.password` 是复制，不是移动）。以下**尚未验证，需要出厂机器**（只有公开资料）：时区（`--timezone`）、`wireless-relay` 的调用。设置后的 `lan set` 已在 RN06 上实机验证，`wan static` 尚未在真机上执行过。计划中这些步骤标示 `[UNVERIFIED]`。向导的表单没有局域网地址字段，所以 `--lan` 会被拒绝：`init router` 之后马上执行 `lan set IP/PREFIX`（需要登录）。

**计划会警告**：Wi-Fi 名称与密码会改变，连在该 Wi-Fi 上的设备（例如跳板机）会断线，必须用新名称与密码重连。

```sh
xiaomi-router --router http://192.168.31.1 init status
xiaomi-router endpoints --init --grep wan                     # 向导自己的页面，出厂机器不用登录
xiaomi-router endpoints --init --fetch ./wizard-files         # 把向导的页面、script 与 chunk 存进新目录

# 路由器模式：2.4 与 5 GHz 同名，DHCP WAN（向导自己的调用）
xiaomi-router init router --ssid MyWifi --wifi-password-file wifi.pw --admin-password-file admin.pw --save-password

# 路由器模式：分频、路由器名称、开启自动升级
xiaomi-router init router --no-merge-bands --ssid MyWifi --ssid-5g MyWifi-5G --wifi-password-file wifi.pw \
  --admin-password-file admin.pw --router-name annex --auto-upgrade

# 路由器模式搭配固定 WAN 或 PPPoE（取自向导源代码，尚未在真机上执行：先 --dry-run）
# 固定 IP 线路没有 DHCP 或 PPPoE，自动检测选不到 WAN 端口：用 --wan-port 指定
xiaomi-router init router --wan static 203.0.113.10/29 --gateway 203.0.113.9 --dns 203.0.113.53,203.0.113.54 --wan-port 4 \
  --ssid MyWifi --wifi-password-file wifi.pw --admin-password-same-as-wifi
xiaomi-router init router --wan pppoe --pppoe-user user@isp.example --pppoe-password-file pppoe.pw \
  --ssid MyWifi --wifi-password-file wifi.pw --admin-password-file admin.pw

# 接着设置局域网子网（需要新的管理员密码：--save-password 或 `login`）
xiaomi-router --router http://192.168.31.1 lan set 192.168.50.1/24 --dhcp-start 100 --dhcp-end 200

# 其他向导模式（尚未验证：需要出厂机器）
xiaomi-router init wired-ap --ssid MyWifi --wifi-password-file wifi.pw --admin-password-file admin.pw
xiaomi-router init wireless-relay --upstream-ssid HomeWifi --upstream-password-file up.pw \
  --ssid MyWifi --wifi-password-file wifi.pw --admin-password-file admin.pw
xiaomi-router init mesh-node --main mainrouter          # 由主路由加入这台（`mesh scan`、`mesh add`）
```

**连到出厂机器**：出厂机器只认自己的名称（`router.miwifi.com`），对其他 `Host` 头会转址；CLI 检测到转址后会改用 `Host: router.miwifi.com`（也可用 `--host-header NAME`）。只有另一台机器连得到的路由器：`--via user@jumphost`（`ssh -L` 转发，结束时关闭）或 `--proxy-command "CMD %h %p"`（让 stdin/stdout 接到路由器的命令，类似 ssh `ProxyCommand`），例如 `--proxy-command "ssh user@jumphost -W %h:%p"`。session 与密码仍以路由器自己的地址为键。请优先用这两种方式，而不是自己开的端口转发（`--router http://127.0.0.1:PORT`）：设置完成的机器只在 `Host` 头是它的局域网地址时才响应（RN06 2.0.61：`127.0.0.1:PORT` 得到 HTTP 502，`router.miwifi.com` 得到 400），所以经过这种转发要加 `--host-header <局域网地址>`；CLI 知道这个地址时（`init` 最后一个调用的回复，或经这个转发执行的 `lan set`），错误信息会写出来。经这种转发执行 `lan set` 之后，把转发改指向 `NEW_IP:80`，并用 `--host-header NEW_IP`。

尚未实现：`--no-mesh-autojoin`（没看过对应端点，会被拒绝并提示）与 `mesh remove`（请在路由器的 Mesh 页面操作）。细节与端点列表见 [docs/API-NOTES.md](docs/API-NOTES.md)。

## 操作手册：为三台 Mac 加一台路由器

适用于独立路由器（路由器模式、固定公网 WAN 地址、自己的子网），不加入现有 Mesh：

1. **物理接线**：新路由器的 WAN 端口接到提供新 WAN 的交换机或调制解调器，**绝不要接到 Mesh 的局域网**。开机时离 Mesh 子节点远一点。如果这台机器自己加入了 Mesh，必须先恢复出厂（按住 reset 键直到指示灯改变）；在旧的主路由上用 `xiaomi-router candidates` 确认它不再被列为候选，再对新路由器执行 `init status`，应显示 `factory`。
2. **第一次设置**（以文档用地址为例）：WAN `203.0.113.10/29`、网关 `203.0.113.9`、DNS `203.0.113.53`；局域网 `192.168.50.1/24`（要与 Mesh 的 `192.168.31.0/24` 不同）；Wi-Fi 名称与密码；管理员密码。从接在它局域网端口的电脑执行：`init router --ssid ... --wifi-password-file ... --admin-password-file ... --save-password`（向导自己的调用），接着 `lan set 192.168.50.1/24` 与 `wan static 203.0.113.10/29 203.0.113.9 203.0.113.53`（`lan set` 已实机验证，`wan static` 尚未在真机上执行过：先 `--dry-run`，session 可能中断），或用路由器自己的向导。
3. **登记**：`xiaomi-router routers add annex http://192.168.50.1`。
4. **验证**：`--router annex wan`（模式 static，地址 `203.0.113.10`）、`--router annex lan`、`--router annex mode`（独立，不属于 Mesh）、`--router annex ports`。
5. **替 Mac 保留地址**：每台 Mac 的 MAC 执行 `--router annex dhcp add 02:00:00:00:00:A1 --auto --name mac-one --yes`（用 Mac 的 Wi-Fi／以太网地址，不是私有 Wi-Fi 地址）。
6. **VM 端口转发**：`--router annex portfwd add vm1-ssh 2222 192.168.50.2 --to 22 --dry-run`，再加 `--yes`。应用会重启防火墙（约 20 秒）。管理用途优先用隧道，不要用转发。

## 选项、环境变量、文件

| 选项 | 意思 |
|---|---|
| `--router NAME\|URL` | 路由器地址，或 `routers.json` 内的名称（默认 `$XIAOMI_ROUTER_URL`，否则 `http://192.168.31.1`） |
| `--timeout SECONDS` | 每个 HTTP 请求的超时（默认 15） |
| `--json` | 机器可读输出 |
| `--yes` / `--dry-run` | 写入：不问直接应用／只显示计划 |
| `--no-input` | 绝不提示，改以退出码 3 结束（也可用 `XIAOMI_ROUTER_NO_INPUT=1`，stdin 不是终端时同样生效） |
| `--expect-router-id ID` | 响应的机器报告的 `routerId` 不是这个时，在任何登录或变更之前拒绝（`init status` 会显示）。同一地址可能有两台机器响应时一定要加 |

全局选项放在命令前后都可以。请求不使用代理（即使设了 `http_proxy`），也不跟随转址。`XIAOMI_ROUTER_CONFIG_DIR` 可更改 `~/.config/xiaomi-router`。`XIAOMI_ROUTER_DEBUG=1` 在内部错误时打印 traceback。

| 文件（在 `~/.config/xiaomi-router`） | |
|---|---|
| `stok` | session token，一行（600；与早期原型读取的格式相同） |
| `stok.router` | token 属于哪台路由器（600） |
| `admin.password` | 可选的密码文件（600，由密码管理器或手动写入） |
| `login-refused.json` | 被拒绝或没有回复的密码指纹；挡住自动重试 |
| `labels.json` | 本机标签 `{MAC: 名称}`（600），由 `label` 写入 |
| `cache/oui.tsv` | IEEE MAC 登记表（600），由 `oui update` 写入 |
| `chips.json` | 可选：`audit` Wi-Fi 芯片表的额外行，以硬件代码为键（每行附来源网址） |
| `audit-state.json` | `audit --notify-url-file` 上次看到的情况，每台路由器一份（600）：不明 MAC 与 FAIL 项目，绝不含网址 |
| `login.lock` | 登录用的锁文件 |
| `routers/<host>.unit`、`admin.unit` | 存好的密码、钥匙串项目或 session 属于哪台机器（`routerId`） |
| `routers/<host>.lan` | 回路地址（端口转发）背后那台机器的局域网地址（来自 `init` 最后一个调用的回复、`lan set`，或用过且成功的 `--host-header`），附上那台机器的 routerId 以及是否有响应／已验证；只用于 `--host-header` 建议的文字，绝不用于账号密码判断 |

`init` 的记录放在配置目录之外：`~/.local/state/xiaomi-router/init-started/`（700），每台做过出厂登录的机器一个 `<routerId>.json`，机器设置完成前旁边留着向导 token，以及 `init.lock`。

## 退出码

| 码 | 意思 |
|---|---|
| 0 | 成功（写入：已应用并验证，或只是 dry run） |
| 1 | 失败：路由器错误码、非预期回复（信息会指出端点）、冲突、未验证、在提示时未确认 |
| 2 | 用法错误（未知选项、无效的端口 / IP / MAC / 路由器网址） |
| 3 | 需要输入：要确认或要密码，但输入已关闭 |
| 4 | 未登录、session 超时或登录被拒 |
| 6 | 连不到路由器 |
| 130 | 被中断 |

与 synology-nas-cli 重叠的码意义相同，不使用 5。

## MCP 服务器

```sh
claude mcp add xiaomi-router -- ~/xiaomi-router-cli/bin/xiaomi-router mcp
# 另一台路由器：... bin/xiaomi-router --router http://192.168.31.1 mcp
# 跳板机后面的机器，并锁定一台：... bin/xiaomi-router --router http://192.168.31.1 \
#     --via user@jumphost --expect-router-id ROUTER_ID mcp
```

服务器的 `--host-header`、`--via` / `--proxy-command` 与 `--expect-router-id` 跟 CLI 一样，应用到每个会连路由器的工具调用（每次调用自己开关隧道）；只在本机执行的工具（`where`、`scan`、`listen`、`modem`、`oui_*`、`label_*`）与带 `all: true` 的 `units` 不应用。

**Cursor**（`~/.cursor/mcp.json`）与 Claude Desktop 格式相同：

```json
{"mcpServers": {"router": {"command": "/home/you/xiaomi-router-cli/bin/xiaomi-router", "args": ["mcp"]}}}
```

**Google Antigravity**（`~/.gemini/config/mcp_config.json`）：

```json
{"mcpServers": {"router": {"command": "/home/you/xiaomi-router-cli/bin/xiaomi-router", "args": ["mcp"]}}}
```

请用绝对路径，服务器要跑在路由器所在局域网内的机器上。

JSON-RPC 2.0 over stdio，每行一条消息；stdout 只有协议内容。每个工具返回对应 `--json` 命令的 JSON，`_meta.exit_code` 是 CLI 的退出码。路由器地址在服务器启动时固定，所以调用无法把 token 送到别处。`where` 只问这台电脑自己网关公开的 `init_info`（不带 token）；`units` 带 `all: true` 时，用 `routers.json` 内每台路由器各自的 session 读取。

- READ 工具：`status`、`mesh`、`mesh_clients`、`credentials_status`、`devices`（`find`、`node`）、`track`（`targets` 以逗號分隔，`seconds` 最多 150 秒）、`watch`（`timeout` 最多 170 秒，符合客户端时限）、`wan`、`wifi`、`portfwd_list`、`dhcp_list`、`upnp_status`、`endpoints`、`endpoints_grep`、`units`（`all`）、`where`（`iface`、`arp`、`probe`）、`label_list`、`api_get`（`endpoint`、`params`；已遮蔽）、`firmware_check`、`led_status`、`block_list`、`bandwidth`、`qos_status`、`oui_lookup`、`scan`、`modem`、`listen` 與 `probe`（需 root：通常返回退出码 2 与给人执行的 `sudo` 命令）。
- WRITE 工具：`portfwd_add`、`portfwd_rm`、`portfwd_apply`、`dhcp_add`、`dhcp_rm`、`upnp_set`、`reboot`、`wifi_set`、`led_set`、`block`、`unblock`、`bandwidth_test`、`admin_password_set`（只列计划）、`label_set`、`label_rm`、`diag_export`、`config_backup`、`oui_update`（只写本机文件）。
  - 只返回计划，要带 `"confirm": true` 才应用。
  - 每个会连路由器的写入工具都可带 `"expect_router_id"`：响应的机器不是这个 routerId（`init_status` 会显示）时，在任何登录或变更之前就拒绝。服务器有 `--expect-router-id` 时，不同的 `expect_router_id` 会被拒绝。
  - `portfwd_add` / `portfwd_rm` 可带 `"apply": false` 做批量，最后调用 `portfwd_apply`；带 `"port_end"` 就是范围（`port`-`port_end`）。
  - 会变成位置参数的字符串（name、ip、mac、page）不能以 `-` 开头。
- 没有登录工具。工具会用存好的密码自动登录。被拒绝时返回退出码 4 且不重试，由人到终端执行 `xiaomi-router login`。

## 安全

- **不锁账号**：每次执行只有一次登录请求、绝不重试；被拒的密码会被记录且不再送出；平行执行共用一次尝试（见[登录与凭据](#登录与凭据)）。
- **写入先计划、再确认、最后读回**：冲突在送出任何东西之前就停下；读回比对整张表的前后，连带改到其他项目的写入会是 `NOT VERIFIED`。送出请求后才失败的写入会报告 `applied: true`，不会被重复应用。
- **输出没有秘密**：Wi-Fi 与 PPPoE 密码绝不显示，session token 不离开 token 文件，存好的密码不打印、不写 log、不放命令行；路由器传来的文字在显示前会去掉控制字符。
- **没有恢复出厂、关机、升级；`api` 只读**：`api` 只送已知的只读端点（其他端点要加 `--i-know-this-is-read-only`、不能带参数，而且绝不送 `login`：登录尝试会累计到锁定），回复里的秘密一律遮蔽。`portfwd rm` 绝不送 port 0（固件会因此删光所有规则）。
- **只限局域网**：对路由器的请求不用代理、不跟随转址；MCP 服务器的路由器地址在启动时固定。`where --probe`、`scan`、`modem` 只读网页标题、`Server` 头与 UPnP 描述，不带账号密码。唯一对互联网的请求是 `oui update`（standards-oui.ieee.org，HTTPS）；`audit --notify-url-file` 只发到你给的网址。

## 代理技能

[`skills/`](skills/) 内有四个采用开放 [Agent Skills](https://agentskills.io/specification) 格式的技能：

- `xiaomi-router`：代理如何用这个 CLI 操作路由器（凭据规则、计划／确认／验证、约 20 秒防火墙重启、MCP 用法、退出码、绝对不能做的事）。
- `home-network-port-forward`：这个端口该不该开、优先用隧道、CGNAT 与 ISP 限制、从外部测试、留下记录。
- `xiaomi-router-setup`：安全地设置新机器或出厂机器（`init` 每台只做一次出厂登录、`--expect-router-id`、先 `--dry-run`、固定 IP 线路用 `--wan-port`、`--resume`），接着 `lan set`、保留地址、端口范围转发与固定 WAN，以及把主机从 ISP 网段搬到路由器后面（附自动还原）。
- `network-identify`：用 `where`、`units`、`oui`、`scan`、`listen`、`modem`、`whois`、`topology`、`label` 只读地辨认任何网络：各命令何时用，以及它们绝不做的事。

```sh
skills/install.sh            # 链接到已存在的 ~/.claude ~/.cursor ~/.codex ~/.agents ~/.gemini ... skills 文件夹
skills/install.sh --copy     # 改用复制（标记文件 .installed-by-xiaomi-router-cli）；--dry-run、--uninstall
# Windows：skills\install.ps1
```

## 测试

```sh
tests/run_offline.sh
```

测试对象是假的 MiWiFi 路由器（127.0.0.1 上的标准库 `http.server`）与假的钥匙串，不会碰真的路由器或钥匙串。执行器用 `python3`，`uv python find 3.8` 找得到 Python 3.8 时也会再跑一次。

涵盖范围：

- 两种模式的登录哈希，对照 `shasum` 算出的值
- 每次执行一次尝试、凭据来源顺序与拒绝记录、平行执行、session 超时（401）
- 每个读取命令，包括 Wi-Fi 与 PPPoE 密码绝不进入输出
- 非预期的回复格式
- 每个写入：dry run、未确认、拒绝、已应用且验证、已应用但未验证、送出后失败
- MCP 服务器（用管道与真的子进程，stdout 只有 JSON-RPC）
- 示范用的 shim 与技能的 frontmatter

示范媒体：[docs/assets/demo/README.md](docs/assets/demo/README.md)。端点哪些已在实机验证、哪些只来自公开资料，见 [docs/API-NOTES.md](docs/API-NOTES.md)。

## 许可证

MIT，见 [LICENSE](LICENSE)。
