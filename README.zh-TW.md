# xiaomi-router-cli

**用終端機管理小米路由器，也能交給 AI 代理：狀態、Mesh、連線裝置、Wi-Fi、埠轉發、DHCP 保留位址、UPnP 等。每個變更都先列計畫、確認後才執行，並重新讀取驗證；也能辨認身邊任何網路（閘道類型、MAC 廠商、區網裝置、第二層監聽）。**

[English](README.md) · [繁體中文](README.zh-TW.md) · [简体中文](README.zh-CN.md)

[![Releases](https://img.shields.io/badge/releases-GitLab-fc6d26)](https://gitlab.com/aa22396584/xiaomi-router-cli/-/releases) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

程式碼庫、版本與問題回報：https://gitlab.com/aa22396584/xiaomi-router-cli

![xiaomi-router：status、WAN 埠、ports、埠範圍轉發的計畫與套用、where（模擬路由器）](docs/assets/demo.gif)

`xiaomi-router` 是小米路由器（MiWiFi / LuCI 網頁 API）的命令列工具，也是一個 stdio MCP 伺服器。只用 Python 標準庫，Python 3.8 以上就能跑，不必安裝任何套件。實機測試對象是 Xiaomi Router BE3600（RN06，韌體 2.0.83）加上 Mesh 子節點；其他 MiWiFi 韌體用同一系列 API，差異見 [docs/API-NOTES.md](docs/API-NOTES.md)。

與小米無關。「Xiaomi」「MiWiFi」是小米公司的商標。本頁的示範影片都是模擬的路由器與虛構的資料。

- [交給你的 AI 代理](#交給你的-ai-代理)
- [安裝](#安裝)
- [快速開始](#快速開始)
- [登入與憑證](#登入與憑證)
- [指令](#指令)
- [寫入：計畫、確認、驗證](#寫入計畫確認驗證)
- [更多路由器設定](#更多路由器設定)
- [辨認網路](#辨認網路)
- [選項、環境變數、檔案](#選項環境變數檔案)
- [結束碼](#結束碼)
- [MCP 伺服器](#mcp-伺服器)
- [安全](#安全)
- [代理技能](#代理技能)
- [測試](#測試)

## 交給你的 AI 代理

把下面這段貼給 Claude Code、Codex、Cursor、Gemini CLI 或任何會用工具的代理，在路由器所在的區網內的機器上執行：

```text
用 ~/xiaomi-router-cli（bin/xiaomi-router）把 40000-40010 埠轉到我的 VM 主機 192.168.31.60。先給我看計畫，我同意再套用。
```

![一句話交給 AI 代理：讀取路由器、列出計畫、詢問、套用、驗證（模擬：腳本演出的終端機、模擬路由器）](docs/assets/agent-demo.zh-TW.gif)

這段錄影是**模擬**：腳本演出的終端機（不是真的 AI 模型），執行的是真的 CLI，對象是帶有虛構資料的假路由器。英文版是 [`docs/assets/agent-demo.gif`](docs/assets/agent-demo.gif)。

代理會先讀取（`portfwd list`、`devices`），用 `--dry-run` 跑寫入指令，把計畫和約 20 秒的防火牆重啟告訴你，等你同意後才用 `--yes` 套用，並回報 `verified`。教代理這套流程的技能放在 [`skills/`](skills/)（[安裝](#代理技能)）。

## 安裝

直接用原始碼（不必安裝）：

```sh
git clone https://gitlab.com/aa22396584/xiaomi-router-cli.git ~/xiaomi-router-cli
~/xiaomi-router-cli/bin/xiaomi-router status       # bin/xr 是短別名
```

或 `pip install ~/xiaomi-router-cli`，得到 `xiaomi-router` 和 `xr` 兩個指令。

必須在路由器的區網內的機器上執行，路由器的網頁 API 只開放區網。

## 快速開始

```sh
xiaomi-router status                 # 型號、韌體、Mesh 節點數（不用登入）
xiaomi-router mesh                   # 主路由與子節點（不用登入）
xiaomi-router login                  # 一次就好，見下節
xiaomi-router devices                # 誰在網路上
xiaomi-router wifi                   # SSID、頻段、頻道（絕不顯示密碼）
xiaomi-router portfwd                # 埠轉發規則
xiaomi-router portfwd add nas-https 8443 192.168.31.20 --to 443 --dry-run
xiaomi-router --json dhcp list       # 任何指令都能加 --json 取得機器可讀輸出
```

路由器位址預設 `http://192.168.31.1`（小米出廠預設）。連別台路由器或 Mesh 子節點，用 `--router URL` 或環境變數 `XIAOMI_ROUTER_URL`。子節點的 `status`、`mesh` 只描述那個節點。

## 登入與憑證

路由器登入用 nonce 雜湊：密碼本身不會送出，只送 `sha256(nonce + sha256(password + key))`（舊韌體用 sha1，由 `xqsystem/init_info` 的 `newEncryptMode` 決定），`key` 與 `deviceId` 從登入頁讀取。登入成功得到 session token（`stok`），存在 `~/.config/xiaomi-router/stok`（目錄 700、檔案 600）。密碼不會被印出或寫進 log，連長度都不顯示。

小米路由器連續登入失敗會鎖住管理員登入，所以：

- **每次執行最多一次登入請求**，絕不自動重試。被拒時結束碼為 4，並明說。
- `login` 的密碼依序取自：
  1. `~/.config/xiaomi-router/admin.password`：權限 600、結尾不換行的檔案，可由密碼管理器寫入，或手動建立 600 檔案。其他使用者可讀的檔案會被拒絕。
  2. macOS 登入鑰匙圈，項目 service `xiaomi-router`、account 為路由器主機（例如 `192.168.31.1`）。`login --save-to-keychain` 問一次密碼、登入成功後才存。密碼經 stdin 交給 `/usr/bin/security`，不進命令列參數。設了 `XIAOMI_ROUTER_CONFIG_DIR` 時完全不用鑰匙圈。透過 SSH 時登入鑰匙圈回 -25308，同一個 `security` 呼叫會改以一次性 LaunchAgent 在圖形介面 session 執行一次。`login --forget` 刪除項目。其他系統沒有鑰匙圈。
  3. 手動輸入（`getpass`），只在終端機。`--no-input` 或沒有終端機時，在送出任何東西之前就以結束碼 3 結束。
- **自動登入**：指令需要 session 卻沒有，或路由器回 401（逾時）時，用存好的密碼（1 或 2）登入一次，再重送一次請求。
- **被拒絕的密碼**：記錄在 `~/.config/xiaomi-router/login-refused.json`，以來源（檔案或鑰匙圈）加上密碼的 SHA-256 指紋為鍵（不存密碼本身），與路由器位址無關。那組密碼之後不會被自動嘗試，一般的 `login` 也不會（直接以結束碼 4 結束、不跳輸入提示），直到密碼改變：重寫檔案，或用 `login --save-to-keychain`（一定問你輸入新密碼）。登入請求送出卻沒收到回覆時也一樣記錄（可能已被計數）；`login --retry-stored` 會再試存好的密碼一次。伺服器錯誤或非 JSON 的回覆不會被記錄（它不代表密碼有問題），但本次執行仍不重試。無法讀取的 `login-refused.json` 視為「全部被拒」，直到有人刪除它。
- 登入請求在程序之間以鎖檔案排隊（設定目錄內）：平行執行只會有一次嘗試，其他程序使用它存下的 session。
- `credentials status` 顯示密碼檔、鑰匙圈項目、session，以及自動登入是否開啟，絕不顯示密碼。
- `stok-from-safari`（macOS）從已登入路由器的 Safari 分頁取 token，並檢查它。
- `logout` 在路由器上結束 session，並刪除 token 檔。

`status` 與 `mesh` 永遠不登入。

## 指令

| 指令 | 功能 | 需登入 |
|---|---|---|
| `status` | 型號、韌體、國家、登入雜湊、Mesh 大小；有 session 時另有運行時間、CPU、記憶體、在線裝置數，以及一行 `health:` 摘要（韌體、運行時間、WAN 通斷、Mesh 節點有線／無線數、裝置、埠轉發數、UPnP）。建議最先執行 | 否 |
| `mesh [--clients]` | Mesh 節點：名稱、IP、型號、角色、連線方式（有線／無線）、連線裝置數。`--clients`（需登入）列出每個節點下的裝置，加上節點 MAC、回程、訊號；有線裝置另列（路由器不回報它接在哪個埠） | 否（`--clients` 需要） |
| `login [--save-to-keychain \| --retry-stored \| --forget]` | 見上節 | - |
| `logout` | 結束 session、刪除 token 檔 | - |
| `stok-from-safari` | 從已登入的 Safari 分頁取 token（macOS） | - |
| `credentials [status]` | 登入會從哪裡取密碼；自動登入開或關 | 否 |
| `devices [--find TEXT] [--node NAME\|IP]` | 名稱、MAC、IP、連線方式（有線 / 2.4G / 5G / 6G / 訪客 / Mesh…，依路由器自己網頁的 `type` 對照；只能用舊的公開對照時加 `?`）、無線裝置連在哪個 Mesh 節點（`parent` 為空的 Wi-Fi 裝置連在主路由自己的無線；有線顯示 `-`；對不上或有歧義時顯示 `unsure` 或 `NAME?`）、上線時間；JSON 另有 MAC 廠商 `vendor`。`--find` 比對名稱、IP、MAC（不分大小寫的子字串）；`--node` 只留下連在該節點的裝置 | 是 |
| `wan` | 連線方式（PPPoE / DHCP / 固定位址）、位址、ISP 端閘道、DNS、是否已連上（`status` 0 只表示還沒有位址）、API 有提供時的運行時間，以及 WAN 埠：網路線連線與速率（`wan_link`、`get_wan_status` 的 `wanSpeed`）；不含 PPPoE 帳密 | 是 |
| `wifi` | SSID、開關、頻段、頻道、頻寬、加密、隱藏；絕不顯示密碼，只說有沒有設 | 是 |
| `wifi set [--band 2g\|5g\|all] [--ssid NAME] [--password-file F] [--hidden on\|off] [--radio on\|off] [--band-steering on\|off] [--allow-no-wifi] [--from-wifi]` | 用設定頁自己的呼叫改 Wi-Fi 名稱、密碼（從檔案讀，權限 600）或隱藏，開關單一頻段（`--radio` 搭配 `--band 2g` 或 `5g`），或拆開／合併頻段（`--band-steering`）；沒指定的項目照路由器回報的值送回。**所有 Wi-Fi 裝置都會斷線並需重新連上。**這台主機連在該 Wi-Fi 上時拒絕，除非加 `--from-wifi`。有衛星走無線回程時不關任何頻段；全部頻段都關只能加 `--allow-no-wifi`，而且要從路由器列為有線的主機執行。拆開頻段又同時改東西時分兩次送（先拆，再改：韌體會忽略拆頻請求裡的開關變更，並把 5 GHz 改名為 `<名稱>_5G`）。合併時會說明哪些網路消失、哪些頻段會跟著重新開啟。沒有要改的就不送。讀回時確認頻段合一狀態、每個頻段的開關與其他網路。見[更多路由器設定](#更多路由器設定)。 | 是 |
| `api ENDPOINT [KEY=VALUE ...] [--i-know-this-is-read-only]` | 唯讀直通：用 session GET 一個已知的唯讀端點（`api/MODULE/METHOD`），回覆裡的秘密全部遮蔽；其他端點在送出前就拒絕 | 是 |
| `diag export FILE` | 把 17 個唯讀端點的遮蔽後 JSON 快照寫進新檔（600），給技術支援用 | 是 |
| `firmware [check]` | 有沒有新韌體（`xqsystem/check_rom_update`）；絕不升級 | 是 |
| `audit` / `audit fix [--only ITEMS] [--block MAC]` / `audit --notify-url-file F [--watch SECONDS]` | 唯讀安全檢查，每項一個 PASS / WARN / FAIL / SKIP：Wi-Fi 晶片（依硬體代碼查表）、韌體、UPnP、埠轉發、Wi-Fi 加密、沒標籤也沒保留的裝置、WAN 埠角色；`fix` 關 UPnP 並封鎖你指名的裝置（計畫、確認、驗證）；`--notify-url-file` 把新狀況送到 webhook。見[安全檢查](#安全檢查audit) | 是 |
| `led [status]` / `led on` / `led off` | 路由器的指示燈 | 是 |
| `block MAC` / `unblock MAC` / `block [list]` | 封鎖或恢復某台裝置的上網（它仍在區網內）；這台主機自己的 MAC 與 Mesh 節點會被拒絕 | 是 |
| `admin-password set --new-password-file F` | 規劃更改管理員密碼；這一版**只能 `--dry-run`**（網頁組請求的方式不明） | - |
| `config backup FILE [--keys K1,K2]` | 把路由器設定備份（網頁自己提供的項目）存成新檔（600）；檔案內含路由器的密碼 | 是 |
| `bandwidth` / `bandwidth test` | 目前 WAN 流量（下／上）／路由器的測速（會占滿線路最多一分鐘；先計畫、再確認） | 是 |
| `qos [status]` | QoS 開關、模式、頻寬 | 是 |
| `portfwd [list]` | 單埠與埠範圍規則 | 是 |
| `portfwd add NAME PORT\|A-B IP [--to PORT] [--proto tcp\|udp\|both] [--no-apply]` | 把 WAN 埠，或範圍 `A-B`（轉到相同的埠），轉到路由器區網內的位址（範圍用 `add_range_redirect`，已在 RN06 2.0.61 實機驗證） | 是 |
| `portfwd rm PORT\|A-B [--proto ...] [--no-apply]` | 刪除該外部埠的規則（範圍規則用起始埠，或完全相符的 `A-B`） | 是 |
| `portfwd apply` | 讓已儲存的規則生效 | 是 |
| `dhcp [list]` | DHCP 保留位址（MAC -> IP） | 是 |
| `dhcp add MAC IP\|--auto [--name NAME]` / `dhcp rm MAC` | 保留／釋放位址（`--auto`：DHCP 範圍之外下一個空位址） | 是 |
| `upnp [status]` / `upnp on` / `upnp off` | UPnP 狀態與區網裝置開的對應 | 是 |
| `reboot [--wait SECONDS]` | 重開機，等到路由器斷線再回應（預設 240 秒） | 是 |
| `endpoints [PAGE...] [--grep REGEX [--context N] [--chars N]] [--init [--fetch DIR]]` | 除錯：列出路由器自己網頁引用的 `api/...` 路徑；加 `--grep` 則印出符合行附近的網頁程式碼（`--chars N`：遇到很長的壓縮行，每個符合處前後各印 N 個字元）；`--init --fetch DIR` 把原廠機器的第一次設定精靈頁面、script 與 chunk 存進新目錄（不執行），供 `--grep` 搜尋。session token（`stok=...`）與長十六進位金鑰一律遮蔽 | 是 |
| `track IP\|MAC\|NAME... [--for 秒] [--every 秒]` | 最多 8 台裝置多久開始一次新連線（重新連線，或漫遊到另一個節點或頻段：路由器兩種情況都會把連線計時器歸零）：每 `--every` 秒（預設 10）讀一次裝置清單、共 `--for` 秒（預設 600），事件即時印到 stderr，最後列出每台的新連線、間隔，以及間隔是否固定（固定代表計時器，不是訊號）。清單上的節點與頻段即使裝置沒動也會跳，所以只計數、不當成漫遊。同一個節點再追一台當對照組；名稱比對到兩台時結束碼 2，一台都沒看到時結束碼 1；Ctrl-C 可提早結束並照樣產出結果 | 是 |
| `watch IP\|MAC\|NAME [--gone] [--wait 秒] [--interval 秒]` | 等到裝置出現在裝置清單（`--gone` 則等它消失），印出時間；成功結束碼 0，逾時 1（預設 300 秒、每 10 秒查一次）。整個過程共用一個 session，最多登入一次。（`--timeout` 仍是單一請求的逾時） | 是 |
| `lan [show]` / `lan set IP/PREFIX [--dhcp-start N --dhcp-end M]` | 區網位址、子網、DHCP 範圍／修改它們（會改變管理位址；先列計畫、確認、檢查新位址） | 是 |
| `wan static IP/MASK GATEWAY DNS [DNS2]` | 改用固定 WAN 位址（例如固定公網 IP）；計畫會警告 session 可能中斷 | 是 |
| `wan port [auto\|fixed N\|all-lan]` | WAN 埠角色：固定埠、WAN/LAN 自動偵測或全部 LAN，以及每個埠的角色（`get_ps_service`、`get_ps_map`）／修改（`set_ps_service`；路由器會重啟網路；`fixed N` 只接受它列出的埠）。線路上沒有 DHCP 或 PPPoE（固定 IP 線路）時，自動偵測永遠選不到 WAN 埠：請用 `fixed N` | 是 |
| `mode` | 這台路由器是什麼：獨立路由器、Mesh 主路由、中繼、AP | 否 |
| `routers [list]` / `routers add NAME URL [--note T]` / `routers rm NAME` | `routers.json` 內的路由器名稱（不含秘密），可用 `--router NAME` | 否 |
| `mesh scan` / `mesh add MAC [--locate T] [--wait N]` / `mesh status` | 附近未設定的節點、從主路由加入一個、加入狀態 | 是 |
| `candidates` | 從 `init_info` 列出附近未設定（原廠狀態）的小米裝置 | 否 |
| `nearby [--xiaomi] [--open]` | 路由器聽得到的 Wi-Fi，標示 xiaomi / factory / open / this-mesh | 是 |
| `whois IP\|MAC\|NAME` | 單一裝置的完整資訊：連線、節點、廠商推測、DHCP 保留、埠轉發、主機名稱 | 是 |
| `ports` | WAN 埠角色與實體連線（`get_ps_service`、`get_ps_map`、`wan_link`）、每個埠的角色、LAN 埠連線狀態、有線回程的子節點 | 是 |
| `topology` | WAN、埠、Mesh 節點與其裝置、附近未設定裝置，一次看完 | 是 |
| `units [--all]` | 看得到的每台小米裝置各一列：標籤、角色（main 主路由／satellite 子節點／standalone 獨立／factory 原廠）、LAN MAC（機身貼紙上的 MAC）、WAN MAC、硬體、韌體、國家、是否已設定、WAN 方式、位址與埠的連線／速率（主路由）、回程（子節點），以及附近未設定的裝置（設定用 SSID、RSSI；RN06 原廠機另有推測的 WAN MAC `wan_mac_guess`）。`--all`：`routers.json` 內每台路由器，每台裝置一列。見[辨認裝置](#辨認裝置) | 否（MAC 與 WAN 要有存好的 session；它絕不自己登入） |
| `where [--iface IF] [--arp] [--probe]` | 在任何主機上執行：這台主機的閘道是哪台裝置（MAC、標籤、硬體、韌體、原廠或已設定、國家）；不是小米路由器時說明它是什麼：另一台家用路由器，或 ISP 端的路由器（那就代表 ISP 線路是橋接的）。`--probe` 唯讀地辨識它（網頁標題、Server 標頭、UPnP 描述）；`--arp` 列出這台主機的 ARP 表，附標籤與廠商。見[辨認網路](#辨認網路) | 否 |
| `oui MAC` / `oui update` | MAC 廠商（取最長的 IEEE 前綴；標示本地管理與多播位址）／把 IEEE MA-L、MA-M、MA-S 登記表下載成本機快取，所有廠商查詢都會用它 | - |
| `probe IP [--for 秒]` | 區網上一台主機會不會掉、掉多久：大約每秒清掉並重新詢問一次 ARP（**需 root**；Windows 擋 ping 也會回 ARP），印出每次斷線（連續 2 秒以上沒回應才算，省電中的裝置不會被誤判）與長度，另一個 MAC 回應同一位址時會標出。拒絕本機位址、要經閘道的位址與永久 ARP 記錄。不碰路由器、不寫檔；只送 ARP 與一個送到 port 9 的空 UDP 封包。和 `track` 一起跑，就分得出漫遊（沒斷）還是重新連線 | - |
| `listen [--iface IF] [--seconds N]` | 用 `tcpdump` 被動監聽這台主機所在網段的第二層（**需 root**）：每個來源 MAC 的廠商、標籤與它送了什麼（LLDP、CDP、STP、DHCP 請求、PPPoE、ARP、SSDP、mDNS、不明 ethertype 與其頻率） | - |
| `scan [--wait S]` | 這台主機區網上回應 mDNS 與 SSDP 的裝置：名稱、型號、廠商、標籤（不需 root） | - |
| `modem [--iface IF]` | 試連常見的數據機管理位址；印出如何連到橋接數據機（暫時位址的指令，不會執行） | - |
| `label [list]` / `label MAC NAME` / `label rm MAC` | 依 MAC 為裝置取本機名稱（`labels.json`，只在這台電腦），`devices`、`mesh`、`units`、`where` 會顯示 | - |
| `init status` / `init router\|wired-ap\|wireless-relay\|mesh-node ...` | 用 CLI 做第一次設定精靈，見[用 CLI 快速設定](#用-cli-快速設定) | 否（原廠） |
| `mcp` | 以 stdin/stdout 提供 MCP 伺服器 | - |

沒有恢復原廠、關機或升級韌體的指令。

## 寫入：計畫、確認、驗證

每個寫入（`portfwd add|rm|apply`、`dhcp add|rm`、`upnp on|off`、`reboot`、`wifi set`、`led on|off`、`block`、`unblock`、`bandwidth test`、`config backup`，以及先前的 `lan set`、`wan static`、`mesh add`）都照這個流程：

1. 先讀取目前狀態，有衝突就在送出任何東西之前停下：埠已被轉發、MAC 或位址已被保留、要刪的規則或保留不存在。
2. 印出計畫：摘要與將送出的每個請求。
3. 要有 `--yes` 或輸入 `y` 才執行。`--dry-run` 什麼都不送（結束碼 0）。`--no-input` 或沒有終端機又沒 `--yes` 時結束碼 3（加 `--json` 時輸出含計畫）。
4. 重新讀取路由器，比對變更前後整張表，回報 `verified`（結束碼 0）或 `NOT VERIFIED`（結束碼 1）。若送出請求之後某一步失敗，輸出會寫 `applied: true`、`verified: false` 與錯誤：再試之前先讀取路由器。

埠轉發：`redirect_apply` 會重啟路由器防火牆，經過路由器的連線（SSH、VPN、通話、下載）會斷約 20 秒，計畫裡會寫明。要改多筆時，每筆 `add` / `rm` 加 `--no-apply`，最後執行一次 `portfwd apply`。`rm` 只會對找得到的規則送出刪除，並帶著它的埠：公開的舊韌體 LuCI 程式碼裡，`delete_redirect` 的 port 為 0 或沒帶時會刪光全部規則。套用之後，讀回最多等 30 秒讓路由器再次回應。

埠範圍：`portfwd add NAME 40000-40010 192.168.31.50` 送出路由器頁面自己的 `add_range_redirect`（`name`、`proto`、`fport`、`tport`、`ip`；讀自韌體 2.0.61 的 `web/prosetting/nat`，已在 RN06 2.0.61 實機驗證）；路由器把範圍轉到相同的埠，所以不接受 `--to`。`add` 會拒絕與同協定任何規則重疊的埠或範圍（`both` 與兩者都重疊）、路由器區網以外的位址（`xqnetwork/lan_info`；單埠也一樣）以及 port 0。`portfwd rm 40000` 刪除從 40000 開始的範圍（帶這個埠的 `delete_redirect`）；範圍內但不是起始埠的埠會被拒絕，並寫出是哪個範圍。`add` 也拒絕路由器自己的位址以及區網的網路位址與廣播位址；路由器列出讀不懂的規則（沒有埠、範圍沒有結尾、未知的協定）時一律拒絕，並寫出是哪條。`rm P` 而 P 同時是單埠規則與範圍的起始埠（不同協定）時，要加 `--proto` 或用 `P-B`。

`reboot` 無法像其他指令那樣讀回確認。它在不需登入的 `init_info` 停止回應、之後又在 `--wait` 秒內恢復回應時，才算驗證成功。`--wait 0` 不等待。

## 多台路由器

每台路由器各有自己的 session 與密碼檔，所以一台的 session 絕不會送到另一台：

| 檔案（在 `~/.config/xiaomi-router`） | |
|---|---|
| `routers/<host>.password` | 該路由器的管理員密碼（600）。`admin.password` 只用於預設路由器（`http://192.168.31.1`） |
| `routers/<host>.stok` | 該路由器的 session token（600）。預設路由器另外保留早期原型讀取的單行 `stok` |
| `routers.json` | `{名稱: {url, note}}`，不含秘密 |

```sh
xiaomi-router routers add annex http://192.168.50.1 --note "三台 Mac 用的路由器"
xiaomi-router --router annex status          # 名稱或網址都可以
xiaomi-router credentials                    # 列出所有已知的路由器
```

拒絕紀錄以存好的密碼（指紋）為單位，所以在一台被拒的錯誤密碼，也不會送到另一台。

## 辨認裝置

不必逐台登入，就能知道哪台是哪台：

```sh
xiaomi-router units                       # 路由器看得到的每台裝置：主路由、子節點、附近的原廠裝置
xiaomi-router label 02:00:00:00:00:01 A   # 用機身貼紙上的（LAN）MAC 為裝置命名
xiaomi-router units --all                 # routers.json 內每台路由器，每台裝置一列
xiaomi-router where                       # 在任何電腦上：我的閘道是哪台？原廠還是已設定？
xiaomi-router where --arp                 # 另列這台電腦的 ARP 表，附標籤與小米 OUI
```

- `units` 讀公開的 `init_info` 與 `topo_graph`（不需登入）：角色、硬體、韌體、國家、子節點的回程（有線或無線；路由器有回報時才有頻段），以及 `init_info` 列出的附近未設定裝置（MAC、設定用 SSID、硬體、RSSI）。有存好的 session 時再加上 LAN MAC（主路由取自 `xqnetwork/lan_info`，子節點取自裝置清單），主路由另加 WAN 方式、位址與 WAN MAC。它絕不自己登入。
- `init_info` 為附近未設定裝置回報的 MAC **不是**機身貼紙上的 MAC（實測最後一組不同）。`units` 在它後面加 `*` 並附註腳，JSON 放在 `seen_mac`（附 `seen_mac_source`），絕不放進 `lan_mac`；對這個 MAC 設的標籤照樣比對得到。
- 用機身貼紙上的 MAC（印在機身的 LAN MAC；設定用 Wi-Fi 名稱的結尾就是它的末幾碼）為裝置命名，不要用 IP。WAN MAC 是另一個位址，是 ISP 那端看到的。`units` 用兩個 MAC 都找得到裝置的標籤；`devices`、`mesh`、`where` 只比對它們顯示的那個 MAC，所以要在 ISP 那端的 `where --arp` 看到裝置，請也為 WAN MAC 取同一個標籤。
- `where` 讀這台主機的預設閘道（macOS 用 `route -n get default` 與 `arp`，Linux 用 `ip route` 與 `ip neigh`），再問閘道公開的 `init_info`（純 HTTP，3 秒）。閘道不是小米路由器時，顯示 MAC 廠商與它是哪一類路由器（見[辨認網路](#辨認網路)）。
- `where --arp` 對照哪個 MAC 持有哪個 IP，例如共用 ISP 網段上的公網 IP。ARP 分不出裝置是直接插在 ISP 閘道上，還是插在它後面的交換器上：這要有人去看線。

## 更多路由器設定

這些呼叫取自路由器自己的設定頁（BE3600 / RN06，韌體 2.0.83；其他型號與韌體未經測試）。存下的網頁程式碼沒看到的欄位，計畫會註明「部分推測」（[docs/API-NOTES.md](docs/API-NOTES.md#050-endpoints)）；請先 `--dry-run`。

```sh
xiaomi-router wifi set --ssid Office_Demo --dry-run              # 兩個頻段同一名稱（頻段整合開啟時）
xiaomi-router wifi set --band 5g --password-file ~/.wifi5.pw     # 從檔案（600）讀新的 5 GHz 密碼
xiaomi-router wifi set --band 2g --hidden on --yes
xiaomi-router block 02:00:00:00:00:31 && xiaomi-router block list && xiaomi-router unblock 02:00:00:00:00:31
xiaomi-router led off
xiaomi-router firmware check
xiaomi-router config backup ~/router-$(date +%F).backup         # 內含路由器密碼：請妥善保管
xiaomi-router bandwidth test --dry-run                           # 真正執行時會占滿對外線路
xiaomi-router api misystem/newstatus                             # 任何唯讀端點，秘密已遮蔽
xiaomi-router diag export ~/router-diag.json                     # 給技術支援：已遮蔽、權限 600
```

- `wifi set` 像設定頁一樣送出 `xqnetwork/set_all_wifi`（`bsd`，以及每個頻段的 `on`、`ssid`、`encryption`、`channel`、`bandwidth`、`hidden`、`txpwr`、`pwd`，還有 `user_confirm`）。送出前先讀這台路由器自己的 Wi-Fi 設定頁，頁面組的欄位不同就拒絕；沒指定的值照路由器回報的送回（設定的頻道，不是當下使用的頻道）；設定頁會先解碼的現有密碼不原樣送回；頻段整合開啟（單一網路）時所有頻段一起改。路由器要求確認 DFS 頻道的等待時間（`need_confirm`）時，像設定頁一樣帶 `user_confirm=1` 再送一次。裝置清單顯示這台主機連在 Wi-Fi 上時拒絕，除非加 `--from-wifi`：變更會讓它在中途斷線。
- `block` 送 `xqsystem/set_mac_filter mac=MAC wan=0`（`unblock`：`wan=1`），再從裝置清單的 `authority.wan` 讀回；離線的裝置會套用但無法讀回。
- `admin-password set` 只列計畫：設定頁用未讀到的程式碼組出 `oldPwd`、`newPwd`、`newPwd256`、`nonce`，錯誤的 `oldPwd` 可能算一次登入失敗。請在路由器網頁上改，再把新密碼存給 `login` 用。
- `api` 從設計上就只讀：這個韌體也會透過名稱看不出來的 GET 請求改設定（`misystem/led on=0`、`misystem/qos_mode`、`xqnetwork/set_lan_ip`），所以它只送一份已知唯讀端點清單裡的端點，每個只接受它自己的參數（`misystem/devicelist mlo`、`xqsystem/portforward ftype`；清單見 [docs/API-NOTES.md](docs/API-NOTES.md#050-endpoints)）。其他端點一律拒絕，除非加 `--i-know-this-is-read-only`，而且那時不能帶 `KEY=VALUE`，名稱含寫入動詞（`set_`、`add_`、`del`、`reboot`、`login`、`_test`…）的仍然拒絕；MCP 工具沒有這個例外。鍵名像 `pass`、`pwd`、`psk`、`key`、`token`、`secret`、`serial`、`imei`、`username`、`sn` 的值，以及序號格式的 `id`，都變成 `***`；session token 與長十六進位字串也一樣。`misystem/newstatus` 含明文的 Wi-Fi 密碼：絕不要直接傾印原始回覆，請用 `api`。

## 辨認網路

適用任何路由器、任何 ISP，在你執行的那台電腦上（macOS 或 Linux）：

```sh
xiaomi-router where --probe          # 閘道是：小米裝置、另一台家用路由器，或 ISP 端的路由器
xiaomi-router oui update             # 做一次：下載 IEEE 登記表，所有廠商推測都用完整清單
xiaomi-router scan                   # 回應 mDNS 或 SSDP 的印表機、電視、喇叭…
sudo xiaomi-router listen --seconds 60   # 這個網段上誰在說話（需 root：tcpdump）
xiaomi-router modem                  # 這台主機連得到數據機的管理頁嗎？
```

- `where` 依閘道的 MAC 廠商與位址判斷類型。電信級路由器廠商（Ericsson / Redback、Juniper、Nokia / Alcatel-Lucent），或位址不在家用範圍（10/8、172.16/12、192.168/16）的 Cisco / Huawei / ZTE 或不明廠商，就是 **ISP 端的路由器**：這台主機在 ISP 自己的網段上，所以 ISP 線路是橋接的，數據機（如果有）是 ARP 看不到的第二層設備。位址在家用範圍的 Cisco / Huawei / ZTE 則是「ISP 提供的家用閘道或 ISP 端路由器」。`--probe` 讀 `GET /`（狀態、`Server`、`<title>`；轉址只在同一位址、走 HTTP 時才跟隨），並送一次單播 UPnP M-SEARCH，只從閘道本身取描述（friendlyName、manufacturer、modelName）。不送任何帳密，也不做其他事。
- `oui update` 從 standards-oui.ieee.org 以 HTTPS（驗證憑證、只接受轉到 HTTPS、每檔上限 16 MiB）下載 `oui.csv`（MA-L）、`mam.csv`（MA-M）、`oui36.csv`（MA-S），存成 `~/.config/xiaomi-router/cache/oui.tsv`。查詢取最長前綴（MA-S 在 MA-M 內、MA-M 在 MA-L 內）；本地管理的 MAC（隨機或虛擬）沒有廠商。沒有快取時用小型內建表。
- `listen` 執行 `tcpdump -nn -e -l -v -i IF`（固定參數，不經 shell；`-v` 才會解出 LLDP、CDP、STP 與 DHCP 選項）`--seconds` 秒（預設 30），依來源 MAC 整理：LLDP 機箱／埠／系統名稱、CDP 裝置／埠／平台、STP 根橋、DHCP 請求（WAN 埠設成 DHCP 的路由器，例如未設定的裝置，或 IoT 裝置；附主機名稱與 vendor class）、PPPoE（PADO / PADS：ISP 的接取集中器，附 AC-Name）、ARP 宣告、SSDP、mDNS 名稱、802.1Q VLAN、IPv6 路由器通告、802.3 XID，以及不明 ethertype 與其頻率（交換器或數據機的廠商保活封包）。不是 root 時以結束碼 2 結束，並印出完整的 `sudo` 指令（會帶上你的設定目錄，好讓標籤生效）。
- `scan` 送一次 mDNS 查詢（服務清單與常見類型，再查它學到的類型）與一次 SSDP M-SEARCH，多播、TTL 1，列出每個回應者的名稱、型號、廠商與標籤（MAC 取自 ARP 表）。
- `modem` 試連 192.168.100.1、192.168.1.1、192.168.0.1、10.0.0.138、192.168.1.254（這台主機有直接路由時等 2 秒，要經預設閘道時只等 0.6 秒），只讀網頁標題與 `Server`。橋接數據機的管理位址在它與路由器之間那條線上：它會印出 macOS 與 Linux 上加入、移除該子網暫時位址的指令，讓你在那個網段上自己執行。
- 為找到的東西加標籤（`label MAC NAME`）：`where --arp`、`listen`、`scan` 都會顯示。RN06 原廠機在 `units` 會有 `wan_mac_guess`（44:F7:70:70 加上設定用 Wi-Fi 名稱結尾的 4 個十六進位字：只在兩台上看過，是推測）；為那個 MAC 加標籤，就能在 ISP 那端認出這台。

## 安全檢查（audit）

`audit` 讀路由器的設定，回報安全狀態與對外暴露，每項一行：PASS、WARN、FAIL 或 SKIP，附證據與提示。它什麼都不改。有任何一項 FAIL 時結束碼為 1。讀取失敗、或回覆裡沒有該項要讀的欄位，一律是 SKIP，絕不會是 PASS。

```sh
xiaomi-router audit                  # 唯讀報告
xiaomi-router --json audit           # items[] {id, status, title, hint, evidence}、summary、scope
xiaomi-router audit fix --dry-run    # `audit fix` 會改什麼
xiaomi-router audit fix --block 02:00:00:00:00:31   # 關 UPnP、封鎖一台不明裝置：計畫、確認、驗證
xiaomi-router audit --notify-url-file ~/.config/xiaomi-router/hook.url --watch 600   # 有新狀況時通知（網址放在 600 的檔案）
```

| 項目 | PASS | WARN / FAIL | SKIP |
|---|---|---|---|
| `wifi_chip` | 表裡每台機器都是非 MediaTek 的 Wi-Fi 晶片 | WARN：有一台是 MediaTek Wi-Fi 晶片（見下） | 有一台的硬體代碼不在表裡 |
| `firmware` | 主路由器說沒有更新 | WARN：有更新（請在路由器頁面安裝；本工具絕不升級） | 路由器沒回答 |
| `upnp` | UPnP 關閉 | WARN：開著，列出區網裝置開的對應 | 讀取失敗 |
| `port_forwards` | 沒有規則 | WARN：每條把區網主機開到外面的規則 | 讀取失敗 |
| `wifi_security` | 每個開著的網路都是 WPA2 或 WPA3 | WARN：WPA / WPA2 混合、只有 WPA，或允許 TKIP；FAIL：開放或 WEP | 不認得的加密值 |
| `unknown_devices` | 每台上線裝置都有標籤（`label`）或 DHCP 保留 | WARN：其餘的，附 MAC、廠商、名稱與節點 | 讀取失敗 |
| `wan` | WAN 埠角色與線路相符 | WARN：固定 IP 線路上開著 WAN/LAN 自動偵測 | 不是路由器模式，或讀不到 WAN 類型 |

- **`wifi_chip` 是查表，不是探測。** 用每台機器的硬體代碼（取自公開的 `init_info` 與 `topo_graph`）查一張每列都附來源的小表：BE3600 系列（RD15、RD16、RN06）是 Qualcomm（IPQ5312 加 QCN6402）。不在表裡的代碼是 SKIP，絕不會是 PASS；讀不到衛星時整項也是 SKIP。MediaTek 的列是 WARN：2026 年 12 月公開的 MediaTek `mt_wifi` 驅動程式漏洞只能靠韌體更新修補，據報 Wi-Fi 設定（關 WPS、WPA3、PMF）擋不住。其他型號可在設定目錄的 `chips.json` 加列（欄位相同：`vendor`、`wifi_gen`、`chips`、`source`（打得開的 http(s) 網址）、`retrieved`）；缺欄位的列會被忽略，並在報告中列出。
- **範圍**：只看設定狀態與對外暴露。不偵測攻擊或入侵，也不讀 WPS（CLI 讀的端點沒有回報它）。衛星的韌體版本在路由器有回報時才會列出（BE3600 2.0.83 不回報），而且路由器只替主路由器回答更新檢查。
- **`audit fix`** 只組合 CLI 既有的寫入：確認前先列出每一項的計畫（TARGET UNIT 與請求），會被拒絕的寫入在此時就拒絕，什麼都不送；確認一次後，每項照原指令送出並讀回，遇到第一個失敗或未驗證就停：`upnp` 為 WARN 時 `upnp off`，以及每個 `--block MAC`（必須是此刻的不明裝置，否則在送出任何東西前就拒絕）各做一次 `block MAC`。不會封鎖你沒指名的裝置，也絕不改韌體、Wi-Fi 加密、埠轉發或 WAN 埠：這些項目只印出該怎麼做。`--only upnp,unknown_devices` 可限縮。套用後會再跑一次檢查。
- **`--notify-url-file F`**：跟上次比，有未標籤也未保留的裝置上線、或有項目變成 FAIL 時，POST JSON（`new_unknown_devices`、`new_fail`、`summary`）。第一次只記錄基準、不送；狀態（`audit-state.json`，600，每台路由器一份）只在送成功後才更新。`--watch SECONDS`（至少 10）重複執行直到中斷。網址只從擁有者才能讀的檔案（600：webhook 網址通常含 token）讀取，絕不放在命令列，也絕不印出或存檔；不跟隨轉址（視為送出失敗）。`--json` 搭配 `--watch` 時每輪印一個 JSON 物件。session 過期時以結束碼 4 結束（不會自己再登入）；第一輪失敗就直接結束，之後讀取或送出失敗則下一輪再試。
- MCP：`audit` 工具是 READ，只跑報告；`audit fix` 只有 CLI 有。

## 用 CLI 快速設定

`init` 是路由器第一次設定精靈的終端機版，對象是原廠狀態的機器（`init status` 顯示 `factory` 與精靈提供的模式；`candidates` 找附近的機器）。密碼只從**檔案**（權限 600）讀取，絕不放在參數。輸入照精靈自己的規則：管理員密碼 10-63 個可列印 ASCII 字元、不含空白，大寫、小寫、數字、符號至少三種；Wi-Fi 密碼 8-63 個可列印 ASCII 字元、不含空白（機器回報 `complexPwd` 或 `wifi_complexPwd` 為 1 時要 10 個以上且至少三種）；Wi-Fi 名稱最多 28 位元組；國家必須在機器的清單裡（`xqsystem/country_code`）。已設定過的路由器會被拒絕；`--force-reinit` 也會被拒絕（最後一個呼叫用原廠密碼當舊密碼加密新密碼）：請改為恢復原廠。每個呼叫都先列計畫（`--dry-run` 逐項顯示，秘密已遮蔽）。

**在另一台小米路由器也位於 192.168.31.1 時設定新機器**（透過跳板機）：照 [docs/RUNBOOK-NEW-UNIT.md](docs/RUNBOOK-NEW-UNIT.md)（英文）一步一步做。重點：整個流程用同一個設定目錄、同一種 `--router http://192.168.31.1` 寫法，對新機器的每個指令都加 `--via user@jumphost`；先對現有路由器 `login` 綁定它存好的密碼；用 `init status` 取得新機器的 `routerId`，之後都加 `--expect-router-id`；先 `--dry-run` 檢查計畫（TARGET UNIT、key/iv 來源、國家、密碼規則）；`init` 放背景執行、逾時至少 600 秒、送出後不要中斷；`lan set` 前先在跳板機加一個新子網的暫時別名。兩台機器都在 `192.168.31.1` 時，絕不執行不加 `--via` 與 `--expect-router-id` 的 `lan set`。

**每台機器只做一次原廠登入**：送出原廠登入前，`init` 為這台機器寫一筆紀錄（`~/.local/state/xiaomi-router/init-started/<routerId>.json`，權限 600，以獨占方式建立；放在設定目錄之外，所以換了 `XIAOMI_ROUTER_CONFIG_DIR` 或位址寫法也找得到），送出最後一個呼叫前再更新；機器回報 `inited` 為 1 後刪除。同一時間只跑一個 `init`（鎖）。對同一台機器的第二次 `init` 會被拒絕。若上一次在最後一個呼叫之前就停了，`--resume` 用那次留下的精靈 token（存在紀錄旁，600）從失敗的步驟繼續，不再做原廠登入；機器不再接受該 token 時就停下。`--init-was-interrupted`（須經擁有者同意）再做一次原廠登入。最後一個呼叫被以錯誤碼拒絕、機器仍回報 `inited` 0 時：沒有任何改變、管理員密碼仍是原廠的，但這台機器的原廠登入已用掉：恢復原廠，或 `--init-was-interrupted`。最後一個呼叫可能已被接受後，即使加這些選項也拒絕：管理員密碼多半已是新的，請用它登入。在最後一個呼叫之後被中斷（Ctrl-C、SIGTERM）也會印出同樣的建議。只有在刻意恢復原廠後才刪除紀錄。

**存好的密碼與 192.168.31.1**：每台原廠機器都在 `192.168.31.1`。`init` 絕不載入或送出這個位址存好的 session 或密碼（只用它自己的精靈 token）。`--save-password` 在最後一個呼叫送出時就把新的管理員密碼存到 `routers/<host>.password`（600），並綁定這台機器的 `routerId`（存好的密碼絕不會送給原廠狀態的機器；最後一個呼叫被拒時會收回）；這個位址已有存好的密碼時拒絕（`--replace-password-file` 才允許）。存好的密碼、鑰匙圈項目與 session 各自綁定當時那台機器（`routers/<host>.unit`；共用的 `admin.password` 有自己的 `admin.unit`）。另一台機器或原廠狀態的機器回應時都不會送出。沒有綁定的（0.4.1 之前的檔案）絕不會自動送到 `192.168.31.1`：要明確執行一次 `xiaomi-router --router http://192.168.31.1 login` 綁定（錯誤訊息會印出這個指令）；其他位址則在用它成功一次後綁定。對原廠狀態的機器手動 `login` 會被拒絕。每個寫入的計畫第一行是 `TARGET UNIT`（routerId、硬體、名稱、韌體）；`--expect-router-id ID` 在任何登入或變更之前拒絕其他機器。設了 `XIAOMI_ROUTER_CONFIG_DIR` 時完全不用鑰匙圈。

**原廠機器的事前檢查**：用 `--dry-run` 執行完全相同的 `init` 指令。它只送不帶 token 的讀取（`init_info`、機器的頁面與其精靈 script、`country_code`），並檢查正式執行需要的東西：機器的 `routerId`、它自己精靈 script 裡的 key 與 IV、國家、密碼規則。

**送出的內容**：對原廠機器，`init router`（與 `wired-ap`）送出路由器自己精靈送的呼叫，內容取自精靈原始碼（韌體 2.0.61；路由器模式搭配 DHCP WAN 已在原廠 RN06 上**實機驗證**，其他模式與 WAN 類型尚未在真機上執行過，請先 `--dry-run`）。送出任何東西之前，先從機器自己的精靈 script 讀出 key 與 IV（原廠機器提供的是精靈頁面，不是登入頁），並確認就是精靈自己的（計畫中顯示 `key/iv: the wizard's own, read from /static/js/init.<hash>.js`）；原廠登入與最後一個呼叫的 nonce 裝置欄位是空的，與精靈相同。順序：精靈自己的登入（原廠密碼 `admin`、`init=1`、`privacy=1`，即精靈裡「我同意」的勾選，表示接受小米的使用者協議與隱私政策；只試一次，絕不重試）；`misystem/set_location`（`--country`，預設用路由器回報的國家代碼）與 `misystem/set_language`（`--language`，預設 `en`）；`xqnetwork/check_wan_type`（只讀：除非它回報不支援 160 MHz，`bw160` 送 "1"；讀取失敗時只警告並送 "1"；`--no-bw160` 送 0）；路由器模式的 `misystem/set_ps_service`（上網方式頁的「不設 VLAN」：`service=wantag interface=wan vid=0 opt=clean priority=0 profile=0`）與 WAN 呼叫 `xqnetwork/set_wan_new`（DHCP、固定 IP 或 PPPoE）；`misystem/vas_switch`（自動更新開或關；精靈不看它的回應，所以被拒只是警告）；最後是 `misystem/set_router_normal`（或帶 `initialize=1` 的 `set_router_lanap_init`）：Wi-Fi 名稱與密碼（合併或分頻）、路由器名稱、`bw160`，以及管理員密碼 `nonce` / `oldPwd` / `newPwd` / `newPwd256`（AES-128-CBC，純 Python，測試中以 NIST 向量與 `openssl` 交叉驗證）/ `routerPwd`。最後一個呼叫的 nonce 時間比登入的晚至少一秒（路由器只接受較晚的）。每個呼叫最多等 50 秒，最後一個 90 秒，與精靈相同。之後 `init` 等 `init_info` 回報 `inited` 為 1（最多 90 秒加上最後回應的 `cac_time`，預設 69），重開機期間也繼續等。PPPoE 會像精靈一樣最多等 60 秒讓撥號完成（`--no-wait-pppoe` 不等）；帳號或密碼錯誤（代碼 691）或對方沒有回應（678）時，在最後一個呼叫之前停止，機器維持原廠狀態。最後一個呼叫之後的任何失敗都會說：不要再執行 `init`，管理員密碼多半已是新的。`lan set` 先讀路由器自己的 `web/setting/lannetset` 頁，頁面沒用到那些呼叫就拒絕；修改後等新位址回應（重開機與 HTTP 5xx 期間繼續等；有 `--via` / `--proxy-command` 時經第二條通道），新位址讀回需要登入時回報「已套用、未檢查」，同一個 `routerId` 在新位址回應後，把存好的密碼、session 與機器綁定移到新位址（預設路由器的 `admin.password` 是複製，不是移動）。以下**尚未驗證，需要原廠機器**（只有公開資料）：時區（`--timezone`）、`wireless-relay` 的呼叫。設定後的 `lan set` 已在 RN06 上實機驗證，`wan static` 尚未在真機上執行過。計畫中這些步驟標示 `[UNVERIFIED]`。精靈的表單沒有區網位址欄位，所以 `--lan` 會被拒絕：`init router` 之後馬上執行 `lan set IP/PREFIX`（需要登入）。

**計畫會警告**：Wi-Fi 名稱與密碼會改變，連在該 Wi-Fi 上的裝置（例如跳板機）會斷線，必須用新名稱與密碼重連。

```sh
xiaomi-router --router http://192.168.31.1 init status
xiaomi-router endpoints --init --grep wan                     # 精靈自己的頁面，原廠機器不用登入
xiaomi-router endpoints --init --fetch ./wizard-files         # 把精靈的頁面、script 與 chunk 存進新目錄

# 路由器模式：2.4 與 5 GHz 同名，DHCP WAN（精靈自己的呼叫）
xiaomi-router init router --ssid MyWifi --wifi-password-file wifi.pw --admin-password-file admin.pw --save-password

# 路由器模式：分頻、路由器名稱、開啟自動升級
xiaomi-router init router --no-merge-bands --ssid MyWifi --ssid-5g MyWifi-5G --wifi-password-file wifi.pw \
  --admin-password-file admin.pw --router-name annex --auto-upgrade

# 路由器模式搭配固定 WAN 或 PPPoE（取自精靈原始碼，尚未在真機上執行：先 --dry-run）
# 固定 IP 線路沒有 DHCP 或 PPPoE，自動偵測選不到 WAN 埠：用 --wan-port 指定
xiaomi-router init router --wan static 203.0.113.10/29 --gateway 203.0.113.9 --dns 203.0.113.53,203.0.113.54 --wan-port 4 \
  --ssid MyWifi --wifi-password-file wifi.pw --admin-password-same-as-wifi
xiaomi-router init router --wan pppoe --pppoe-user user@isp.example --pppoe-password-file pppoe.pw \
  --ssid MyWifi --wifi-password-file wifi.pw --admin-password-file admin.pw

# 接著設定區網子網（需要新的管理員密碼：--save-password 或 `login`）
xiaomi-router --router http://192.168.31.1 lan set 192.168.50.1/24 --dhcp-start 100 --dhcp-end 200

# 其他精靈模式（尚未驗證：需要原廠機器）
xiaomi-router init wired-ap --ssid MyWifi --wifi-password-file wifi.pw --admin-password-file admin.pw
xiaomi-router init wireless-relay --upstream-ssid HomeWifi --upstream-password-file up.pw \
  --ssid MyWifi --wifi-password-file wifi.pw --admin-password-file admin.pw
xiaomi-router init mesh-node --main mainrouter          # 由主路由加入這台（`mesh scan`、`mesh add`）
```

**連到原廠機器**：原廠機器只認自己的名稱（`router.miwifi.com`），對其他 `Host` 標頭會轉址；CLI 偵測到轉址後會改用 `Host: router.miwifi.com`（也可用 `--host-header NAME`）。只有另一台機器連得到的路由器：`--via user@jumphost`（`ssh -L` 轉發，結束時關閉）或 `--proxy-command "CMD %h %p"`（讓 stdin/stdout 接到路由器的指令，類似 ssh `ProxyCommand`），例如 `--proxy-command "ssh user@jumphost -W %h:%p"`。session 與密碼仍以路由器自己的位址為鍵。請優先用這兩種方式，而不是自己開的埠轉發（`--router http://127.0.0.1:PORT`）：設定完成的機器只在 `Host` 標頭是它的區網位址時才回應（RN06 2.0.61：`127.0.0.1:PORT` 得到 HTTP 502，`router.miwifi.com` 得到 400），所以經過這種轉發要加 `--host-header <區網位址>`；CLI 知道這個位址時（`init` 最後一個呼叫的回覆，或經這個轉發執行的 `lan set`），錯誤訊息會寫出來。經這種轉發執行 `lan set` 之後，把轉發改指向 `NEW_IP:80`，並用 `--host-header NEW_IP`。

尚未實作：`--no-mesh-autojoin`（沒看過對應端點，會被拒絕並提示）與 `mesh remove`（請在路由器的 Mesh 頁面操作）。細節與端點清單見 [docs/API-NOTES.md](docs/API-NOTES.md)。

## 操作手冊：為三台 Mac 加一台路由器

適用於獨立路由器（路由器模式、固定公網 WAN 位址、自己的子網），不加入現有 Mesh：

1. **實體接線**：新路由器的 WAN 埠接到提供新 WAN 的交換器或數據機，**絕不要接到 Mesh 的區網**。開機時離 Mesh 子節點遠一點。如果這台機器自己加入了 Mesh，必須先恢復原廠（按住 reset 鍵直到燈號改變）；在舊的主路由上用 `xiaomi-router candidates` 確認它不再被列為候選，再對新路由器執行 `init status`，應顯示 `factory`。
2. **第一次設定**（以文件用位址為例）：WAN `203.0.113.10/29`、閘道 `203.0.113.9`、DNS `203.0.113.53`；區網 `192.168.50.1/24`（要與 Mesh 的 `192.168.31.0/24` 不同）；Wi-Fi 名稱與密碼；管理員密碼。從接在它區網埠的電腦執行：`init router --ssid ... --wifi-password-file ... --admin-password-file ... --save-password`（精靈自己的呼叫），接著 `lan set 192.168.50.1/24` 與 `wan static 203.0.113.10/29 203.0.113.9 203.0.113.53`（`lan set` 已實機驗證，`wan static` 尚未在真機上執行過：先 `--dry-run`，session 可能中斷），或用路由器自己的精靈。
3. **登記**：`xiaomi-router routers add annex http://192.168.50.1`。
4. **驗證**：`--router annex wan`（模式 static，位址 `203.0.113.10`）、`--router annex lan`、`--router annex mode`（獨立，不屬於 Mesh）、`--router annex ports`。
5. **替 Mac 保留位址**：每台 Mac 的 MAC 執行 `--router annex dhcp add 02:00:00:00:00:A1 --auto --name mac-one --yes`（用 Mac 的 Wi-Fi／乙太網路位址，不是私人 Wi-Fi 位址）。
6. **VM 埠轉發**：`--router annex portfwd add vm1-ssh 2222 192.168.50.2 --to 22 --dry-run`，再加 `--yes`。套用會重啟防火牆（約 20 秒）。管理用途優先用隧道，不要用轉發。

## 選項、環境變數、檔案

| 選項 | 意思 |
|---|---|
| `--router NAME\|URL` | 路由器位址，或 `routers.json` 內的名稱（預設 `$XIAOMI_ROUTER_URL`，否則 `http://192.168.31.1`） |
| `--timeout SECONDS` | 每個 HTTP 請求的逾時（預設 15） |
| `--json` | 機器可讀輸出 |
| `--yes` / `--dry-run` | 寫入：不問直接套用／只顯示計畫 |
| `--no-input` | 絕不提示，改以結束碼 3 結束（也可用 `XIAOMI_ROUTER_NO_INPUT=1`，stdin 不是終端機時同樣生效） |
| `--expect-router-id ID` | 回應的機器回報的 `routerId` 不是這個時，在任何登入或變更之前拒絕（`init status` 會顯示）。同一位址可能有兩台機器回應時一定要加 |

全域選項放在指令前後都可以。請求不使用代理（即使設了 `http_proxy`），也不跟隨轉址。`XIAOMI_ROUTER_CONFIG_DIR` 可更改 `~/.config/xiaomi-router`。`XIAOMI_ROUTER_DEBUG=1` 在內部錯誤時印出 traceback。

| 檔案（在 `~/.config/xiaomi-router`） | |
|---|---|
| `stok` | session token，一行（600；與早期原型讀取的格式相同） |
| `stok.router` | token 屬於哪台路由器（600） |
| `admin.password` | 選用的密碼檔（600，由密碼管理器或手動寫入） |
| `login-refused.json` | 被拒絕或沒有回覆的密碼指紋；擋住自動重試 |
| `labels.json` | 本機標籤 `{MAC: 名稱}`（600），由 `label` 寫入 |
| `cache/oui.tsv` | IEEE MAC 登記表（600），由 `oui update` 寫入 |
| `chips.json` | 選用：`audit` Wi-Fi 晶片表的額外列，以硬體代碼為鍵（每列附來源網址） |
| `audit-state.json` | `audit --notify-url-file` 上次看到的狀況，每台路由器一份（600）：不明 MAC 與 FAIL 項目，絕不含網址 |
| `login.lock` | 登入用的鎖檔案 |
| `routers/<host>.unit`、`admin.unit` | 存好的密碼、鑰匙圈項目或 session 屬於哪台機器（`routerId`） |
| `routers/<host>.lan` | 迴路位址（埠轉發）背後那台機器的區網位址（來自 `init` 最後一個呼叫的回覆、`lan set`，或用過且成功的 `--host-header`），附上那台機器的 routerId 以及是否有回應／已驗證；只用於 `--host-header` 建議的文字，絕不用於帳密判斷 |

`init` 的紀錄放在設定目錄之外：`~/.local/state/xiaomi-router/init-started/`（700），每台做過原廠登入的機器一個 `<routerId>.json`，機器設定完成前旁邊留著精靈 token，以及 `init.lock`。

## 結束碼

| 碼 | 意思 |
|---|---|
| 0 | 成功（寫入：已套用並驗證，或只是 dry run） |
| 1 | 失敗：路由器錯誤碼、非預期回覆（訊息會指出端點）、衝突、未驗證、在提示時未確認 |
| 2 | 用法錯誤（未知選項、無效的埠 / IP / MAC / 路由器網址） |
| 3 | 需要輸入：要確認或要密碼，但輸入已關閉 |
| 4 | 未登入、session 逾時或登入被拒 |
| 6 | 連不到路由器 |
| 130 | 被中斷 |

與 synology-nas-cli 重疊的碼意義相同，不使用 5。

## MCP 伺服器

```sh
claude mcp add xiaomi-router -- ~/xiaomi-router-cli/bin/xiaomi-router mcp
# 另一台路由器：... bin/xiaomi-router --router http://192.168.31.1 mcp
# 跳板機後面的機器，並鎖定一台：... bin/xiaomi-router --router http://192.168.31.1 \
#     --via user@jumphost --expect-router-id ROUTER_ID mcp
```

伺服器的 `--host-header`、`--via` / `--proxy-command` 與 `--expect-router-id` 跟 CLI 一樣，套用到每個會連路由器的工具呼叫（每次呼叫自己開關隧道）；只在本機執行的工具（`where`、`scan`、`listen`、`modem`、`oui_*`、`label_*`）與帶 `all: true` 的 `units` 不套用。

**Cursor**（`~/.cursor/mcp.json`）與 Claude Desktop 格式相同：

```json
{"mcpServers": {"router": {"command": "/home/you/xiaomi-router-cli/bin/xiaomi-router", "args": ["mcp"]}}}
```

**Google Antigravity**（`~/.gemini/config/mcp_config.json`）：

```json
{"mcpServers": {"router": {"command": "/home/you/xiaomi-router-cli/bin/xiaomi-router", "args": ["mcp"]}}}
```

請用絕對路徑，伺服器要跑在路由器所在區網內的機器上。

JSON-RPC 2.0 over stdio，每行一則訊息；stdout 只有協定內容。每個工具回傳對應 `--json` 指令的 JSON，`_meta.exit_code` 是 CLI 的結束碼。路由器位址在伺服器啟動時固定，所以呼叫無法把 token 送到別處。`where` 只問這台電腦自己閘道公開的 `init_info`（不帶 token）；`units` 帶 `all: true` 時，用 `routers.json` 內每台路由器各自的 session 讀取。

- READ 工具：`status`、`mesh`、`mesh_clients`、`credentials_status`、`devices`（`find`、`node`）、`track`（`targets` 以逗號分隔，`seconds` 最多 150 秒）、`watch`（`timeout` 最多 170 秒，符合客戶端時限）、`wan`、`wifi`、`portfwd_list`、`dhcp_list`、`upnp_status`、`endpoints`、`endpoints_grep`、`units`（`all`）、`where`（`iface`、`arp`、`probe`）、`label_list`、`api_get`（`endpoint`、`params`；已遮蔽）、`firmware_check`、`led_status`、`block_list`、`bandwidth`、`qos_status`、`oui_lookup`、`scan`、`modem`、`listen` 與 `probe`（需 root：通常回傳結束碼 2 與給人執行的 `sudo` 指令）。
- WRITE 工具：`portfwd_add`、`portfwd_rm`、`portfwd_apply`、`dhcp_add`、`dhcp_rm`、`upnp_set`、`reboot`、`wifi_set`、`led_set`、`block`、`unblock`、`bandwidth_test`、`admin_password_set`（只列計畫）、`label_set`、`label_rm`、`diag_export`、`config_backup`、`oui_update`（只寫本機檔案）。
  - 只回傳計畫，要帶 `"confirm": true` 才套用。
  - 每個會連路由器的寫入工具都可帶 `"expect_router_id"`：回應的機器不是這個 routerId（`init_status` 會顯示）時，在任何登入或變更之前就拒絕。伺服器有 `--expect-router-id` 時，不同的 `expect_router_id` 會被拒絕。
  - `portfwd_add` / `portfwd_rm` 可帶 `"apply": false` 做批次，最後呼叫 `portfwd_apply`；帶 `"port_end"` 就是範圍（`port`-`port_end`）。
  - 會變成位置參數的字串（name、ip、mac、page）不能以 `-` 開頭。
- 沒有登入工具。工具會用存好的密碼自動登入。被拒絕時回傳結束碼 4 且不重試，由人到終端機執行 `xiaomi-router login`。

## 安全

- **不鎖帳號**：每次執行只有一次登入請求、絕不重試；被拒的密碼會被記錄且不再送出；平行執行共用一次嘗試（見[登入與憑證](#登入與憑證)）。
- **寫入先計畫、再確認、最後讀回**：衝突在送出任何東西之前就停下；讀回比對整張表的前後，連帶改到其他項目的寫入會是 `NOT VERIFIED`。送出請求後才失敗的寫入會回報 `applied: true`，不會被重複套用。
- **輸出沒有秘密**：Wi-Fi 與 PPPoE 密碼絕不顯示，session token 不離開 token 檔，存好的密碼不印、不寫 log、不放命令列；路由器傳來的文字在顯示前會去掉控制字元。
- **沒有恢復原廠、關機、升級；`api` 只讀**：`api` 只送已知的唯讀端點（其他端點要加 `--i-know-this-is-read-only`、不能帶參數，而且絕不送 `login`：登入嘗試會累計到鎖定），回覆裡的秘密一律遮蔽。`portfwd rm` 絕不送 port 0（韌體會因此刪光所有規則）。
- **只限區網**：對路由器的請求不用代理、不跟隨轉址；MCP 伺服器的路由器位址在啟動時固定。`where --probe`、`scan`、`modem` 只讀網頁標題、`Server` 標頭與 UPnP 描述，不帶帳密。唯一對網際網路的請求是 `oui update`（standards-oui.ieee.org，HTTPS）；`audit --notify-url-file` 只送到你給的網址。

## 代理技能

[`skills/`](skills/) 內有四個採開放 [Agent Skills](https://agentskills.io/specification) 格式的技能：

- `xiaomi-router`：代理如何用這個 CLI 操作路由器（憑證規則、計畫／確認／驗證、約 20 秒防火牆重啟、MCP 用法、結束碼、絕對不能做的事）。
- `home-network-port-forward`：這個埠該不該開、優先用隧道、CGNAT 與 ISP 限制、從外部測試、留下紀錄。
- `xiaomi-router-setup`：安全地設定新機器或原廠機器（`init` 每台只做一次原廠登入、`--expect-router-id`、先 `--dry-run`、固定 IP 線路用 `--wan-port`、`--resume`），接著 `lan set`、保留位址、埠範圍轉發與固定 WAN，以及把主機從 ISP 網段搬到路由器後面（附自動還原）。
- `network-identify`：用 `where`、`units`、`oui`、`scan`、`listen`、`modem`、`whois`、`topology`、`label` 唯讀地辨認任何網路：各指令何時用，以及它們絕不做的事。

```sh
skills/install.sh            # 連結到已存在的 ~/.claude ~/.cursor ~/.codex ~/.agents ~/.gemini ... skills 資料夾
skills/install.sh --copy     # 改用複製（標記檔 .installed-by-xiaomi-router-cli）；--dry-run、--uninstall
# Windows：skills\install.ps1
```

## 測試

```sh
tests/run_offline.sh
```

測試對象是假的 MiWiFi 路由器（127.0.0.1 上的標準庫 `http.server`）與假的鑰匙圈，不會碰真的路由器或鑰匙圈。執行器用 `python3`，`uv python find 3.8` 找得到 Python 3.8 時也會再跑一次。

涵蓋範圍：

- 兩種模式的登入雜湊，對照 `shasum` 算出的值
- 每次執行一次嘗試、憑證來源順序與拒絕紀錄、平行執行、session 逾時（401）
- 每個讀取指令，包括 Wi-Fi 與 PPPoE 密碼絕不進入輸出
- 非預期的回覆格式
- 每個寫入：dry run、未確認、拒絕、已套用且驗證、已套用但未驗證、送出後失敗
- MCP 伺服器（用管線與真的子程序，stdout 只有 JSON-RPC）
- 示範用的 shim 與技能的 frontmatter

示範媒體：[docs/assets/demo/README.md](docs/assets/demo/README.md)。端點哪些已在實機驗證、哪些只來自公開資料，見 [docs/API-NOTES.md](docs/API-NOTES.md)。

## 授權

MIT，見 [LICENSE](LICENSE)。
