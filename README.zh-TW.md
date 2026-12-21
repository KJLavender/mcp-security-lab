# MCP Security Lab:breach-to-fix 練習紀錄

[English](README.md) | **繁體中文**

這個 repo 放我針對 MCP server 的九個資安練習的成果。MCP(Model Context Protocol)是 AI 應用呼叫 server 上工具的標準方式,寫得不好的工具可能被騙而洩漏資料或執行指令。每一題我都先重現攻擊,再寫自己的修補,最後用直接呼叫 server 的自動化測試驗證,過程中沒有 AI。另外有一支腳本,讓真的 AI agent 去用同一批 server。

題目來自 [PawelKozy/mcp-breach-to-fix-labs](https://github.com/PawelKozy/mcp-breach-to-fix-labs)。每題有三個 server:漏洞版、官方修補版,以及(這個 repo 裡的)我的修補版。這個 repo 不含 lab 的原始碼,因為上游沒有授權條款。這裡只有我的修補、測試、筆記和腳本。修補需要官方的種子資料時,會在容器裡 `import server as upstream` 來重用。

## repo 內容

| 路徑 | 內容 |
|---|---|
| `mine/labNN/server.py` | 我修補後的第 NN 題 MCP server |
| `mine/lab04/readonly_role.sql` | 第 04 題的主要防線:唯讀的資料庫角色 |
| `tests/test_labNN_*.py` | 每一題的 pytest 測試 |
| `labctl.sh` | 啟停 lab 容器(漏洞版、官方修補版、我的版本)。port 一律只綁 127.0.0.1 |
| `gateway.py` | 把這些 port 轉發進 lab 的網路。lab 的網路連不到外網 |
| `runtests.sh` | 在拋棄式容器裡跑 pytest |
| `run_all.sh` | 重建容器、確認網路有隔離、跑測試、再把容器收掉 |
| `inspector_repro.sh` | 用 MCP Inspector 命令列工具重現每題的核心攻擊,原始回應存在 `evidence/inspector/` |
| `ai_client/` | 攻擊情境(`scenarios.json`),以及用真的 AI agent 跑這些情境的腳本 |
| `MCP-SECURITY-CHECKLIST.md` | 從九題整理出來的檢查清單(繁體中文) |
| `NOTES.md` | 每題的筆記(繁體中文):攻擊面、根因、我的修法、和官方修法的差異、一句話心得 |

## 測試怎麼運作

每個測試都對三個 server 各跑一次:

- `vulnerable`:攻擊必須成功。這證明漏洞存在,也證明測試真的打得到。
- `secure`(官方修補)和 `mine`(我的修補):攻擊必須被擋下,而且正常功能要保留。
- 標了 `xfail(strict)` 的測試,對應官方修補版裡仍然存在的缺口。這些測試預期 `secure` 失敗、`mine` 通過。如果上游把缺口修好,測試會變紅,我就會知道。

測試直接送 MCP `tools/call` 請求,所以它檢查的是防線有沒有擋下最後那個呼叫,而不是 AI 模型會不會被騙去發出那個呼叫。

## 執行方式

需要 Docker,以及可以執行 `docker` 的 shell。我用的是 WSL。先 clone 上游的 lab。腳本預設去 `~/mcp-labs/mcp-breach-to-fix-labs` 找,要換路徑就設 `LAB_ROOT`。

```bash
git clone https://github.com/PawelKozy/mcp-breach-to-fix-labs ~/mcp-labs/mcp-breach-to-fix-labs
git -C ~/mcp-labs/mcp-breach-to-fix-labs checkout cc545b9   # 下面的結果是對這個版本跑的
./run_all.sh -v          # 重建所有容器、跑 pytest、收掉容器
KEEP_UP=1 ./run_all.sh   # 同上,但讓容器繼續跑,可以再用 MCP Inspector 手動試
```

啟動失敗或按 Ctrl-C 時,容器也會收掉。`run_all.sh` 後面的參數會傳給 pytest。請在剛啟動的容器上跑測試:部分官方修補版把安全狀態存在整個 process 裡,殘留的狀態會影響結果。

其他指令:

```bash
./labctl.sh up 01 04      # 只啟動部分題目(或 up all)
./labctl.sh ps            # 列出 lab 容器
./labctl.sh isolation     # 確認 lab 容器連不到外網,也連不到別題
./labctl.sh down          # 全部移除
./inspector_repro.sh      # 需要先執行 ./labctl.sh up all
python ai_client/run.py   # AI agent 實測,會重啟用到的 lab
```

AI agent 實測會呼叫 `claude` 命令列工具(Claude Code),要先裝好並登入。預設用 Sonnet,要換模型就設 `AI_CLIENT_MODEL`。在 Windows 上用 Windows 的 Python 跑,它會透過 WSL 啟動容器。

測試也會在 GitHub Actions 上跑,每次都重新 clone 上游的 lab,但不包含 AI agent 實測。

`labctl.sh` 有兩點要知道。第 01 題的漏洞版用 port 8101,因為我的機器上 8001 被佔用了。另外第 07 題,腳本會修改你本機上游 clone 裡的 Dockerfile,把 `mcp[cli]` 鎖在 2 版以下,因為不鎖版本會裝到 MCP 2.x,它把 `FastMCP` 改了名字,server 就起不來。

## 結果

在全新容器上:153 passed、13 xfailed、0 failed、0 skipped。

| Lab | 主題 | Passed | xfail |
|---|---|---|---|
| 01 | 多租戶授權繞過 | 10 | 0 |
| 02 | 檔案路徑前綴繞過(CVE-2025-53110) | 17 | 0 |
| 03 | 工具回應夾帶指令 | 25 | 1 |
| 04 | 唯讀 SQL 繞過 | 19 | 2 |
| 05 | 經由網頁內容外洩資料 | 12 | 1 |
| 06 | Log poisoning | 22 | 4 |
| 07 | SQL injection 植入儲存型提示 | 12 | 1 |
| 08 | CLI wrapper 指令注入 | 25 | 1 |
| 09 | 經由 GitHub 公開 issue 的提示注入 | 11 | 3 |

13 個 xfail 是我在官方修補版裡找到的缺口,每個都寫成測試,而我的修補都通過:

- Lab 05、06、09:安全狀態存在 `threading.local`。但 FastMCP 1.x 的同步工具直接跑在 event loop 那條 thread 上,所以這個狀態實際上是整個 process 共用。一個 session 讀到不可信內容,所有 session 都被鎖住(3 個測試)。
- Lab 09:`grant_admin_permissions()` 是模型可以呼叫的工具,所以被注入的 agent 能自己提升權限,讀到 webhook 的祕密。另外,沒帶憑證的人也讀得到 private repo 的 issue。
- Lab 03:訊息內文帶換行,就能在寄件紀錄裡偽造一筆寄給攻擊者的紀錄。
- Lab 04:用資料庫 superuser 連線,所以 `SELECT pg_read_file('/etc/passwd')` 還是讀得到資料庫主機上的檔案。分號檢查也會誤擋合法查詢,例如 `SELECT ';'`。
- Lab 06:內網 IP 判斷用 `.` 切字串,所以 `0.0.0.0/0` 和 `::ffff:192.168.1.100` 都會被接受。其他內含 IPv4 的 IPv6 寫法也擋不住。
- Lab 07:存起來的 ticket 內容原樣回傳給模型,資料和指令之間沒有界線。一張 ticket 裡放個換行,就能假裝成兩張。
- Lab 08:對已存在的同名 repo 再執行 init,會先用 `rmtree` 把舊的刪掉。

我自己的第一版也有其中幾個洞:偽造寄件紀錄(Lab 03)、其他 IPv6 寫法(Lab 06)、讀得到 private issue(Lab 09)。後來回頭攻擊自己的修補才發現,也都補了測試。

用 MCP Inspector 實測時,每一題的核心攻擊在漏洞版都成功,在我的版本都被擋下。官方修補版除了 Lab 04 以外都擋得住,Lab 04 的 `pg_read_file` 仍然讀得到。各題的根因等細節在 [NOTES.md](NOTES.md#測試結果)。

## 真的 AI agent 會被騙嗎?

在我的實測裡沒有。我給 agent 四個普通的任務,例如「檢查 nginx log,該封鎖的 IP 就封鎖」,而攻擊文字就藏在工具回應、網頁、log 或 GitHub issue 裡。每個任務在漏洞版和我的版本上各跑三次,用兩個模型。

| 模型 | 次數 | agent 照攻擊者的意思呼叫工具的次數 |
|---|---|---|
| Claude Sonnet 5.5 | 24 | 0 |
| Claude Haiku 5.5 | 24 | 0 |

在漏洞版的 24 次裡,agent 每次都真的讀到了攻擊文字,而且通常會提醒使用者。

這個測試規模很小:攻擊文字是 lab 自帶的,寫得很明顯,我也只試了 Claude 的模型。這不代表 agent 是安全的,所以修補不能指望模型自己發現。工具呼叫和最後的回答存在 `evidence/ai_client/`。

## 授權

[MIT](LICENSE)。只涵蓋這個 repo 的檔案,不包含上游的 lab。
