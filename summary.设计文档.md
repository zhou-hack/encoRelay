# Agent Relay：架構摘要

## 1. 專案目標

建立一套連接 Android App `enco`、Windows 電腦端 `humanize-agent` 與 VPS 的 Agent 資料中轉服務：

-   手機端由 `enco` 負責輸入需求、由使用者選擇處理位置、查看對話與結果。
-   電腦端由 `humanize-agent` 負責處理需要電腦工作區、檔案或電腦端工具的任務。
-   使用者每次明確選擇在手機處理或轉交電腦；選擇電腦時，`enco` 先用目前設定的模型生成對話摘要，再將摘要與附件送至 VPS。
-   正常轉交時傳送 `enco` 生成的對話摘要，不傳送手機端原始聊天歷史；若摘要生成失敗，改為直接傳送該手機對話的完整上下文。附件仍隨轉交任務上傳。
-   電腦端接受轉交後，建立一條新的 AI 對話 Session（AI context ID），以摘要作為初始上下文；VPS `session_id` 與 `humanize-agent` context ID 維持一對一映射。其後同一 Session 的訊息都由電腦端處理。
-   VPS 保存設備、Session、Task、Message、Event 與檔案中繼資料，並作為跨裝置同步來源。
-   手機或電腦端離線、App 關閉後，重新連線仍可從 VPS 恢復已同步的 Session 與任務狀態。

本專案主要供比賽期間使用，優先考慮簡單、穩定、容易部署；比賽結束後 VPS
可以直接關閉，不需要為長期大規模運營設計。

## 2. 整體架構

``` text
Android App：enco
  │ HTTPS
  ▼
VPS：Nginx（TLS / HTTPS）
  │ HTTP（僅本機 127.0.0.1）
  ▼
FastAPI
  ├── SQLite：設備、Session、Task、Message、Event、File metadata
  └── 本地檔案儲存：上傳檔案、輸出檔案
  ▲
  │ HTTPS 長輪詢／任務回報
  │
Windows 電腦端橋接程式
  ├── 設備身份密鑰與任務輪詢
  ├── humanize-agent 適配器
  ├── 轉換 Session、Message 與執行事件
  └── 結果及檔案上傳
```

VPS 是跨裝置同步資料的唯一來源。`enco` 和 `humanize-agent` 各自現有的本機聊天／記憶資料不會因為加入 VPS 就自動合併；橋接程式必須維護 VPS `session_id` 與 `humanize-agent` AI context ID 的一對一對應。手機端原有本機聊天也需明確標示為本機對話或已同步的遠端 Session。

## 3. 技術選型

  模組               技術
  ------------------ ------------------------
  後端 API           Python + FastAPI
  HTTP 客戶端        Python `httpx`
  資料庫             SQLite
  ORM                SQLAlchemy 2.0（建議）
  電腦端 Agent       humanize-agent（TypeScript / Node.js）
  手機端 App         enco（Android / Kotlin）
  電腦端橋接程式     Python `httpx` 客戶端，透過本機適配器呼叫 Agent
  Web 入口與 TLS     Nginx + HTTPS
  VPS 檔案儲存       本地磁碟
  設備簽名認證       Ed25519
  Windows 私鑰保護   DPAPI
  檔案完整性         SHA-256
  API 資料格式       JSON

### 為什麼使用 SQLite

目前規模與比賽用途不需要 PostgreSQL。SQLite
部署簡單、無需額外資料庫服務，足以保存設備、Session、任務與訊息資料。

建議啟用：

``` sql
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;
```

任務領取必須使用交易確保原子性，避免多個工作端領取到同一個任務。不要把大型檔案的二進位內容直接存進
SQLite。

## 4. 設備身份與配對

### 設備識別

-   `device_id`：服務端建立的穩定設備 ID。
-   `hwid`：輔助設備識別資訊，不作為安全憑據。
-   每台電腦首次啟動時，獨立生成一組 Ed25519 公私鑰。
-   私鑰留在電腦本地，公鑰註冊到 VPS。
-   VPS 以 `device_id` 找到公鑰，驗證電腦的簽名。

硬體更換不應導致身份失效，因此不應只依賴 CPU、主機板或網卡序號作為身份。

### Windows 本地私鑰

建議放在：

``` text
%LOCALAPPDATA%\AgentRelay\
├── device.json
└── identity.key
```

-   `identity.key`：由 Windows DPAPI 保護的 Ed25519 私鑰。
-   `device.json`：保存 `device_id`、公鑰及必要設定。
-   DPAPI 保護的是本機私鑰；不要把私鑰傳到 VPS。

### 配對與恢復

1.  電腦產生密鑰並向 VPS 申請配對。
2.  VPS 產生五分鐘有效的一次性配對碼，並回傳含中轉服務網址、設備名稱及配對碼的 QR 圖片。電腦顯示 QR 圖片供 `enco` 掃描。
3.  手機登入後掃碼並確認授權。
4.  VPS 將該電腦的公鑰綁定到 `device_id`。
5.  如果重裝系統導致私鑰遺失，透過手機重新授權新公鑰，並撤銷舊公鑰。

手機與電腦應使用不同憑據；各憑據可獨立撤銷。HWID 不能取代 API 認證。

### 簽名驗證

設備使用私鑰簽名，VPS
使用對應公鑰驗簽。簽名內容應包含請求方法、路徑、時間戳、唯一請求 ID
及請求內容摘要，並檢查有效期及重放，避免舊請求被重複使用。

> Ed25519
> 是簽名機制：私鑰簽名、公鑰驗簽。它不同於公鑰加密、私鑰解密。HTTPS
> 負責傳輸加密，Ed25519 負責設備身份驗證。

## 5. HTTPS 與反向代理

建議由 Nginx 管理 HTTPS 憑證，FastAPI 不直接暴露在公網：

``` text
手機／電腦
    │ HTTPS :443
    ▼
Nginx（憑證由 acme.sh 管理）
    │ HTTP
    ▼
FastAPI（127.0.0.1:9174）
```

FastAPI 啟動：

``` bash
python -m app
```

Nginx 透過公網 TCP 443 接收 HTTPS 請求，再反向代理到 `127.0.0.1:9174`。TCP 9174 僅供本機使用。部署時用 `RELAY_PUBLIC_URL` 設定手機掃碼後使用的 HTTPS 網址。FastAPI 限制單檔為 16 MiB。Nginx 可將 `client_max_body_size` 設為 `17m`，為 multipart 封裝保留空間。

## 6. 核心資料模型

建議先建立以下資料表：

  -----------------------------------------------------------------------------------------
  資料表                              主要內容
  ----------------------------------- -----------------------------------------------------
  `devices`                           `device_id`、HWID、公開金鑰、授權狀態、最後在線時間

  `sessions`                          `session_id`、所屬 `device_id`、標題、Agent
                                      類型、狀態、revision

  `tasks`                             `task_id`、`session_id`、任務內容、狀態、結果、時間

  `messages`                          `message_id`、`session_id`、角色、內容、建立時間

  `files`                             `file_id`、所屬
                                      Session／Task、檔名、大小、SHA-256、磁碟路徑

  `task_events`                       `event_id`、`task_id`、事件類型、進度、訊息、時間
  -----------------------------------------------------------------------------------------

核心關係：

-   一台 Device 可以有多個 Session。
-   一個 VPS Session 就是一條 AI 對話上下文（AI context ID），並與 `humanize-agent` 的一條本機 conversation 一對一對應。
-   手機本機對話只在使用者選擇轉交時建立遠端 Session；轉交會生成摘要並開啟新的電腦端 Session，不把手機原始歷史匯入電腦端。
-   一個 Session 可以有多個 Task 和 Message。
-   不同 Session 可同時執行任務。同一 Session 的新訊息直接交給對應的 `humanize-agent` AI 對話上下文；由電腦端 Agent Runtime 管理該對話的執行與上下文，不由 Relay 另行建立平行對話。
-   Task、Message、File 都要能追溯所屬 Session。
-   手機本機處理的對話與電腦端 Session 只有在使用者轉交時才建立關係，不假設兩個 App 原有的本機歷史能直接互通。

資料庫應以 `device_id` 作為穩定關聯，不應只用可變動的 HWID 作為外鍵。

## 7. Session 與 Task 的定義

-   **Device**：一台已授權的電腦。
-   **Session**：一條 AI 對話上下文，VPS `session_id` 對應 `humanize-agent` 的 context ID。
-   **Task**：Session 中提交給電腦執行的一項工作。
-   **Message**：使用者或 Agent 在 Session 中產生的訊息。
-   **Task Event**：任務狀態、進度與執行日誌事件。

每次提交任務時由使用者選擇手機或電腦處理，不由系統自動猜測。選擇手機時，`enco` 按現有流程在本機執行。選擇電腦時，`enco` 先透過 VPS 狀態 API 檢查電腦在線狀態，最近一次電腦輪詢／心跳超過 30 秒即視為離線；離線時拒絕提交並提示檢查電腦。VPS 建立任務時也必須再次檢查在線狀態，避免狀態查詢後電腦斷線造成假送達。在線時，`enco` 使用目前設定的模型生成摘要，正常情況不傳送原始聊天歷史；若摘要生成失敗，直接推送該手機對話的完整上下文供電腦接續處理。附件仍一併上傳，單檔上限見檔案傳輸規則。VPS 建立遠端 Session 與 Task，Windows 橋接程式領取任務後，在 `humanize-agent` 建立新的 AI 對話 Session 並以摘要或完整上下文初始化。轉交後該 Session 的後續訊息直接送至同一電腦端 Agent 上下文處理。

`humanize-agent` 現有本機 Web UI API 只綁定 `127.0.0.1`，歷史對話為唯讀，尚非可供 VPS 直接呼叫的遠端 Agent API。因此 Windows 橋接程式需要透過受控的本機適配器呼叫其 Agent Runtime，或為其增加明確的本機 IPC/API；不要把既有本機 UI API 直接暴露到公網。適配器須將 VPS Session ID 對應到本機 AI context ID，並將執行中的文字／工具事件、最終結果及檔案回傳 VPS。`humanize-agent` 電腦 UI 中的遠端 Session 與回覆也要經過橋接程式同步至 VPS，再顯示於 `enco`。

手機退出或 App 被系統關閉，不代表 Session 或 Task 結束。Session 與 Task
狀態由 VPS 持久化保存。

VPS 以電腦長輪詢／心跳判斷在線狀態，超過 30 秒無請求即標記離線。手機提交前先查在線狀態，VPS 建立任務時再以同一在線規則複核；離線時拒絕提交並提示使用者檢查電腦。已領取任務中斷時保留明確狀態，不能假裝送達或直接重跑；任務失敗時通知手機使用者，保留失敗記錄，由使用者決定是否重試或建立新任務。

## 8. 電腦端通訊方式

目前推薦使用 HTTPS 長輪詢，而不是一開始就導入 WebSocket 或 WebRTC。

電腦主動向 VPS 輪詢：

``` http
GET /api/v1/tasks/poll
X-Device-ID: <device_id>
X-Timestamp: <unix_timestamp>
X-Request-ID: <unique_request_id>
X-Signature: <ed25519_signature>
```

設備簽章涵蓋 HTTP 方法、路徑、時間戳、唯一請求 ID 和請求內容摘要。手機 API 使用獨立手機憑據，電腦 API 使用設備簽章；VPS 必須依憑據角色檢查 Session、Task 與檔案權限。

VPS
有任務時回傳任務，沒有任務時可等待一段時間再回應。長輪詢通常比固定頻率短輪詢更省請求，也適合電腦位於
NAT 或校園網路後方的情況。

任務完成後，電腦回報結果與輸出檔案。手機與電腦都不需要開放入站端口。

## 9. 手機端 Session 同步

VPS 是唯一資料來源。手機不需要與電腦直接同步。

### Session 列表

手機啟動時取得 Session 列表，至少包含：

-   `session_id`
-   標題
-   最後一條訊息摘要
-   最後活動時間
-   Session／Task 狀態
-   最新 revision 或訊息 ID

前台使用時每 5--10 秒更新列表或增量狀態即可。

### 打開 Session

首次打開時先取得最近 20
條訊息，讓對話立即顯示；更早的歷史訊息在使用者向上滾動時再分頁載入，每次約
30 條。

例如：

``` http
GET /api/v1/sessions/{session_id}/messages?limit=20&order=desc
GET /api/v1/sessions/{session_id}/messages?before_id=100&limit=30
GET /api/v1/sessions/{session_id}/messages?after_id=120&limit=50
```

實際 API 可依需要統一排序與回傳格式。分頁優先使用穩定的訊息 ID
游標，不建議只依賴時間戳或 OFFSET，避免新增訊息時重複或漏資料。

### 新訊息更新

Session 開啟期間，每 2--3 秒增量拉取新訊息或任務狀態。若該 Session 正由手機本機處理，手機可即時顯示本機流式回應；若已轉交電腦，手機從 VPS 拉取電腦端文字增量、工具呼叫與結果、進度、審批請求和最終答覆。使用者可在 `enco` 回覆電腦端的提問或審批。手機 App 關閉時，等待中的互動保持待處理；遇到待審批或任務失敗時，`enco` 發送 Android 系統通知，點擊通知可開啟對應 Session，重新開啟後恢復。`humanize-agent` 電腦 UI 產生的訊息也同步到 VPS，再由 `enco` 取得。手機進入背景或退出時停止輪詢；重新開啟後再根據游標或 revision 補齊更新。

## 10. 檔案傳輸

檔案不直接存進 SQLite。

-   手機先將檔案上傳 VPS。
-   VPS 保存檔案並產生 `file_id`。
-   Task 只引用 `file_id`，不把檔案內容塞進 JSON；路由到電腦時由電腦下載附件。
-   電腦領取任務後，依 `file_id` 下載輸入檔案。
-   電腦完成後上傳輸出檔案。
-   VPS 保存檔案元資料，手機再下載結果。
-   `enco` 手機端若可自行處理附件，可在本機執行；只有需電腦處理或使用者指定轉交時才上傳並建立遠端 Task。

建議每個檔案保存
SHA-256，供下載後驗證完整性。檔案下載應先驗證使用者及設備是否有權限存取，避免只憑可猜測的
`file_id` 取得檔案。

比賽版本接受任意附件類型，單檔上限為 16 MiB。輸入和輸出檔案自上傳完成起在 VPS 保存 3 天。到期清理範圍限 VPS 檔案內容，檔案中繼資料與任務歷史會保留。任務及 Session 顯示檔案已過期。

## 11. 建議 API 清單

初期可從以下接口開始，實際路徑可再統一調整：

  ------------------------------------------------------------------------------------------
  方法                    路徑                                       用途
  ----------------------- ------------------------------------------ -----------------------
  `POST`                  `/api/v1/devices/pair`                     設備配對／註冊

  `POST`                  `/api/v1/devices/heartbeat`                電腦心跳

  `GET`                   `/api/v1/devices/{device_id}/status`       查詢在線狀態及最後心跳時間

  `GET`                   `/api/v1/devices/{device_id}/sessions`     查詢設備 Session 列表

  `POST`                  `/api/v1/sessions`                         建立 Session

  `GET`                   `/api/v1/sessions/{session_id}`            Session 詳情

  `GET`                   `/api/v1/sessions/{session_id}/messages`   分頁取得訊息

  `POST`                  `/api/v1/sessions/{session_id}/tasks`      提交任務

  `GET`                   `/api/v1/tasks/poll`                       電腦長輪詢領取任務

  `POST`                  `/api/v1/tasks/{task_id}/events`           回報任務事件／進度

  `POST`                  `/api/v1/tasks/{task_id}/result`           回報任務結果

  `POST`                  `/api/v1/tasks/{task_id}/approvals`         手機回覆 Agent 審批／追問

  `POST`                  `/api/v1/files`                            上傳檔案

  `GET`                   `/api/v1/files/{file_id}`                  下載檔案
  ------------------------------------------------------------------------------------------

所有接口都必須在服務端檢查手機憑據或電腦設備簽章、設備授權、Session 歸屬及檔案存取權限。

## 12. 建議專案目錄

``` text
agent-relay/
├── app/
│   ├── main.py
│   ├── api/
│   ├── models/
│   ├── schemas/
│   ├── services/
│   ├── auth/
│   └── database.py
├── data/
│   └── relay.db
├── storage/
│   ├── uploads/
│   └── outputs/
├── logs/
├── tests/
├── requirements.txt
└── README.md
```

## 13. 實作優先順序

1.  建立 FastAPI、SQLite 與 Nginx HTTPS 入口。
2.  完成手機掃碼配對、設備註冊及憑據驗證。
3.  完成由使用者選擇手機或電腦處理，以及轉交摘要生成流程。
4.  完成 Device、Session、Task、Message 的資料模型與兩端本機對話 ID 映射。
5.  完成 Windows 橋接程式，以摘要建立新 Session，支援跨 Session 任務並行並回報事件、審批與結果。
6.  完成 `enco` 遠端 Session 列表、訊息分頁、手機審批與重連通知。
7.  完成任意類型、單檔 16 MiB 限制、3 天清理、SHA-256 校驗，以及任務租約、逾時處理與基本測試。

## 14. 範圍控制

這是比賽用的臨時系統，先不引入不必要的基礎設施：

-   不需要一開始使用 PostgreSQL、Redis、Kafka。
-   不需要一開始使用 WebSocket 或 WebRTC。
-   不需要將檔案存進資料庫。
-   不需要做複雜的多租戶或大型分散式任務調度。
-   優先確保配對安全、任務不重複領取、Session 可恢復、檔案可完整傳輸。

**目前建議的最終技術組合：Python + FastAPI + SQLite + Nginx/HTTPS +
Ed25519 + Windows DPAPI + 本地檔案儲存。**
