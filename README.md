# Agent Relay Server

FastAPI service for relaying sessions, tasks, messages, events, approvals, and files between `enco` and the Windows `humanize-agent` bridge.

## Run locally

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m app
```

The defaults are `data/relay.db` and `storage/`. Override them with `RELAY_DATABASE_URL` (a SQLite URL) and `RELAY_STORAGE_DIR`. On the VPS, `python -m app` starts one Uvicorn worker on `127.0.0.1:9174`. Open public TCP 443 for Nginx HTTPS and keep TCP 9174 local. TCP 80 is needed if you use HTTP validation for the certificate or offer an HTTP redirect. Set `RELAY_PUBLIC_URL` to the HTTPS address that the phone will use, such as `https://relay.example.com`.

Add the reverse proxy to your Nginx HTTPS server block.

```nginx
location / {
    proxy_pass http://127.0.0.1:9174;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_read_timeout 30s;
    client_max_body_size 17m;
}
```

The Nginx body limit allows a 16 MiB file and multipart framing. The read timeout covers the 20-second poll window.

## Deployment templates

Set RELAY_PUBLIC_URL in /etc/encobridge/relay.env to the public HTTPS URL for pairing. Replace relay.example.com and certificate paths in the Nginx template with your own values before installing it. Keep production configuration outside the repository. Verify the /health endpoint after restarting.

## QR pairing

1. The computer sends its hex Ed25519 public key as `public_key` to `POST /api/v1/devices/pair/start`. Decode `qr_png_base64` and show the resulting PNG on the computer.
2. `enco` scans the QR and shows the device name and relay address for confirmation. The QR contains a JSON object with `type` set to `enco-relay-pairing`, `version` set to `1`, and fields `relay_url`, `device_name`, and `code`. After confirmation, the phone sends `code` to `POST /api/v1/devices/pair/approve` on that relay and stores the returned `phone_token` for `Authorization: Bearer <token>`.
3. The computer reads `GET /api/v1/devices/pair/{pairing_id}/status` with the separate `X-Pairing-Secret: <poll_secret>` header to obtain its `device_id`. It appears online after its first signed request.

The QR code is valid for five minutes and can authorize one phone. Keep it private while pairing. A replacement key currently pairs as a new device. The desktop display and `enco` scanner are client integration points.

## Device request signatures

Computer requests use Ed25519 and these headers:

- `X-Device-ID`
- `X-Timestamp` as Unix seconds
- `X-Request-ID` as a unique value
- `X-Signature` as a hex Ed25519 signature

The signed UTF-8 payload is newline-separated `METHOD`, path including query string, timestamp, request ID, and lowercase hex SHA-256 body digest. Empty bodies use the SHA-256 digest of zero bytes. The same canonical payload applies to JSON, file uploads, and downloads.

## Relay flow

- The phone checks `GET /api/v1/devices/{device_id}/status`, uploads attachments to `POST /api/v1/files` as multipart field `file`, and creates the transfer with `POST /api/v1/sessions`. Send `summary`, `file_ids`, and optionally `title`. If summary generation fails, put the complete chat context in `summary` and set `context_format` to `full`. The server checks the 30-second online window again on submission.
- The computer waits up to 20 seconds at `GET /api/v1/tasks/poll`. Reconnect promptly after an empty response. Send `POST /api/v1/devices/heartbeat` while polling is paused. For a new session, report `context_created` with `payload.context_id` to `POST /api/v1/tasks/{task_id}/events`. Subsequent tasks use that context ID, with execution managed by the Agent.
- The phone submits follow-up messages to `POST /api/v1/sessions/{session_id}/tasks` with `prompt`. It fetches messages using `before_id` or `after_id` and execution events using `GET /api/v1/tasks/{task_id}/events?after_id=…`. The computer can sync local UI turns with `POST /api/v1/sessions/{session_id}/computer-messages` using `context_id`, `role`, and `content`.
- For an `approval_request` or `question_request` event, the phone posts `event_id` and `response` to `POST /api/v1/tasks/{task_id}/approvals`. The computer reads replies at `GET /api/v1/device/tasks/{task_id}/responses?after_id=…`. Polling that endpoint or sending events renews the 120-second lease. Keep polling while waiting for phone input. Timed-out work is recorded as failed and remains in history.
- The computer downloads task inputs from `GET /api/v1/device/files/{file_id}` and posts output bytes to `POST /api/v1/tasks/{task_id}/files` with `X-File-Name` and `Content-Type`. It then posts `status`, optional `result`, and optional output `file_ids` to `POST /api/v1/tasks/{task_id}/result`. Stream text through events and include the final text in `result` to persist it as a chat message. The phone can see file metadata in the session's task list and download files at `GET /api/v1/files/{file_id}`.

Each file is limited to 16 MiB and includes a SHA-256 digest. The server expires downloads three days after upload and removes expired VPS copies during background maintenance. File metadata remains in SQLite.

Interactive API docs are available at `/docs`. Run the API tests with `python -m pytest -q`. Android push transport and client integration are separate work.

## 续聊和校园看板同步

升级后启动时自动创建 computer_receipts 和 campus_snapshots。签名心跳声明 computer_messages_version=2 和 campus_version=1。续聊可附 client_message_id、turn_id 和助手的 local 文件名数组 artifacts，同键重试返回原回执。

开启同步的手机以 Bearer 身份 PUT /api/v1/devices/{device_id}/campus，提交递增 revision 和完整 board（cards、periods、timezone），关闭时提交 null。每台设备只保留最新快照，最大 8 MiB。电脑签名 GET /api/v1/campus?after=版本，版本未变时省略 board。解除授权清除快照。看板含个人信息，数据库和备份须限制访问。

## 会话文件

心跳 computer_files_version=1。签名 POST /api/v1/sessions/{session_id}/computer-files，正文为单行 UTF-8 JSON（context_id、client_message_id、name、sha256），一个 LF 和最多 16 MiB 原始文件。服务端校验摘要、绑定与幂等键，在同一事务写入文件及助手消息。历史和增量均提供 file_id、size、sha256、expires_at（秒）和 expired。使用手机已有的 GET /api/v1/files/{file_id} 下载，三天到期。旧消息和摘要保留，已下载的文件不会自动更新。

## 手机本地聊天与记忆

升级服务并重启后自动建表 archive_snapshots，心跳返回 archive_version=1。用户单独开启后，手机以 Bearer 身份 PUT /api/v1/devices/{device_id}/archive，正文包含递增 revision 和 archive。archive 含 chats（id、messages，每条只含 role 和 text）、profile（个人记忆文本）、skills（name、trigger、steps、notes）。电脑签名 GET /api/v1/archive?after=版本，未变化时只返回版本。此通道不创建任务或可续聊会话。

每台电脑单独保存最新一份完整快照，最大 8 MiB。关闭时手机上传更高版本的 null，撤销配对时删除副本。中继数据库含明文聊天和个人记忆，请使用 HTTPS 并限制数据库和备份访问。
