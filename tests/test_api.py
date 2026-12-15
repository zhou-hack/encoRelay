import base64
import hashlib
import json
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from nacl.signing import SigningKey
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import main
from app.models import Device, StoredFile, Task


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    engine = create_engine(f"sqlite:///{(tmp_path / 'test.db').as_posix()}", connect_args={"check_same_thread": False})
    monkeypatch.setattr(main, "engine", engine)
    monkeypatch.setattr(main, "SessionLocal", sessionmaker(engine, expire_on_commit=False))
    monkeypatch.setattr(main, "STORAGE_DIR", tmp_path / "storage")
    main.STORAGE_DIR.mkdir()
    with TestClient(main.app) as test_client:
        yield test_client
    engine.dispose()


def register_device(client: TestClient) -> tuple[str, str, SigningKey]:
    key = SigningKey.generate()
    started = client.post("/api/v1/devices/pair/start", json={"name": "Test PC", "public_key": bytes(key.verify_key).hex()})
    assert started.status_code == 200
    approved = client.post("/api/v1/devices/pair/approve", json={"code": started.json()["pairing_code"]})
    assert approved.status_code == 200
    status = client.get(f"/api/v1/devices/pair/{started.json()['pairing_id']}/status", headers={"X-Pairing-Secret": started.json()["poll_secret"]})
    assert status.json()["device_id"] == approved.json()["device_id"]
    return approved.json()["device_id"], approved.json()["phone_token"], key


def test_pairing_qr_uses_public_url_and_can_only_bind_once(client: TestClient, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(main, "PUBLIC_URL", "https://relay.example.com/")
    payloads = []
    make_qr = main.qrcode.make

    def capture_payload(payload: str):
        payloads.append(json.loads(payload))
        return make_qr(payload)

    monkeypatch.setattr(main.qrcode, "make", capture_payload)
    key = SigningKey.generate()
    reply = client.post("/api/v1/devices/pair/start", json={"name": "測試電腦", "public_key": key.verify_key.encode().hex()})
    assert reply.status_code == 200
    assert reply.headers["Cache-Control"] == "no-store"
    pairing = reply.json()
    assert base64.b64decode(pairing["qr_png_base64"]).startswith(b"\x89PNG\r\n\x1a\n")
    assert payloads == [{
        "type": "enco-relay-pairing",
        "version": 1,
        "relay_url": "https://relay.example.com",
        "device_name": "測試電腦",
        "code": pairing["pairing_code"],
    }]
    approve_path = "/api/v1/devices/pair/approve"
    code = {"code": payloads[0]["code"]}
    assert client.post(approve_path, json=code).status_code == 200
    assert client.post(approve_path, json=code).status_code == 404


def signed_headers(key: SigningKey, device_id: str, method: str, path: str, body: bytes = b"") -> dict[str, str]:
    timestamp = str(int(time.time()))
    request_id = str(uuid.uuid4())
    canonical = "\n".join((method, path, timestamp, request_id, hashlib.sha256(body).hexdigest())).encode()
    return {"X-Device-ID": device_id, "X-Timestamp": timestamp, "X-Request-ID": request_id, "X-Signature": key.sign(canonical).signature.hex()}


def test_pair_session_task_and_message_flow(client: TestClient):
    device_id, phone_token, key = register_device(client)
    phone_headers = {"Authorization": f"Bearer {phone_token}"}
    heartbeat = client.post("/api/v1/devices/heartbeat", headers=signed_headers(key, device_id, "POST", "/api/v1/devices/heartbeat"))
    assert heartbeat.status_code == 200

    created = client.post(f"/api/v1/devices/{device_id}/sessions", headers=phone_headers, json={"title": "Work", "summary": "Analyze the project"})
    assert created.status_code == 200
    session_id = created.json()["session_id"]
    task_id = created.json()["task_id"]

    polled = client.get("/api/v1/tasks/poll", headers=signed_headers(key, device_id, "GET", "/api/v1/tasks/poll"))
    assert polled.json()["task"]["task_id"] == task_id

    event_body = b'{"event_type":"started","payload":{}}'
    event = client.post(f"/api/v1/tasks/{task_id}/events", headers=signed_headers(key, device_id, "POST", f"/api/v1/tasks/{task_id}/events", event_body), content=event_body)
    assert event.status_code == 200

    result_body = b'{"status":"completed","result":"Done"}'
    result = client.post(f"/api/v1/tasks/{task_id}/result", headers=signed_headers(key, device_id, "POST", f"/api/v1/tasks/{task_id}/result", result_body), content=result_body)
    assert result.status_code == 200

    messages = client.get(f"/api/v1/sessions/{session_id}/messages", headers=phone_headers)
    assert [message["content"] for message in messages.json()["messages"]] == ["Analyze the project", "Done"]


def test_offline_computer_rejects_session_creation(client: TestClient):
    device_id, phone_token, _ = register_device(client)
    with main.SessionLocal() as db:
        db.get(Device, device_id).last_seen_at = main.utc_now() - main.timedelta(seconds=31)
        db.commit()
    response = client.post(f"/api/v1/devices/{device_id}/sessions", headers={"Authorization": f"Bearer {phone_token}"}, json={"summary": "Run this"})
    assert response.status_code == 409


def test_file_upload_download_and_limit(client: TestClient):
    _, phone_token, _ = register_device(client)
    headers = {"Authorization": f"Bearer {phone_token}"}
    upload = client.post("/api/v1/files", headers=headers, files={"file": ("report.txt", b"hello", "text/plain")})
    assert upload.status_code == 200
    metadata = upload.json()
    downloaded = client.get(f"/api/v1/files/{metadata['file_id']}", headers=headers)
    assert downloaded.content == b"hello"
    assert downloaded.headers["x-content-sha256"] == metadata["sha256"]

    too_large = client.post("/api/v1/files", headers=headers, files={"file": ("large.bin", b"x" * (16 * 1024 * 1024 + 1))})
    assert too_large.status_code == 413


def test_context_binding_task_events_and_approval_response(client: TestClient):
    device_id, phone_token, key = register_device(client)
    phone_headers = {"Authorization": f"Bearer {phone_token}"}
    client.post("/api/v1/devices/heartbeat", headers=signed_headers(key, device_id, "POST", "/api/v1/devices/heartbeat"))
    created = client.post(f"/api/v1/devices/{device_id}/sessions", headers=phone_headers, json={"summary": "Continue"}).json()
    session_id, task_id = created["session_id"], created["task_id"]
    client.get("/api/v1/tasks/poll", headers=signed_headers(key, device_id, "GET", "/api/v1/tasks/poll"))

    context_body = b'{"event_type":"context_created","payload":{"context_id":"agent-context-1"}}'
    context_event = client.post(f"/api/v1/tasks/{task_id}/events", headers=signed_headers(key, device_id, "POST", f"/api/v1/tasks/{task_id}/events", context_body), content=context_body)
    assert context_event.status_code == 200

    approval_body = b'{"event_type":"approval_request","payload":{"label":"Continue?"}}'
    event_path = f"/api/v1/tasks/{task_id}/events"
    approval = client.post(event_path, headers=signed_headers(key, device_id, "POST", event_path, approval_body), content=approval_body)
    response = client.post(f"/api/v1/tasks/{task_id}/approvals", headers=phone_headers, json={"event_id": approval.json()["event_id"], "response": {"approved": True}})
    assert response.status_code == 200
    responses = client.get(f"/api/v1/device/tasks/{task_id}/responses", headers=signed_headers(key, device_id, "GET", f"/api/v1/device/tasks/{task_id}/responses"))
    assert responses.json()["responses"][0]["response"] == {"approved": True}

    session = client.get(f"/api/v1/sessions/{session_id}", headers=phone_headers)
    assert session.json()["context_id"] == "agent-context-1"


def test_cleanup_removes_content_and_keeps_metadata(client: TestClient):
    _, phone_token, _ = register_device(client)
    headers = {"Authorization": f"Bearer {phone_token}"}
    upload = client.post("/api/v1/files", headers=headers, files={"file": ("old.txt", b"archive", "text/plain")}).json()
    with main.SessionLocal() as db:
        item = db.get(StoredFile, upload["file_id"])
        item.created_at = main.utc_now() - main.timedelta(days=4)
        db.commit()

    main.maintain_storage()
    metadata = client.get(f"/api/v1/files/{upload['file_id']}", headers=headers)
    assert metadata.status_code == 410
    with main.SessionLocal() as db:
        item = db.get(StoredFile, upload["file_id"])
        assert item.expired is True
        assert item.sha256 == upload["sha256"]


def test_claimed_task_transfers_files_in_both_directions(client: TestClient):
    device_id, phone_token, key = register_device(client)
    headers = {"Authorization": f"Bearer {phone_token}"}
    heartbeat_path = "/api/v1/devices/heartbeat"
    client.post(heartbeat_path, headers=signed_headers(key, device_id, "POST", heartbeat_path))
    source = client.post("/api/v1/files", headers=headers, files={"file": ("input.bin", b"input")}).json()
    created = client.post(
        f"/api/v1/devices/{device_id}/sessions",
        headers=headers,
        json={"summary": "Complete conversation", "context_format": "full", "file_ids": [source["file_id"]]},
    ).json()
    poll_path = "/api/v1/tasks/poll?wait_seconds=0"
    task = client.get(poll_path, headers=signed_headers(key, device_id, "GET", poll_path)).json()["task"]
    assert task["context_format"] == "full"
    input_path = f"/api/v1/device/files/{source['file_id']}"
    assert client.get(input_path, headers=signed_headers(key, device_id, "GET", input_path)).content == b"input"

    output_path = f"/api/v1/tasks/{task['task_id']}/files"
    output_headers = signed_headers(key, device_id, "POST", output_path, b"output")
    output_headers["X-File-Name"] = "output.bin"
    output = client.post(output_path, headers=output_headers, content=b"output").json()
    result_path = f"/api/v1/tasks/{task['task_id']}/result"
    result_body = f'{{"status":"completed","file_ids":["{output["file_id"]}"]}}'.encode()
    assert client.post(result_path, headers=signed_headers(key, device_id, "POST", result_path, result_body), content=result_body).status_code == 200
    tasks = client.get(f"/api/v1/sessions/{created['session_id']}/tasks", headers=headers).json()["tasks"]
    assert {file["direction"] for file in tasks[0]["files"]} == {"input", "output"}
    assert client.get(f"/api/v1/files/{output['file_id']}", headers=headers).content == b"output"


def test_follow_up_uses_bound_context_and_offline_pending_task_fails(client: TestClient):
    device_id, phone_token, key = register_device(client)
    headers = {"Authorization": f"Bearer {phone_token}"}
    status_path = f"/api/v1/devices/{device_id}/status"
    assert client.get(status_path, headers=headers).json()["online"] is False
    heartbeat_path = "/api/v1/devices/heartbeat"
    heartbeat_headers = signed_headers(key, device_id, "POST", heartbeat_path)
    assert client.post(heartbeat_path, headers=heartbeat_headers).status_code == 200
    assert client.post(heartbeat_path, headers=heartbeat_headers).status_code == 409
    created = client.post(f"/api/v1/devices/{device_id}/sessions", headers=headers, json={"summary": "Start"}).json()
    session_path = f"/api/v1/sessions/{created['session_id']}"
    poll_path = "/api/v1/tasks/poll?wait_seconds=0"

    def poll():
        return client.get(poll_path, headers=signed_headers(key, device_id, "GET", poll_path)).json()["task"]

    assert poll()["task_id"] == created["task_id"]
    follow_up = client.post(f"{session_path}/tasks", headers=headers, json={"prompt": "Continue"}).json()
    assert poll() is None
    bind_path = f"/api/v1/tasks/{created['task_id']}/events"
    bind_body = b'{"event_type":"context_created","payload":{"context_id":"local-conversation"}}'
    assert client.post(bind_path, headers=signed_headers(key, device_id, "POST", bind_path, bind_body), content=bind_body).status_code == 200
    assert poll()["context_id"] == "local-conversation"
    assert follow_up["task_id"] != created["task_id"]

    computer_path = f"{session_path}/computer-messages"
    computer_body = b'{"context_id":"local-conversation","role":"user","content":"From computer"}'
    assert client.post(computer_path, headers=signed_headers(key, device_id, "POST", computer_path, computer_body), content=computer_body).status_code == 200
    latest = client.get(f"{session_path}/messages?limit=1", headers=headers).json()["messages"][0]
    assert latest["content"] == "From computer"

    pending = client.post(f"{session_path}/tasks", headers=headers, json={"prompt": "Never received"}).json()
    with main.SessionLocal() as db:
        db.get(Device, device_id).last_seen_at = main.utc_now() - main.timedelta(seconds=31)
        db.commit()
    main.maintain_storage()
    events = client.get(f"/api/v1/tasks/{pending['task_id']}/events", headers=headers).json()["events"]
    assert events[-1]["payload"]["reason"] == "computer_offline"


def test_parallel_polls_claim_each_task_once_and_expired_leases_fail(client: TestClient):
    device_id, phone_token, key = register_device(client)
    phone_headers = {"Authorization": f"Bearer {phone_token}"}
    heartbeat_path = "/api/v1/devices/heartbeat"
    client.post(heartbeat_path, headers=signed_headers(key, device_id, "POST", heartbeat_path))
    created = [
        client.post("/api/v1/sessions", headers=phone_headers, json={"summary": title}).json()["task_id"]
        for title in ("First", "Second")
    ]
    poll_path = "/api/v1/tasks/poll?wait_seconds=0"

    def poll():
        return client.get(poll_path, headers=signed_headers(key, device_id, "GET", poll_path)).json()["task"]

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = [future.result() for future in [pool.submit(poll) for _ in range(3)]]
    assert sorted(task["task_id"] for task in results if task) == sorted(created)
    assert results.count(None) == 1

    with main.SessionLocal() as db:
        db.get(Task, created[0]).lease_expires_at = main.utc_now() - main.timedelta(seconds=1)
        db.commit()
    main.maintain_storage()
    assert poll() is None
    events = client.get(f"/api/v1/tasks/{created[0]}/events", headers=phone_headers).json()["events"]
    assert events[-1]["payload"]["reason"] == "lease_expired"


def test_computer_turn(client):
    device, token, key = register_device(client)
    headers = {"Authorization": f"Bearer {token}"}
    heartbeat = "/api/v1/devices/heartbeat"
    assert client.post(heartbeat, headers=signed_headers(key, device, "POST", heartbeat)).json()["computer_messages_version"] == 2
    sid = client.post(f"/api/v1/devices/{device}/sessions", headers=headers, json={"summary": "报告"}).json()["session_id"]
    with main.SessionLocal() as db:
        db.get(main.RelaySession, sid).context_id = "ctx"
        db.commit()
    path = f"/api/v1/sessions/{sid}/computer-messages"

    def send(**changes):
        body = json.dumps(dict(context_id="ctx", turn_id="turn", **changes)).encode()
        return client.post(path, content=body, headers=signed_headers(key, device, "POST", path, body))

    first = send(role="user", content="加一段误差分析", client_message_id="u").json()["message_id"]
    reply = dict(role="assistant", content="已补充", client_message_id="a", artifacts=[dict(kind="local", name="实验报告.md")])
    second = send(**reply).json()["message_id"]
    assert send(**reply).json()["message_id"] == second
    assert send(**{**reply, "content": "改写"}).status_code == 409
    assert send(**{**reply, "role": "user"}).status_code == 422
    for name in ["../key", "C:/key", ".env"]:
        assert send(**{**reply, "artifacts": [dict(kind="local", name=name)]}).status_code == 422
    for query in [f"after_id={first}", f"before_id={second+1}&limit=1"]:
        rows = client.get(f"/api/v1/sessions/{sid}/messages?{query}", headers=headers).json()["messages"]
        assert len(rows) == 1 and rows[0]["artifacts"] == reply["artifacts"] and rows[0]["turn_id"] == "turn"


def test_campus_snapshot(client):
    device, token, key = register_device(client)
    other, other_token, other_key = register_device(client)
    path = f"/api/v1/devices/{device}/campus"

    def push(revision, board, phone=token):
        return client.put(path, headers={"Authorization": f"Bearer {phone}"}, json=dict(revision=revision, board=board))

    def read(after=0, target=device, signer=key):
        url = f"/api/v1/campus?after={after}"
        return client.get(url, headers=signed_headers(signer, target, "GET", url)).json()

    board = dict(cards=[dict(id="c", title="实验课", content=dict(type="course"))],
                 periods=[dict(start="08:00", end="08:45")], timezone="Asia/Taipei")
    assert push(1, board, other_token).status_code == 403
    assert push(1, board).status_code == push(1, board).status_code == 200
    assert read()["board"] == board
    assert read(1) == {"revision": 1}
    assert read(0, other, other_key)["board"] is None
    assert push(1, None).status_code == 409
    assert push(2, None).status_code == 200
    assert push(1, board).status_code == 409
    assert read(1)["board"] is None
    assert push(3, board).status_code == 200
    assert client.delete(f"/api/v1/devices/{device}/authorization", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    with main.SessionLocal() as db:
        assert db.get(main.CampusSnapshot, device) is None


def test_bound_file_replay_history_integrity_and_expiry(client):
    device, token, key = register_device(client)
    other, other_token, other_key = register_device(client)
    headers = {"Authorization": f"Bearer {token}"}
    heartbeat = "/api/v1/devices/heartbeat"
    assert client.post(heartbeat, headers=signed_headers(key, device, "POST", heartbeat)).json()["computer_files_version"] == 1
    sid = client.post(f"/api/v1/devices/{device}/sessions", headers=headers, json={"summary": "报告"}).json()["session_id"]
    with main.SessionLocal() as db:
        db.get(main.RelaySession, sid).context_id = "ctx"
        db.commit()
    path = f"/api/v1/sessions/{sid}/computer-files"

    def send(data=b"file", name="实验报告.md", ctx="ctx", did=device, signer=key, digest=None):
        meta = dict(context_id=ctx, name=name, client_message_id="m1", sha256=digest or hashlib.sha256(data).hexdigest())
        body = json.dumps(meta).encode() + b"\n" + data
        return client.post(path, headers=signed_headers(signer, did, "POST", path, body), content=body)

    assert send(name="../test").status_code == 422
    assert send(ctx="bad").status_code == 409
    assert send(did=other, signer=other_key).status_code == 404
    assert send(digest="0"*64).status_code == 422
    first = send()
    assert first.status_code == 200
    assert send().json() == first.json()
    assert send(data=b"changed").status_code == 409
    mid = first.json()["message_id"]

    def artifact(query):
        rows = client.get(f"/api/v1/sessions/{sid}/messages?{query}", headers=headers).json()["messages"]
        assert len(rows) == 1
        return rows[0]["artifacts"][0]

    file = artifact(f"after_id={mid-1}")
    assert file == artifact(f"before_id={mid+1}&limit=1")
    assert file["name"] == "实验报告.md" and file["size"] == 4 and not file["expired"]
    url = "/api/v1/files/" + file["file_id"]
    assert client.get(url, headers=headers).content == b"file"
    assert client.get(url, headers={"Authorization": f"Bearer {other_token}"}).status_code == 404
    with main.SessionLocal() as db:
        stored = db.get(StoredFile, file["file_id"])
        (main.STORAGE_DIR / stored.storage_name).write_bytes(b"oops")
        assert client.get(url, headers=headers).status_code == 409
        stored.created_at -= main.timedelta(days=4)
        db.commit()
        assert main.cleanup_expired_files(db) == 1
    assert artifact(f"after_id={mid-1}")["expired"]
    assert client.get(url, headers=headers).status_code == 410


def test_phone_archive(client):
    device, token, key = register_device(client)
    other, other_token, other_key = register_device(client)
    path = f"/api/v1/devices/{device}/archive"
    data = dict(chats=[dict(id="chat-1", messages=[dict(role="user", text="明天见")])],
                skills=[dict(name="查课", trigger="课表", steps=["查看"], notes="")], profile="偏好中文")

    def put(revision, archive, phone=token):
        return client.put(path, headers={"Authorization": f"Bearer {phone}"}, json=dict(revision=revision, archive=archive))

    def read(after=0, target=device, signer=key):
        url = f"/api/v1/archive?after={after}"
        return client.get(url, headers=signed_headers(signer, target, "GET", url)).json()

    assert put(1, data, other_token).status_code == 403
    assert put(1, dict(data, draft="private")).status_code == 422
    assert put(1, dict(data, chats=[dict(id="a", messages=[dict(role="system", text="private")])])).status_code == 422
    assert put(1, data).status_code == put(1, data).status_code == 200
    assert read()["archive"] == data
    assert read(1) == {"revision": 1}
    assert read(0, other, other_key)["archive"] is None
    assert put(1, None).status_code == 409
    assert put(2, None).status_code == 200
    assert put(1, data).status_code == 409
    assert read()["archive"] is None
    assert put(3, data).status_code == 200
    assert client.delete(f"/api/v1/devices/{device}/authorization", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    with main.SessionLocal() as db:
        assert db.get(main.ArchiveSnapshot, device) is None
