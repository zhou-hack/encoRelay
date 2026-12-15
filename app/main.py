import asyncio
import base64
import hashlib
import json
import logging
import os
import secrets
import uuid
from collections.abc import Iterator
from contextlib import asynccontextmanager
from datetime import timedelta, timezone
from io import BytesIO
from pathlib import Path
from typing import Literal

import qrcode
from fastapi import Depends, FastAPI, File, Header, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import delete, or_, select, text, update
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import aliased
from starlette.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from app.database import Base, create_database, ensure_parent
from app.models import ArchiveSnapshot, CampusSnapshot, ComputerReceipt, Device, Message, PairingRequest, PhoneCredential, RelaySession, RequestReplay, StoredFile, Task, TaskEvent, TaskFile, utc_now

DATABASE_URL = os.getenv("RELAY_DATABASE_URL", "sqlite:///./data/relay.db")
PUBLIC_URL = os.getenv("RELAY_PUBLIC_URL")
STORAGE_DIR = Path(os.getenv("RELAY_STORAGE_DIR", "./storage")).resolve()
PAIR_TTL = 300
OFFLINE_AFTER = 30
FILE_TTL_DAYS = 3
MAX_FILE_BYTES = 16 * 1024 * 1024
TASK_LEASE_SECONDS = 120
logger = logging.getLogger(__name__)
ensure_parent(DATABASE_URL)
engine, SessionLocal = create_database(DATABASE_URL)
STORAGE_DIR.mkdir(parents=True, exist_ok=True)


def get_db() -> Iterator[Session]:
    with SessionLocal() as db:
        yield db


@asynccontextmanager
async def lifespan(_: FastAPI):
    Base.metadata.create_all(engine)
    with engine.begin() as connection:
        columns = connection.exec_driver_sql("PRAGMA table_info(tasks)").all()
        if not any(column[1] == "context_format" for column in columns):
            connection.exec_driver_sql("ALTER TABLE tasks ADD COLUMN context_format VARCHAR(12)")
    with SessionLocal() as db:
        cleanup_expired_files(db)
    cleanup_task = asyncio.create_task(maintenance_loop())
    try:
        yield
    finally:
        cleanup_task.cancel()
        try:
            await cleanup_task
        except asyncio.CancelledError:
            pass


app = FastAPI(title="Agent Relay API", version="0.1.0", lifespan=lifespan)


class PairStart(BaseModel):
    name: str = Field(default="Computer", min_length=1, max_length=120)
    hwid: str | None = Field(default=None, max_length=255)
    public_key: str = Field(min_length=64, max_length=64)


class PairApprove(BaseModel):
    code: str = Field(min_length=6, max_length=12)
    phone_name: str = Field(default="Phone", min_length=1, max_length=120)


class SessionCreate(BaseModel):
    title: str = Field(default="New session", max_length=240)
    summary: str = Field(min_length=1)
    context_format: str = Field(default="summary", pattern="^(summary|full)$")
    file_ids: list[str] = Field(default_factory=list)


class TaskCreate(BaseModel):
    prompt: str = Field(min_length=1)
    file_ids: list[str] = Field(default_factory=list)


class EventCreate(BaseModel):
    event_type: str = Field(min_length=1, max_length=48)
    payload: dict = Field(default_factory=dict)


class LocalArtifact(BaseModel):
    model_config = {"extra": "forbid"}
    kind: str = Field(pattern="^local$")
    name: str = Field(min_length=1, max_length=255, pattern=r"^[^./\\:\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069][^/\\:\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]*$")


class ComputerMessage(BaseModel):
    client_message_id: str | None = Field(default=None, min_length=1, max_length=128)
    turn_id: str | None = Field(default=None, min_length=1, max_length=128)
    artifacts: list[LocalArtifact] = Field(default_factory=list, max_length=100)
    context_id: str = Field(min_length=1, max_length=255)
    role: str = Field(pattern="^(user|assistant)$")
    content: str = Field(min_length=1)


class ResultCreate(BaseModel):
    status: str = Field(pattern="^(completed|failed|cancelled)$")
    result: str | None = None
    file_ids: list[str] = Field(default_factory=list)


class ApprovalCreate(BaseModel):
    event_id: int = Field(gt=0)
    response: dict


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def iso(value):
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def as_utc(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def file_info(item: StoredFile) -> dict:
    return {"file_id": item.id, "name": item.original_name, "size": item.size, "content_type": item.content_type, "sha256": item.sha256, "expired": file_expired(item)}


def file_expired(item: StoredFile) -> bool:
    return item.expired or as_utc(item.created_at) + timedelta(days=FILE_TTL_DAYS) <= utc_now()


def safe_filename(name: str) -> str:
    return Path(name.replace("\\", "/")).name[:255] or "upload.bin"


def phone_auth(authorization: str | None = Header(default=None), db: Session = Depends(get_db)):
    scheme, _, token = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(401, "Phone bearer token required")
    credential = db.scalar(select(PhoneCredential).join(Device).where(PhoneCredential.token_hash == digest(token), PhoneCredential.revoked.is_(False), Device.authorized.is_(True)))
    if credential is None:
        raise HTTPException(401, "Invalid phone credential")
    return credential, db


async def signed_device(request: Request, db: Session, limit: int = MAX_FILE_BYTES) -> Device:
    device_id = request.headers.get("X-Device-ID")
    timestamp = request.headers.get("X-Timestamp")
    request_id = request.headers.get("X-Request-ID")
    signature = request.headers.get("X-Signature")
    if not all((device_id, timestamp, request_id, signature)):
        raise HTTPException(401, "Device signature headers required")
    try:
        request_time = int(timestamp)
        raw_signature = bytes.fromhex(signature)
    except ValueError:
        raise HTTPException(401, "Malformed device signature") from None
    now = utc_now()
    if abs(int(now.timestamp()) - request_time) > 60:
        raise HTTPException(401, "Device signature expired")
    device = db.get(Device, device_id)
    if device is None or not device.authorized:
        raise HTTPException(401, "Device is not authorized")
    body = await read_limited_body(request, limit)
    request.state.signed_body = body
    canonical_path = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    canonical = "\n".join((request.method.upper(), canonical_path, str(request_time), request_id, hashlib.sha256(body).hexdigest())).encode()
    try:
        VerifyKey(device.public_key).verify(canonical, raw_signature)
    except (BadSignatureError, ValueError):
        raise HTTPException(401, "Invalid device signature") from None
    if len(request_id) > 64:
        raise HTTPException(401, "Invalid request ID")
    replay = db.execute(
        insert(RequestReplay).values(request_id=request_id, device_id=device.id, expires_at=now + timedelta(minutes=5))
        .on_conflict_do_nothing().returning(RequestReplay.request_id)
    ).scalar_one_or_none()
    if replay is None:
        raise HTTPException(409, "Request ID already used")
    db.refresh(device)
    if not device.authorized:
        raise HTTPException(401, "Device is not authorized")
    if not is_online(device):
        pending = db.scalars(select(Task).join(RelaySession).where(RelaySession.device_id == device.id, Task.status == "pending"))
        for task in pending:
            fail_task(db, task, "computer_offline", now)
    db.execute(update(Device).where(Device.id == device.id, Device.authorized.is_(True), Device.last_seen_at < now).values(last_seen_at=now).execution_options(synchronize_session=False))
    db.commit()
    db.refresh(device)
    if not device.authorized:
        raise HTTPException(401, "Device is not authorized")
    return device


def is_online(device: Device) -> bool:
    return device.authorized and utc_now() - as_utc(device.last_seen_at) <= timedelta(seconds=OFFLINE_AFTER)


def signed_model(request: Request, model: type[BaseModel]):
    try:
        return model.model_validate_json(request.state.signed_body)
    except ValidationError:
        raise HTTPException(422, "Invalid request body") from None


def active_task_for(db: Session, task_id: str, device_id: str) -> Task:
    db.execute(text("BEGIN IMMEDIATE"))
    task = task_for(db, task_id, device_id)
    if task.claimed_by != device_id or task.status not in {"claimed", "running"} or task.lease_expires_at is None or as_utc(task.lease_expires_at) <= utc_now():
        raise HTTPException(409, "Task lease is no longer active")
    return task


def session_for(db: Session, session_id: str, device_id: str) -> RelaySession:
    item = db.get(RelaySession, session_id)
    if item is None or item.device_id != device_id:
        raise HTTPException(404, "Session not found")
    return item


def task_for(db: Session, task_id: str, device_id: str) -> Task:
    item = db.get(Task, task_id)
    if item is None or item.session.device_id != device_id:
        raise HTTPException(404, "Task not found")
    return item


def add_message(db: Session, session: RelaySession, role: str, content: str) -> Message:
    message = Message(session_id=session.id, role=role, content=content)
    db.add(message)
    session.revision += 1
    session.updated_at = utc_now()
    return message


def fail_task(db: Session, task: Task, reason: str, now) -> None:
    task.status = "failed"
    task.lease_expires_at = None
    task.updated_at = now
    task.session.revision += 1
    task.session.updated_at = now
    db.add(TaskEvent(task_id=task.id, event_type="failed", payload=json.dumps({"reason": reason})))


def attach_files(db: Session, task: Task, device_id: str, file_ids: list[str], direction: str) -> None:
    for file_id in dict.fromkeys(file_ids):
        item = db.get(StoredFile, file_id)
        if item is None or item.device_id != device_id or file_expired(item):
            raise HTTPException(404, f"File {file_id} is unavailable")
        db.add(TaskFile(task_id=task.id, file_id=item.id, direction=direction))


def store_file(db: Session, device_id: str, name: str, content_type: str, data: bytes) -> StoredFile:
    if len(data) > MAX_FILE_BYTES:
        raise HTTPException(413, "File exceeds 16 MiB limit")
    item = StoredFile(id=str(uuid.uuid4()), device_id=device_id, original_name=Path(name).name[:255] or "upload.bin", content_type=content_type or "application/octet-stream", size=len(data), sha256=hashlib.sha256(data).hexdigest(), storage_name=uuid.uuid4().hex)
    path = STORAGE_DIR / item.storage_name
    try:
        path.write_bytes(data)
    except OSError:
        path.unlink(missing_ok=True)
        raise
    db.add(item)
    return item


async def read_limited_body(request: Request, limit: int = MAX_FILE_BYTES) -> bytes:
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            raise HTTPException(413, "File exceeds 16 MiB limit")
        chunks.append(chunk)
    return b"".join(chunks)


def cleanup_expired_files(db: Session) -> int:
    cutoff = utc_now() - timedelta(days=FILE_TTL_DAYS)
    items = db.scalars(select(StoredFile).where(StoredFile.expired.is_(False), StoredFile.created_at <= cutoff)).all()
    for item in items:
        (STORAGE_DIR / item.storage_name).unlink(missing_ok=True)
        item.expired = True
    db.commit()
    return len(items)


def send_file(item: StoredFile) -> FileResponse:
    path = STORAGE_DIR / item.storage_name
    if file_expired(item) or not path.is_file():
        raise HTTPException(410, "File expired")
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != item.sha256:
            raise HTTPException(409, "File integrity check failed")
    return FileResponse(path, media_type="application/octet-stream", filename=item.original_name, headers={"X-Content-SHA256": item.sha256, "X-Content-Type-Options": "nosniff"})


async def maintenance_loop() -> None:
    while True:
        try:
            await run_in_threadpool(maintain_storage)
        except Exception:
            logger.exception("Relay maintenance failed")
        await asyncio.sleep(5)


def maintain_storage() -> None:
    with SessionLocal() as db:
        db.execute(text("BEGIN IMMEDIATE"))
        now = utc_now()
        expired = db.scalars(
            select(Task).join(RelaySession).join(Device).where(
                ((Task.status == "pending") & (Device.last_seen_at < now - timedelta(seconds=OFFLINE_AFTER)))
                | (Task.status.in_(["claimed", "running"]) & (Task.lease_expires_at <= now))
            )
        ).all()
        for task in expired:
            reason = "computer_offline" if task.status == "pending" else "lease_expired"
            fail_task(db, task, reason, now)
        db.execute(delete(RequestReplay).where(RequestReplay.expires_at < now))
        db.execute(delete(PairingRequest).where(PairingRequest.expires_at < now - timedelta(minutes=5)))
        db.commit()
        cleanup_expired_files(db)


@app.post("/api/v1/sessions/{session_id}/computer-messages")
async def sync_computer_message(session_id: str, request: Request, db: Session = Depends(get_db)):
    device = await signed_device(request, db)
    data = signed_model(request, ComputerMessage)
    db.execute(text("BEGIN IMMEDIATE"))
    session = session_for(db, session_id, device.id)
    if session.context_id is None or session.context_id != data.context_id:
        raise HTTPException(409, "Message must match the bound context")
    if bool(data.client_message_id) != bool(data.turn_id) or (
        data.artifacts and (not data.turn_id or data.role != "assistant" or any(
            not item.name.strip() or item.name != item.name.strip() for item in data.artifacts
        ))
    ):
        raise HTTPException(422, "Invalid computer message metadata")
    artifacts = json.dumps([item.model_dump() for item in data.artifacts])
    if data.client_message_id:
        key = dict(device_id=device.id, session_id=session.id, client_message_id=data.client_message_id)
        receipt = db.scalar(select(ComputerReceipt).filter_by(**key))
        if receipt:
            original = db.get(Message, receipt.message_id)
            if (receipt.turn_id, receipt.artifacts, original.role, original.content) != (
                data.turn_id, artifacts, data.role, data.content
            ):
                logger.warning("Computer message ID conflict")
                raise HTTPException(409, "Computer message ID conflict")
            return {"message_id": receipt.message_id}
    message = add_message(db, session, data.role, data.content)
    if data.client_message_id:
        db.flush()
        db.add(ComputerReceipt(**key, message_id=message.id, turn_id=data.turn_id, artifacts=artifacts))
    db.commit()
    return {"message_id": message.id}


class ComputerFile(BaseModel):
    model_config = {"extra": "forbid"}
    context_id: str = Field(min_length=1, max_length=255)
    client_message_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=255)
    sha256: str = Field(pattern="^[a-f0-9]{64}$")


@app.post("/api/v1/sessions/{session_id}/computer-files")
async def share_computer_file(session_id: str, request: Request, db: Session = Depends(get_db)):
    # 元数据和字节同签，文件名不进入 URL 或访问日志。一次提交同时关联消息与文件。
    device = await signed_device(request, db, MAX_FILE_BYTES + 4097)
    header, separator, body = request.state.signed_body.partition(b"\n")
    if not separator or len(header) > 4096:
        raise HTTPException(422, "Invalid file envelope")
    try:
        data = ComputerFile.model_validate_json(header)
        LocalArtifact(kind="local", name=data.name)
    except ValidationError:
        raise HTTPException(422, "Invalid file metadata") from None
    if data.name != data.name.strip() or hashlib.sha256(body).hexdigest() != data.sha256:
        raise HTTPException(422, "Invalid name or digest")
    db.execute(text("BEGIN IMMEDIATE"))
    session = session_for(db, session_id, device.id)
    if not session.context_id or session.context_id != data.context_id:
        raise HTTPException(409, "File must match the bound context")
    key = dict(device_id=device.id, session_id=session.id, client_message_id=data.client_message_id)
    receipt = db.scalar(select(ComputerReceipt).filter_by(**key))
    if receipt:
        previous = json.loads(receipt.artifacts)
        if len(previous) != 1 or previous[0].get("kind") != "file" or (
            previous[0]["sha256"], previous[0]["name"]
        ) != (data.sha256, data.name):
            raise HTTPException(409, "File message ID conflict")
        return {"message_id": receipt.message_id, "sha256": data.sha256}
    item = store_file(db, device.id, data.name, "application/octet-stream", body)
    try:
        message = add_message(db, session, "assistant", f"电脑发来文件：{data.name}")
        db.flush()
        artifact = {"kind": "file", **file_info(item),
                    "expires_at": int((as_utc(item.created_at) + timedelta(days=FILE_TTL_DAYS)).timestamp())}
        db.add(ComputerReceipt(**key, message_id=message.id, turn_id=data.client_message_id,
                               artifacts=json.dumps([artifact])))
        result = {"message_id": message.id, "sha256": item.sha256}
        db.commit()
    except Exception:
        db.rollback()
        (STORAGE_DIR / item.storage_name).unlink(missing_ok=True)
        raise
    return result


class CampusCard(BaseModel):
    model_config = {"extra": "forbid"}
    id: str = Field(min_length=1)
    title: str
    detail: str = ""
    date: str | None = None
    time: str | None = None
    completed: bool = False
    content: dict | None = None
    document: dict | None = None


class CampusBoard(BaseModel):
    model_config = {"extra": "forbid"}
    cards: list[CampusCard]
    periods: list[dict]
    timezone: str = Field(min_length=1, max_length=100)


class CampusUpdate(BaseModel):
    model_config = {"extra": "forbid"}
    revision: int = Field(gt=0, le=9007199254740991, strict=True)
    board: CampusBoard | None


@app.put("/api/v1/devices/{device_id}/campus")
async def push_campus(device_id: str, request: Request, auth=Depends(phone_auth)):
    return await save_snapshot(device_id, request, auth, CampusUpdate, CampusSnapshot, "board")


class ArchiveItem(BaseModel, extra="forbid"):
    pass


class ArchiveMessage(ArchiveItem):
    role: Literal["user", "assistant"]
    text: str


class ArchiveChat(ArchiveItem):
    id: str = Field(min_length=1, max_length=128)
    messages: list[ArchiveMessage]


class ArchiveSkill(ArchiveItem):
    name: str
    trigger: str
    steps: list[str]
    notes: str


class PhoneArchive(ArchiveItem):
    chats: list[ArchiveChat]
    profile: str
    skills: list[ArchiveSkill]


class ArchiveUpdate(ArchiveItem):
    revision: int = Field(gt=0, le=9007199254740991, strict=True)
    archive: PhoneArchive | None


@app.put("/api/v1/devices/{device_id}/archive")
async def push_archive(device_id: str, request: Request, auth=Depends(phone_auth)):
    return await save_snapshot(device_id, request, auth, ArchiveUpdate, ArchiveSnapshot, "archive")


async def save_snapshot(device_id, request, auth, schema, table, field):
    credential, db = auth
    if credential.device_id != device_id:
        raise HTTPException(403, "Phone is not paired to this device")
    try:
        data = schema.model_validate_json(await read_limited_body(request))
    except ValidationError:
        raise HTTPException(422, "Invalid snapshot") from None
    value = getattr(data, field)
    payload = value.model_dump_json(exclude_unset=True) if value else "null"
    if len(payload.encode()) > 8 * 1024 * 1024:
        raise HTTPException(413, "Snapshot too large")
    db.execute(text("BEGIN IMMEDIATE"))
    db.refresh(credential)
    if credential.revoked:
        raise HTTPException(401, "Phone revoked")
    current = db.get(table, device_id)
    if current:
        if current.credential_id != credential.id or data.revision < current.revision:
            raise HTTPException(409, "Stale snapshot")
        if data.revision == current.revision:
            if current.payload != payload:
                raise HTTPException(409, "Revision conflict")
            return {"revision": data.revision}
    db.merge(table(device_id=device_id, credential_id=credential.id, revision=data.revision,
                   payload=payload, updated_at=utc_now()))
    db.commit()
    return {"revision": data.revision}


@app.get("/api/v1/campus")
async def read_campus(request: Request, response: Response, after: int = Query(default=0, ge=0), db: Session = Depends(get_db)):
    return await read_snapshot(request, response, after, db, CampusSnapshot, "board")


@app.get("/api/v1/archive")
async def read_archive(request: Request, response: Response, after: int = Query(default=0, ge=0), db: Session = Depends(get_db)):
    return await read_snapshot(request, response, after, db, ArchiveSnapshot, "archive")


async def read_snapshot(request, response, after, db, table, field):
    device = await signed_device(request, db)
    response.headers["Cache-Control"] = "no-store"
    row = db.get(table, device.id)
    if row is None:
        return {"revision": 0, field: None}
    if row.revision == after:
        return {"revision": after}
    return {"revision": row.revision, "updated_at": iso(row.updated_at), field: json.loads(row.payload)}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/api/v1/devices/pair/start")
def pair_start(data: PairStart, request: Request, response: Response, db: Session = Depends(get_db)):
    try:
        public_key = bytes.fromhex(data.public_key)
        VerifyKey(public_key)
    except (TypeError, ValueError):
        raise HTTPException(422, "public_key must be a valid Ed25519 key") from None
    if len(public_key) != 32:
        raise HTTPException(422, "public_key must be 32 bytes")
    if db.scalar(select(Device.id).where(Device.public_key == public_key)) is not None:
        raise HTTPException(409, "Device key has already been registered")
    code = secrets.token_urlsafe(9)
    poll_secret = secrets.token_urlsafe(32)
    item = PairingRequest(id=str(uuid.uuid4()), code_hash=digest(code), poll_secret_hash=digest(poll_secret), name=data.name, hwid=data.hwid, public_key=public_key, expires_at=utc_now() + timedelta(seconds=PAIR_TTL))
    qr_payload = {
        "type": "enco-relay-pairing",
        "version": 1,
        "relay_url": (PUBLIC_URL or str(request.base_url)).rstrip("/"),
        "code": code,
        "device_name": item.name,
    }
    with BytesIO() as image:
        qrcode.make(json.dumps(qr_payload, separators=(",", ":"), ensure_ascii=False)).save(image, format="PNG")
        qr_png_base64 = base64.b64encode(image.getvalue()).decode("ascii")
    db.add(item)
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return {"pairing_id": item.id, "pairing_code": code, "poll_secret": poll_secret, "expires_at": iso(item.expires_at), "qr_png_base64": qr_png_base64}


@app.post("/api/v1/devices/pair/approve")
def pair_approve(request: PairApprove, response: Response, db: Session = Depends(get_db)):
    db.execute(text("BEGIN IMMEDIATE"))
    item = db.scalar(select(PairingRequest).where(PairingRequest.code_hash == digest(request.code), PairingRequest.approved_at.is_(None), PairingRequest.expires_at > utc_now()))
    if item is None:
        raise HTTPException(404, "Pairing code is invalid or expired")
    device = db.scalar(select(Device).where(Device.public_key == item.public_key))
    if device is not None:
        raise HTTPException(409, "Device key has already been registered")
    device = Device(id=str(uuid.uuid4()), name=item.name, hwid=item.hwid, public_key=item.public_key, last_seen_at=utc_now() - timedelta(seconds=OFFLINE_AFTER + 1))
    db.add(device)
    db.flush()
    phone_token = secrets.token_urlsafe(48)
    credential_id = str(uuid.uuid4())
    db.add(PhoneCredential(id=credential_id, device_id=device.id, token_hash=digest(phone_token), name=request.phone_name))
    item.device_id = device.id
    item.approved_at = utc_now()
    db.commit()
    response.headers["Cache-Control"] = "no-store"
    return {"device_id": device.id, "credential_id": credential_id, "phone_token": phone_token, "phone_name": request.phone_name}


@app.get("/api/v1/devices/pair/{pairing_id}/status")
def pair_status(pairing_id: str, response: Response, poll_secret: str = Header(alias="X-Pairing-Secret", min_length=20), db: Session = Depends(get_db)):
    item = db.get(PairingRequest, pairing_id)
    if item is None or not secrets.compare_digest(item.poll_secret_hash, digest(poll_secret)):
        raise HTTPException(404, "Pairing request not found")
    response.headers["Cache-Control"] = "no-store"
    if as_utc(item.expires_at) <= utc_now():
        return {"status": "expired"}
    if item.device_id is None:
        return {"status": "pending", "expires_at": iso(item.expires_at)}
    return {"status": "approved", "device_id": item.device_id}


@app.get("/api/v1/devices/{device_id}/status")
def device_status(device_id: str, auth=Depends(phone_auth)):
    credential, db = auth
    if credential.device_id != device_id:
        raise HTTPException(403, "Phone is not paired to this device")
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(404, "Device not found")
    return {"device_id": device.id, "online": is_online(device), "last_seen_at": iso(device.last_seen_at)}


@app.post("/api/v1/devices/heartbeat")
async def heartbeat(request: Request, db: Session = Depends(get_db)):
    device = await signed_device(request, db)
    return {"device_id": device.id, "online": True, "computer_messages_version": 2, "computer_files_version": 1, "campus_version": 1, "archive_version": 1, "last_seen_at": iso(device.last_seen_at)}


@app.get("/api/v1/devices/{device_id}/sessions")
def list_sessions(device_id: str, auth=Depends(phone_auth)):
    credential, db = auth
    if credential.device_id != device_id:
        raise HTTPException(403, "Phone is not paired to this device")
    sessions = db.scalars(select(RelaySession).where(RelaySession.device_id == device_id).order_by(RelaySession.updated_at.desc())).all()
    result = []
    for item in sessions:
        last_message = db.scalar(select(Message).where(Message.session_id == item.id).order_by(Message.id.desc()).limit(1))
        latest_task_status = db.scalar(select(Task.status).where(Task.session_id == item.id).order_by(Task.created_at.desc(), Task.id.desc()).limit(1))
        result.append({"session_id": item.id, "context_id": item.context_id, "title": item.title, "status": item.status, "latest_task_status": latest_task_status, "revision": item.revision, "last_message": last_message.content[:200] if last_message else None, "last_message_id": last_message.id if last_message else None, "updated_at": iso(item.updated_at)})
    return {"sessions": result}


@app.delete("/api/v1/devices/{device_id}/credentials/{credential_id}")
def revoke_phone_credential(device_id: str, credential_id: str, auth=Depends(phone_auth)):
    credential, db = auth
    if credential.device_id != device_id:
        raise HTTPException(403, "Phone is not paired to this device")
    target = db.get(PhoneCredential, credential_id)
    if target is None or target.device_id != device_id:
        raise HTTPException(404, "Phone credential not found")
    target.revoked = True
    db.execute(delete(CampusSnapshot).where(CampusSnapshot.credential_id == target.id))
    db.execute(delete(ArchiveSnapshot).where(ArchiveSnapshot.credential_id == target.id))
    db.commit()
    return {"credential_id": target.id, "revoked": True}


@app.delete("/api/v1/devices/{device_id}/authorization")
def revoke_device(device_id: str, auth=Depends(phone_auth)):
    credential, db = auth
    if credential.device_id != device_id:
        raise HTTPException(403, "Phone is not paired to this device")
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(404, "Device not found")
    device.authorized = False
    db.execute(delete(CampusSnapshot).where(CampusSnapshot.device_id == device_id))
    db.execute(delete(ArchiveSnapshot).where(ArchiveSnapshot.device_id == device_id))
    db.execute(update(PhoneCredential).where(PhoneCredential.device_id == device_id).values(revoked=True))
    db.commit()
    return {"device_id": device_id, "authorized": False}


@app.post("/api/v1/devices/{device_id}/sessions")
def create_session(device_id: str, request: SessionCreate, auth=Depends(phone_auth)):
    credential, db = auth
    if credential.device_id != device_id:
        raise HTTPException(403, "Phone is not paired to this device")
    db.execute(text("BEGIN IMMEDIATE"))
    device = db.get(Device, device_id)
    if device is None or not is_online(device):
        raise HTTPException(409, "Computer is offline")
    relay_session = RelaySession(id=str(uuid.uuid4()), device_id=device_id, title=request.title)
    task = Task(id=str(uuid.uuid4()), session=relay_session, prompt=request.summary, context_format=request.context_format)
    db.add_all([relay_session, task])
    db.flush()
    add_message(db, relay_session, "user", request.summary)
    attach_files(db, task, device_id, request.file_ids, "input")
    db.add(TaskEvent(task_id=task.id, event_type="queued", payload="{}"))
    db.commit()
    return {"session_id": relay_session.id, "task_id": task.id, "status": task.status}


@app.post("/api/v1/sessions")
def transfer_session(request: SessionCreate, auth=Depends(phone_auth)):
    credential, _ = auth
    return create_session(credential.device_id, request, auth)


@app.get("/api/v1/sessions/{session_id}")
def get_session(session_id: str, auth=Depends(phone_auth)):
    credential, db = auth
    item = session_for(db, session_id, credential.device_id)
    return {"session_id": item.id, "context_id": item.context_id, "title": item.title, "status": item.status, "revision": item.revision, "updated_at": iso(item.updated_at)}


@app.post("/api/v1/sessions/{session_id}/tasks")
def create_task(session_id: str, request: TaskCreate, auth=Depends(phone_auth)):
    credential, db = auth
    db.execute(text("BEGIN IMMEDIATE"))
    relay_session = session_for(db, session_id, credential.device_id)
    device = db.get(Device, credential.device_id)
    if device is None or not is_online(device):
        raise HTTPException(409, "Computer is offline")
    task = Task(id=str(uuid.uuid4()), session=relay_session, prompt=request.prompt)
    db.add(task)
    db.flush()
    add_message(db, relay_session, "user", request.prompt)
    attach_files(db, task, credential.device_id, request.file_ids, "input")
    db.add(TaskEvent(task_id=task.id, event_type="queued", payload="{}"))
    db.commit()
    return {"task_id": task.id, "session_id": session_id, "status": task.status}


@app.get("/api/v1/sessions/{session_id}/messages")
def list_messages(session_id: str, auth=Depends(phone_auth), before_id: int | None = Query(default=None, ge=1), after_id: int | None = Query(default=None, ge=0), limit: int = Query(default=20, ge=1, le=100)):
    credential, db = auth
    session_for(db, session_id, credential.device_id)
    if before_id is not None and after_id is not None:
        raise HTTPException(422, "Use either before_id or after_id")
    query = select(Message).where(Message.session_id == session_id)
    if before_id is not None:
        query = query.where(Message.id < before_id).order_by(Message.id.desc())
    elif after_id is not None:
        query = query.where(Message.id > (after_id or 0)).order_by(Message.id.asc())
    else:
        query = query.order_by(Message.id.desc())
    messages = db.scalars(query.limit(limit)).all()
    if after_id is None:
        messages.reverse()
    receipts = {r.message_id: r for r in db.scalars(select(ComputerReceipt).where(
        ComputerReceipt.message_id.in_([m.id for m in messages]), ComputerReceipt.session_id == session_id,
        ComputerReceipt.device_id == credential.device_id
    ))}
    artifacts = {mid: json.loads(receipt.artifacts) for mid, receipt in receipts.items()}
    ids = [a["file_id"] for group in artifacts.values() for a in group if a["kind"] == "file"]
    files = {f.id: f for f in db.scalars(select(StoredFile).where(
        StoredFile.id.in_(ids), StoredFile.device_id == credential.device_id
    ))} if ids else {}
    for group in artifacts.values():
        for a in group:
            if a["kind"] == "file":
                f = files.get(a["file_id"])
                a["expired"] = not f or file_expired(f) or not (STORAGE_DIR / f.storage_name).is_file()
    result = []
    for item in messages:
        row = dict(id=item.id, role=item.role, content=item.content, created_at=iso(item.created_at))
        if receipt := receipts.get(item.id):
            row.update(client_message_id=receipt.client_message_id, turn_id=receipt.turn_id,
                       artifacts=artifacts[item.id])
        result.append(row)
    return {"messages": result}


@app.get("/api/v1/sessions/{session_id}/tasks")
def list_tasks(session_id: str, auth=Depends(phone_auth)):
    credential, db = auth
    session_for(db, session_id, credential.device_id)
    items = db.scalars(select(Task).where(Task.session_id == session_id).order_by(Task.created_at.asc())).all()
    return {"tasks": [{"task_id": item.id, "status": item.status, "prompt": item.prompt, "result": item.result, "created_at": iso(item.created_at), "updated_at": iso(item.updated_at), "files": [{**file_info(link.file), "direction": link.direction} for link in item.files]} for item in items]}


@app.get("/api/v1/tasks/poll")
async def poll_task(request: Request, wait_seconds: int = Query(default=20, ge=0, le=20), db: Session = Depends(get_db)):
    device = await signed_device(request, db)
    deadline = asyncio.get_running_loop().time() + wait_seconds
    while True:
        now = utc_now()
        db.execute(text("BEGIN IMMEDIATE"))
        db.refresh(device)
        if not device.authorized:
            raise HTTPException(401, "Device is not authorized")
        active_task = aliased(Task)
        same_session_active = select(active_task.id).where(
            active_task.session_id == Task.session_id,
            active_task.status.in_(["claimed", "running"]),
        ).exists()
        candidate = db.scalar(
            select(Task)
            .join(RelaySession)
            .where(RelaySession.device_id == device.id, Task.status == "pending", or_(RelaySession.context_id.is_not(None), ~same_session_active))
            .order_by(Task.created_at.asc())
            .limit(1)
        )
        if candidate is not None:
            claimed = db.execute(update(Task).where(Task.id == candidate.id, Task.status == "pending").values(status="claimed", claimed_by=device.id, lease_expires_at=now + timedelta(seconds=TASK_LEASE_SECONDS), updated_at=now).returning(Task.id)).first()
            if claimed is not None:
                db.expire(candidate)
                task = db.get(Task, candidate.id)
                task.session.revision += 1
                task.session.updated_at = now
                db.add(TaskEvent(task_id=task.id, event_type="claimed", payload="{}"))
                files = db.scalars(select(StoredFile).join(TaskFile).where(TaskFile.task_id == task.id, TaskFile.direction == "input")).all()
                db.commit()
                return {"task": {"task_id": task.id, "session_id": task.session_id, "context_id": task.session.context_id, "create_context": task.session.context_id is None, "title": task.session.title, "prompt": task.prompt, "context_format": task.context_format, "files": [file_info(item) for item in files], "lease_expires_at": iso(task.lease_expires_at)}, "wait_seconds": 0}
        db.commit()
        remaining = deadline - asyncio.get_running_loop().time()
        if remaining <= 0:
            return {"task": None, "wait_seconds": 0}
        await asyncio.sleep(min(1, remaining))


@app.post("/api/v1/tasks/{task_id}/events")
async def create_event(task_id: str, request: Request, db: Session = Depends(get_db)):
    device = await signed_device(request, db)
    data = signed_model(request, EventCreate)
    task = active_task_for(db, task_id, device.id)
    if data.event_type == "started":
        task.status = "running"
    if data.event_type == "context_created":
        context_id = data.payload.get("context_id")
        if not isinstance(context_id, str) or not context_id or len(context_id) > 255:
            raise HTTPException(422, "context_created requires context_id")
        if task.session.context_id not in (None, context_id):
            raise HTTPException(409, "Session already has a different context")
        task.session.context_id = context_id
    if data.event_type in {"phone_response", "queued", "claimed", "completed", "failed", "cancelled"}:
        raise HTTPException(422, "Reserved event type")
    if data.event_type in {"assistant_message", "computer_message"}:
        content = data.payload.get("text") or data.payload.get("content")
        if isinstance(content, str) and content:
            role = "user" if data.event_type == "computer_message" else "assistant"
            add_message(db, task.session, role, content)
    event = TaskEvent(task_id=task.id, event_type=data.event_type, payload=json.dumps(data.payload, ensure_ascii=False))
    db.add(event)
    task.lease_expires_at = utc_now() + timedelta(seconds=TASK_LEASE_SECONDS)
    task.updated_at = utc_now()
    task.session.revision += 1
    task.session.updated_at = utc_now()
    try:
        db.commit()
    except IntegrityError:
        raise HTTPException(409, "Context is already bound to another session") from None
    return {"event_id": event.id, "status": task.status}


@app.post("/api/v1/tasks/{task_id}/result")
async def finish_task(task_id: str, request: Request, db: Session = Depends(get_db)):
    device = await signed_device(request, db)
    data = signed_model(request, ResultCreate)
    task = active_task_for(db, task_id, device.id)
    task.status = data.status
    task.result = data.result
    task.lease_expires_at = None
    task.updated_at = utc_now()
    if data.status == "completed" and data.result:
        add_message(db, task.session, "assistant", data.result)
    output_ids = {link.file_id for link in task.files if link.direction == "output"}
    if not set(data.file_ids) <= output_ids:
        raise HTTPException(422, "Output files must be uploaded to this task first")
    db.add(TaskEvent(task_id=task.id, event_type=data.status, payload=json.dumps({"result": data.result}, ensure_ascii=False)))
    task.session.revision += 1
    task.session.updated_at = utc_now()
    db.commit()
    return {"task_id": task.id, "status": task.status}


@app.get("/api/v1/tasks/{task_id}/events")
def list_events(task_id: str, auth=Depends(phone_auth), after_id: int = Query(default=0, ge=0)):
    credential, db = auth
    task = db.get(Task, task_id)
    if task is None or task.session.device_id != credential.device_id:
        raise HTTPException(404, "Task not found")
    events = db.scalars(select(TaskEvent).where(TaskEvent.task_id == task_id, TaskEvent.id > after_id).order_by(TaskEvent.id.asc()).limit(200)).all()
    return {"events": [{"event_id": item.id, "type": item.event_type, "payload": json.loads(item.payload), "created_at": iso(item.created_at)} for item in events]}


@app.post("/api/v1/tasks/{task_id}/approvals")
def submit_approval(task_id: str, request: ApprovalCreate, auth=Depends(phone_auth)):
    credential, db = auth
    task = active_task_for(db, task_id, credential.device_id)
    pending = db.get(TaskEvent, request.event_id)
    if pending is None or pending.task_id != task.id or pending.event_type not in {"approval_request", "question_request"}:
        raise HTTPException(404, "Interaction not found")
    responses = db.scalars(select(TaskEvent).where(TaskEvent.task_id == task.id, TaskEvent.event_type == "phone_response"))
    response = {"request_event_id": request.event_id, "response": request.response}
    for existing in responses:
        payload = json.loads(existing.payload)
        if payload["request_event_id"] == request.event_id:
            if payload != response:
                raise HTTPException(409, "Interaction was already answered")
            return {"status": "accepted"}
    db.add(TaskEvent(task_id=task.id, event_type="phone_response", payload=json.dumps(response, ensure_ascii=False)))
    db.commit()
    return {"status": "accepted"}


@app.get("/api/v1/device/tasks/{task_id}/responses")
async def poll_responses(task_id: str, request: Request, after_id: int = Query(default=0, ge=0), db: Session = Depends(get_db)):
    device = await signed_device(request, db)
    task = active_task_for(db, task_id, device.id)
    task.lease_expires_at = utc_now() + timedelta(seconds=TASK_LEASE_SECONDS)
    events = db.scalars(select(TaskEvent).where(TaskEvent.task_id == task.id, TaskEvent.event_type == "phone_response", TaskEvent.id > after_id).order_by(TaskEvent.id.asc()).limit(100)).all()
    db.commit()
    return {"responses": [{"event_id": item.id, **json.loads(item.payload), "created_at": iso(item.created_at)} for item in events]}


@app.post("/api/v1/files")
async def upload_file(file: UploadFile = File(...), auth=Depends(phone_auth)):
    credential, db = auth
    data = await file.read(MAX_FILE_BYTES + 1)
    item = store_file(db, credential.device_id, safe_filename(file.filename or "upload.bin"), file.content_type or "application/octet-stream", data)
    try:
        db.commit()
    except Exception:
        (STORAGE_DIR / item.storage_name).unlink(missing_ok=True)
        raise
    return file_info(item)


@app.post("/api/v1/tasks/{task_id}/files")
async def upload_output(task_id: str, request: Request, db: Session = Depends(get_db)):
    device = await signed_device(request, db)
    task = active_task_for(db, task_id, device.id)
    data = request.state.signed_body
    item = store_file(db, device.id, safe_filename(request.headers.get("X-File-Name", "output.bin")), request.headers.get("Content-Type", "application/octet-stream"), data)
    try:
        db.flush()
        db.add(TaskFile(task_id=task.id, file_id=item.id, direction="output"))
        db.commit()
    except Exception:
        (STORAGE_DIR / item.storage_name).unlink(missing_ok=True)
        raise
    return file_info(item)


@app.get("/api/v1/device/files/{file_id}")
async def download_file_for_device(file_id: str, request: Request, db: Session = Depends(get_db)):
    device = await signed_device(request, db)
    item = db.get(StoredFile, file_id)
    linked = db.scalar(select(TaskFile.id).join(Task).where(TaskFile.file_id == file_id, Task.claimed_by == device.id).limit(1))
    if item is None or item.device_id != device.id or linked is None:
        raise HTTPException(404, "File not found")
    return send_file(item)


@app.get("/api/v1/files/{file_id}")
def download_file(file_id: str, auth=Depends(phone_auth)):
    credential, db = auth
    item = db.get(StoredFile, file_id)
    if item is None or item.device_id != credential.device_id:
        raise HTTPException(404, "File not found")
    return send_file(item)


@app.get("/api/v1/tasks/{task_id}/files/{file_id}")
def download_task_file(task_id: str, file_id: str, auth=Depends(phone_auth)):
    credential, db = auth
    task = db.get(Task, task_id)
    item = db.get(StoredFile, file_id)
    linked = db.scalar(select(TaskFile).where(TaskFile.task_id == task_id, TaskFile.file_id == file_id))
    if task is None or task.session.device_id != credential.device_id or item is None or item.device_id != credential.device_id or linked is None:
        raise HTTPException(404, "File not found")
    return send_file(item)
