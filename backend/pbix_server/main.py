from __future__ import annotations

import asyncio
import base64
import io
import ipaddress
import json
import logging
import os
import re
import secrets
import time
import wave
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

import httpx
from fastapi import File, UploadFile, Depends, FastAPI, Header, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .ami import AMIClient, AMIError
from .asterisk import AsteriskConfig, ConfigError, EXTENSION_RE
from .cdr_csv import CDRCSVError, sync_cdr_csv
from .config import Settings
from .db import Database, utc_now
from .demo import DEMO_CHANNELS, DEMO_DONGLE_STATUS, demo_backup_list, seed_demo_database
from .security import Security, SecurityConfigurationError, hash_api_key, new_api_key, new_sip_password

settings = Settings.from_env()
database = Database(settings.db_path)
security = Security(settings.session_secret, settings.secret_key, settings.admin_username, settings.admin_password)
ami = AMIClient(settings.ami_host, settings.ami_port, settings.ami_username, settings.ami_password)
asterisk = AsteriskConfig(settings, database, security, ami)
login_attempts: dict[str, list[float]] = {}
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI):
    database.initialize()
    if settings.demo_mode:
        seed_demo_database(database)
    recover_interrupted_sms_campaigns()
    worker = asyncio.create_task(sms_campaign_worker())
    try:
        yield
    finally:
        worker.cancel()
        try:
            await worker
        except asyncio.CancelledError:
            pass


app = FastAPI(title="PBIX Server", version="0.1.0", lifespan=lifespan)


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)


class NetworkBody(BaseModel):
    mode: Literal["static", "ddns"]
    public_ip: str = ""
    local_subnets: list[str] = Field(default_factory=list)
    ddns_hostname: str = ""
    transport_name: str = "pbix-transport-udp"
    apply: bool = False


class ExtensionBody(BaseModel):
    number: str = Field(pattern=r"^[0-9]{2,8}$")
    display_name: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9 _.-]+$")
    password: str | None = Field(default=None, min_length=16, max_length=128)
    codecs: list[Literal["ulaw", "alaw", "opus"]] = Field(default_factory=lambda: ["ulaw", "alaw"], min_length=1)
    max_contacts: int = Field(default=1, ge=1, le=10)
    qualify_frequency: int = Field(default=60, ge=0, le=3600)
    allow_outbound: bool = False
    department_id: int | None = None
    priority: int = Field(default=1, ge=1, le=1000)
    available: bool = True


class DepartmentBody(BaseModel):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9 _.-]+$")


class DepartmentAssignmentBody(BaseModel):
    department_id: int | None


class RoutingBody(BaseModel):
    mode: Literal["sequential", "simultaneous"] = "sequential"
    steps: list[dict] = Field(default_factory=list, max_length=30)
    fallback: Literal["hangup", "busy", "voicemail"] = "hangup"
    business_hours: dict | None = None
    after_hours_steps: list[dict] = Field(default_factory=list, max_length=30)
    after_hours_fallback: Literal["hangup", "busy", "voicemail"] = "hangup"
    ivr_enabled: bool = False
    ivr_prompt: str = Field(default="pbix/ivr-menu", min_length=1, max_length=128)
    ivr_invalid_prompt: str = Field(default="pbix/wrong-button", min_length=1, max_length=128)
    ivr_digits: dict[str, dict] = Field(default_factory=dict)
    apply: bool = False


class SMSBody(BaseModel):
    to: str = Field(pattern=r"^\+?[0-9]{7,16}$")
    message: str = Field(min_length=1, max_length=1600)
    source: str = Field(default="dashboard", max_length=64)

class BroadcastPreviewBody(BaseModel):
    sms_numbers: list[str] = Field(default_factory=list)
    sms_message: str = Field(default="", max_length=1600)
    voice_extensions: list[str] = Field(default_factory=list)
    voice_numbers: list[str] = Field(default_factory=list)
    voice_script: str = Field(default="", max_length=2000)


class BroadcastSMSBody(BaseModel):
    model_config = {"extra": "forbid"}

    sms_numbers: list[str] = Field(min_length=1)
    sms_message: str = Field(min_length=1, max_length=1600)


class ApiKeyBody(BaseModel):
    label: str = Field(min_length=1, max_length=80)


class WebhookBody(BaseModel):
    url: str = Field(default="", max_length=2048)


def require_admin(request: Request) -> None:
    if not security.verify_session(request.cookies.get("pbix_session")):
        raise HTTPException(status_code=401, detail="Authentication required")


def require_hook(x_hook_token: str | None = Header(default=None)) -> None:
    if not settings.hook_token or not x_hook_token or not secrets.compare_digest(x_hook_token, settings.hook_token):
        raise HTTPException(status_code=401, detail="Invalid hook token")


def require_config_writes() -> None:
    if settings.demo_mode:
        raise HTTPException(status_code=409, detail="Applying Asterisk configuration is disabled in demo mode")
    if not settings.config_write_enabled:
        raise HTTPException(status_code=409, detail="Asterisk config writes are disabled")


def _directory_writable_or_creatable(path: Path) -> bool:
    candidate = path
    while not candidate.exists():
        parent = candidate.parent
        if parent == candidate:
            return False
        candidate = parent
    return candidate.is_dir() and os.access(candidate, os.W_OK)


def endpoint_creation_enabled() -> bool:
    config_dir = settings.asterisk_dir
    pjsip_config = config_dir / "pjsip.conf"
    return (
        not settings.demo_mode
        and settings.endpoint_create_enabled
        and pjsip_config.is_file()
        and os.access(pjsip_config, os.R_OK)
        and os.access(config_dir, os.W_OK)
        and _directory_writable_or_creatable(settings.backup_dir)
    )


def require_endpoint_creation() -> None:
    if settings.demo_mode:
        raise HTTPException(status_code=409, detail="Creating Asterisk endpoints is disabled in demo mode")
    if not settings.endpoint_create_enabled:
        raise HTTPException(status_code=409, detail="SIP endpoint creation is disabled")
    pjsip_config = settings.asterisk_dir / "pjsip.conf"
    if not pjsip_config.is_file():
        raise HTTPException(status_code=503, detail="pjsip.conf was not found on the backend host; run the backend on the Asterisk PBX")
    if not os.access(pjsip_config, os.R_OK):
        raise HTTPException(status_code=503, detail="The backend service cannot read pjsip.conf")
    if not os.access(settings.asterisk_dir, os.W_OK):
        raise HTTPException(status_code=503, detail="The backend service cannot write to the Asterisk config directory")
    if not _directory_writable_or_creatable(settings.backup_dir):
        raise HTTPException(status_code=503, detail="The backend service cannot create or write the Asterisk backup directory")


def numeric_pjsip_endpoints(output: str) -> set[str]:
    return {
        match.group(1)
        for line in output.splitlines()
        if (match := re.search(r"^\s*Endpoint:\s*([0-9]{2,8})(?:/|\s|$)", line))
        and EXTENSION_RE.fullmatch(match.group(1))
    }


def require_live_actions() -> None:
    if settings.demo_mode:
        return
    if not settings.live_actions_enabled:
        raise HTTPException(status_code=409, detail="Live PBX actions are disabled in read-only mode")


def require_sms_sending() -> None:
    if settings.demo_mode:
        return
    if not settings.sms_send_enabled:
        raise HTTPException(status_code=409, detail="Outbound SMS sending is disabled; set PBIX_SMS_SEND_ENABLED=1 to enable it")


def api_key_auth(authorization: str | None) -> None:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="A valid API key is required")
    key_hash = hash_api_key(authorization[7:].strip())
    if not database.row("SELECT id FROM api_keys WHERE key_hash=? AND revoked_at IS NULL", (key_hash,)):
        raise HTTPException(status_code=401, detail="Invalid or revoked API key")


def handle_backend_error(exc: Exception) -> HTTPException:
    if isinstance(exc, (ConfigError, SecurityConfigurationError)):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, AMIError):
        return HTTPException(status_code=503, detail=str(exc))
    if isinstance(exc, HTTPException):
        return exc
    return HTTPException(status_code=500, detail="The requested PBX operation failed")


def sync_cdr_csv_if_live() -> None:
    if settings.demo_mode:
        return
    try:
        sync_cdr_csv(database, settings.cdr_csv_path, settings.cdr_csv_timezone)
    except CDRCSVError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.get("/api/health")
def health() -> dict:
    return {
        "status": "ok",
        "demo_mode": settings.demo_mode,
        "config_writes_enabled": settings.config_write_enabled and not settings.demo_mode,
        "endpoint_creation_enabled": endpoint_creation_enabled(),
        "live_actions_enabled": settings.live_actions_enabled and not settings.demo_mode,
        "sms_send_enabled": settings.sms_send_enabled and not settings.demo_mode,
    }


@app.post("/api/login")
def login(body: LoginBody, request: Request, response: Response) -> dict:
    now = time.time()
    client = request.client.host if request.client else "unknown"
    attempts = [stamp for stamp in login_attempts.get(client, []) if now - stamp < 900]
    if len(attempts) >= 10:
        raise HTTPException(status_code=429, detail="Too many login attempts")
    if not settings.admin_password or not settings.session_secret:
        raise HTTPException(status_code=503, detail="Configure PBIX_ADMIN_PASSWORD and PBIX_SESSION_SECRET before logging in")
    if not security.verify_admin(body.username, body.password):
        attempts.append(now)
        login_attempts[client] = attempts
        raise HTTPException(status_code=401, detail="Invalid username or password")
    login_attempts.pop(client, None)
    response.set_cookie(
        "pbix_session", security.issue_session(body.username), httponly=True,
        secure=settings.session_cookie_secure, samesite="strict", max_age=8 * 60 * 60, path="/",
    )
    return {"authenticated": True, "username": body.username}


@app.post("/api/logout")
def logout(response: Response) -> dict:
    response.delete_cookie("pbix_session", path="/", httponly=True, samesite="strict")
    return {"authenticated": False}


@app.get("/api/session")
def session(request: Request) -> dict:
    return {
        "authenticated": security.verify_session(request.cookies.get("pbix_session")),
        "demo_mode": settings.demo_mode,
        "live_actions_enabled": settings.live_actions_enabled and not settings.demo_mode,
        "sms_send_enabled": settings.sms_send_enabled and not settings.demo_mode,
        "config_writes_enabled": settings.config_write_enabled and not settings.demo_mode,
        "endpoint_creation_enabled": endpoint_creation_enabled(),
    }


@app.get("/api/overview")
async def overview(_: None = Depends(require_admin)) -> dict:
    if settings.demo_mode:
        return {
            "mode": "demo",
            "ami_connected": False,
            "active_channels": len(DEMO_CHANNELS),
            "channels": DEMO_CHANNELS,
            "dongle": DEMO_DONGLE_STATUS,
            "extensions": database.row("SELECT COUNT(*) AS count FROM extensions")["count"],
            "messages": database.row("SELECT COUNT(*) AS count FROM messages WHERE status='open'")["count"],
        }
    try:
        channels = await ami.command("core show channels concise")
        dongle = await ami.command("dongle show devices")
        return {
            "active_channels": sum(bool(line.strip()) for line in channels.splitlines()),
            "channels": channels.splitlines()[:100],
            "dongle": dongle,
            "extensions": database.row("SELECT COUNT(*) AS count FROM extensions")["count"],
            "messages": database.row("SELECT COUNT(*) AS count FROM messages WHERE status='open'")["count"],
        }
    except Exception as exc:
        raise handle_backend_error(exc) from exc


@app.get("/api/network")
def get_network(_: None = Depends(require_admin)) -> dict:
    return database.setting("network")


@app.post("/api/network/detect")
async def detect_ip(_: None = Depends(require_admin)) -> dict:
    if settings.demo_mode:
        public_ip = "203.0.113.10"
        with database.connect() as db:
            db.execute("INSERT INTO public_ip_history(public_ip, created_at) VALUES(?, ?)", (public_ip, utc_now()))
        return {"public_ip": public_ip, "simulated": True}
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            result = await client.get("https://api.ipify.org")
            result.raise_for_status()
            public_ip = str(ipaddress.ip_address(result.text.strip()))
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail=f"Public IP detection failed: {exc}") from exc
    with database.connect() as db:
        db.execute("INSERT INTO public_ip_history(public_ip, created_at) VALUES(?, ?)", (public_ip, utc_now()))
    return {"public_ip": public_ip}


@app.get("/api/network/history")
def network_history(_: None = Depends(require_admin)) -> list[dict]:
    return database.rows("SELECT id, public_ip, created_at FROM public_ip_history ORDER BY id DESC LIMIT 50")


@app.put("/api/network")
async def save_network(body: NetworkBody, _: None = Depends(require_admin)) -> dict:
    if body.apply:
        require_config_writes()
    value = body.model_dump(exclude={"apply"})
    try:
        if body.mode == "static" and body.apply:
            await asterisk.apply_transport(body.public_ip, body.local_subnets, body.transport_name)
        elif body.mode == "ddns" and body.apply:
            await asterisk.apply_ddns(body.ddns_hostname, True)
        database.save_setting("network", value)
    except Exception as exc:
        raise handle_backend_error(exc) from exc
    return {"saved": True, "applied": body.apply, **value}


@app.get("/api/network/checklist")
def network_checklist(_: None = Depends(require_admin)) -> dict:
    return {
        "ports": [
            {"protocol": "UDP", "port": "5060", "purpose": "SIP signaling"},
            {"protocol": "UDP", "port": "10000-20000", "purpose": "RTP media"},
        ],
        "ufw": "ufw allow 5060/udp && ufw allow 10000:20000/udp",
        "mikrotik": "/ip firewall filter add chain=input protocol=udp dst-port=5060,10000-20000 action=accept",
        "note": "Restrict SIP sources to trusted IP ranges where possible; confirm the configured RTP range on this PBX.",
    }


@app.get("/api/webhook")
def get_webhook(_: None = Depends(require_admin)) -> dict:
    return {"url": settings.webhook_url or database.setting("webhook").get("url", ""), "token_configured": bool(settings.webhook_token)}


@app.put("/api/webhook")
def put_webhook(body: WebhookBody, _: None = Depends(require_admin)) -> dict:
    url = body.url.strip()
    if url:
        try:
            parsed = httpx.URL(url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Invalid webhook URL") from exc
        if parsed.scheme not in {"https", "http"} or not parsed.host or parsed.username or parsed.password or parsed.fragment:
            raise HTTPException(status_code=400, detail="Webhook URL must be an HTTP(S) URL without embedded credentials or fragments")
    database.save_setting("webhook", {"url": url})
    return {"saved": True, "url": url, "token_configured": bool(settings.webhook_token)}


@app.get("/api/extensions")
async def list_extensions(_: None = Depends(require_admin)) -> list[dict]:
    rows = database.rows(
        """SELECT e.number, e.display_name, e.codecs, e.max_contacts, e.qualify_frequency,
                  e.allow_outbound, e.department_id, d.name AS department, e.priority, e.available, e.managed
           FROM extensions e LEFT JOIN departments d ON d.id=e.department_id ORDER BY e.number"""
    )
    endpoint_numbers: set[str] = set()
    contacts = ""
    if not settings.demo_mode:
        try:
            endpoints = await ami.command("pjsip show endpoints")
            contacts = await ami.command("pjsip show contacts")
        except AMIError as exc:
            raise handle_backend_error(exc) from exc
        endpoint_numbers = numeric_pjsip_endpoints(endpoints)

    existing_numbers = {row["number"] for row in rows}
    for row in rows:
        row["discovered"] = row["number"] in endpoint_numbers
    for number in endpoint_numbers - existing_numbers:
        rows.append({
            "number": number,
            "display_name": f"PJSIP endpoint {number}",
            "codecs": '["ulaw","alaw"]',
            "max_contacts": 1,
            "qualify_frequency": 60,
            "allow_outbound": 0,
            "department_id": None,
            "department": None,
            "priority": 1,
            "available": 1,
            "managed": 0,
            "discovered": True,
        })

    for row in rows:
        matches = [
            line.strip()
            for line in contacts.splitlines()
            if re.match(rf"^\s*Contact:\s*{re.escape(row['number'])}/", line) and "Avail" in line
        ]
        row["registration"] = (
            "Avail" if row["number"] in {"101", "103", "104"} else "Unavail"
        ) if settings.demo_mode else ("Avail" if matches else "Unavail")
        row["contact"] = matches[0] if matches else None
        if settings.demo_mode and row["registration"] == "Avail":
            row["contact"] = f"sip:{row['number']}@192.0.2.10:5060"
    return sorted(rows, key=lambda row: row["number"])


@app.post("/api/extensions")
async def create_extension(body: ExtensionBody, _: None = Depends(require_admin)) -> dict:
    if settings.demo_mode:
        with database.connect() as db:
            db.execute(
                """INSERT INTO extensions(number, display_name, codecs, max_contacts, qualify_frequency,
                   allow_outbound, department_id, priority, available, managed, created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,0,?)""",
                (body.number, body.display_name, json.dumps(body.codecs), body.max_contacts,
                 body.qualify_frequency, int(body.allow_outbound), body.department_id, body.priority,
                 int(body.available), utc_now()),
            )
        return {"extension": body.number, "simulated": True, "message": "Demo database entry created; no SIP account or PBX config was changed."}
    require_endpoint_creation()
    if "\r" in body.display_name or "\n" in body.display_name:
        raise HTTPException(status_code=400, detail="Display name must be a single line")
    password = body.password or new_sip_password()
    try:
        encrypted = security.encrypt_secret(password)
        with database.connect() as db:
            db.execute(
                """INSERT INTO extensions(number, display_name, secret_enc, codecs, max_contacts, qualify_frequency,
                   allow_outbound, department_id, priority, available, managed, created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,1,?)""",
                (body.number, body.display_name, encrypted, json.dumps(body.codecs), body.max_contacts,
                 body.qualify_frequency, int(body.allow_outbound), body.department_id, body.priority,
                 int(body.available), utc_now()),
            )
        config_path = await asterisk.sync_endpoints(endpoint_create=True)
    except Exception as exc:
        raise handle_backend_error(exc) from exc
    return {"extension": body.number, "password": password, "config": config_path}


@app.put("/api/extensions/{number}")
async def update_extension(number: str, body: ExtensionBody, _: None = Depends(require_admin)) -> dict:
    if settings.demo_mode:
        if not EXTENSION_RE.fullmatch(number) or body.number != number:
            raise HTTPException(status_code=400, detail="Path and body extension numbers must match")
        with database.connect() as db:
            cursor = db.execute(
                """UPDATE extensions SET display_name=?, codecs=?, max_contacts=?, qualify_frequency=?,
                   allow_outbound=?, department_id=?, priority=?, available=? WHERE number=?""",
                (body.display_name, json.dumps(body.codecs), body.max_contacts, body.qualify_frequency,
                 int(body.allow_outbound), body.department_id, body.priority, int(body.available), number),
            )
            if not cursor.rowcount:
                raise HTTPException(status_code=404, detail="Demo extension not found")
        return {"updated": number, "simulated": True, "message": "Demo database updated; no PBX config was changed."}
    require_config_writes()
    if not EXTENSION_RE.fullmatch(number) or body.number != number:
        raise HTTPException(status_code=400, detail="Path and body extension numbers must match")
    if "\r" in body.display_name or "\n" in body.display_name:
        raise HTTPException(status_code=400, detail="Display name must be a single line")
    try:
        existing = database.row("SELECT secret_enc, managed FROM extensions WHERE number=?", (number,))
        if not existing:
            raise HTTPException(status_code=404, detail="Extension not found")
        if not existing["managed"]:
            raise HTTPException(status_code=409, detail="Imported extension is protected; reconcile it before editing")
        encrypted = security.encrypt_secret(body.password) if body.password else existing["secret_enc"]
        if not encrypted and body.password is None:
            raise HTTPException(status_code=409, detail="Set a SIP password before managing this imported extension")
        with database.connect() as db:
            db.execute(
                """UPDATE extensions SET display_name=?, secret_enc=?, codecs=?, max_contacts=?,
                   qualify_frequency=?, allow_outbound=?, department_id=?, priority=?, available=?, managed=1
                   WHERE number=?""",
                (body.display_name, encrypted, json.dumps(body.codecs), body.max_contacts, body.qualify_frequency,
                 int(body.allow_outbound), body.department_id, body.priority, int(body.available), number),
            )
        config_path = await asterisk.sync_endpoints()
    except Exception as exc:
        raise handle_backend_error(exc) from exc
    return {"updated": number, "config": config_path}


@app.delete("/api/extensions/{number}")
async def delete_extension(number: str, _: None = Depends(require_admin)) -> dict:
    if settings.demo_mode:
        if not EXTENSION_RE.fullmatch(number):
            raise HTTPException(status_code=400, detail="Invalid extension number")
        with database.connect() as db:
            cursor = db.execute("DELETE FROM extensions WHERE number=?", (number,))
            if not cursor.rowcount:
                raise HTTPException(status_code=404, detail="Demo extension not found")
        return {"deleted": number, "simulated": True, "message": "Demo database entry deleted; no PBX config was changed."}
    if not EXTENSION_RE.fullmatch(number):
        raise HTTPException(status_code=400, detail="Invalid extension number")
    with database.connect() as db:
        row = db.execute("SELECT managed FROM extensions WHERE number=?", (number,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Extension not found")
        if not row["managed"]:
            db.execute("DELETE FROM extensions WHERE number=?", (number,))
            return {
                "deleted": number,
                "local_only": True,
                "message": f"Imported extension {number} removed from the dashboard only; Asterisk configuration was not changed.",
            }
        require_config_writes()
        db.execute("DELETE FROM extensions WHERE number=?", (number,))
    try:
        path = await asterisk.sync_endpoints()
    except Exception as exc:
        raise handle_backend_error(exc) from exc
    return {"deleted": number, "config": path}


@app.post("/api/extensions/{number}/unregister")
async def unregister_extension(number: str, _: None = Depends(require_admin)) -> dict:
    if not EXTENSION_RE.fullmatch(number):
        raise HTTPException(status_code=400, detail="Invalid extension number")
    if settings.demo_mode:
        return {"result": f"DEMO ONLY: unregister for {number} was simulated; no Asterisk command was sent.", "simulated": True}
    require_live_actions()
    try:
        return {"result": await ami.command(f"pjsip send unregister {number}")}
    except Exception as exc:
        raise handle_backend_error(exc) from exc


@app.get("/api/departments")
def departments(_: None = Depends(require_admin)) -> list[dict]:
    return database.rows("SELECT id, name FROM departments ORDER BY name")


@app.post("/api/departments")
def create_department(body: DepartmentBody, _: None = Depends(require_admin)) -> dict:
    try:
        with database.connect() as db:
            cursor = db.execute("INSERT INTO departments(name, created_at) VALUES(?,?)", (body.name, utc_now()))
            return {"id": cursor.lastrowid, "name": body.name}
    except Exception as exc:
        raise HTTPException(status_code=409, detail="Department name already exists") from exc


@app.put("/api/departments/{department_id}")
def update_department(department_id: int, body: DepartmentBody, _: None = Depends(require_admin)) -> dict:
    with database.connect() as db:
        cursor = db.execute("UPDATE departments SET name=? WHERE id=?", (body.name, department_id))
        if not cursor.rowcount:
            raise HTTPException(status_code=404, detail="Department not found")
    return {"id": department_id, "name": body.name}


@app.delete("/api/departments/{department_id}")
def delete_department(department_id: int, _: None = Depends(require_admin)) -> dict:
    with database.connect() as db:
        cursor = db.execute("DELETE FROM departments WHERE id=?", (department_id,))
        if not cursor.rowcount:
            raise HTTPException(status_code=404, detail="Department not found")
    return {"deleted": department_id}


@app.put("/api/extensions/{number}/department")
async def assign_extension_department(
    number: str,
    body: DepartmentAssignmentBody,
    _: None = Depends(require_admin),
) -> dict:
    if not EXTENSION_RE.fullmatch(number):
        raise HTTPException(status_code=400, detail="Invalid extension number")
    if body.department_id is not None and not database.row(
        "SELECT id FROM departments WHERE id=?", (body.department_id,)
    ):
        raise HTTPException(status_code=404, detail="Department not found")

    existing = database.row("SELECT number FROM extensions WHERE number=?", (number,))
    if not existing:
        if body.department_id is None or settings.demo_mode:
            raise HTTPException(status_code=404, detail="Extension not found")
        try:
            endpoints = await ami.command("pjsip show endpoints")
        except AMIError as exc:
            raise handle_backend_error(exc) from exc
        if number not in numeric_pjsip_endpoints(endpoints):
            raise HTTPException(status_code=404, detail="Extension not found on Asterisk")

    with database.connect() as db:
        if body.department_id is not None:
            department = db.execute(
                "SELECT id FROM departments WHERE id=?", (body.department_id,)
            ).fetchone()
            if not department:
                raise HTTPException(status_code=404, detail="Department not found")
        db.execute(
            """INSERT INTO extensions(number, display_name, department_id, created_at)
               VALUES(?,?,?,?)
               ON CONFLICT(number) DO UPDATE SET department_id=excluded.department_id""",
            (number, f"PJSIP endpoint {number}", body.department_id, utc_now()),
        )
    return {
        "extension": number,
        "department_id": body.department_id,
        "local_only": True,
        "simulated": settings.demo_mode,
    }


@app.get("/api/routing")
def get_routing(_: None = Depends(require_admin)) -> dict:
    return database.setting("routing")


@app.put("/api/routing")
async def put_routing(body: RoutingBody, _: None = Depends(require_admin)) -> dict:
    if body.apply:
        require_config_writes()
    value = body.model_dump(exclude={"apply", "business_hours"})
    if body.business_hours is not None:
        value["business_hours"] = body.business_hours
        database.save_setting("business_hours", body.business_hours)
    try:
        if body.apply:
            await asterisk.sync_routes(value)
        database.save_setting("routing", value)
    except Exception as exc:
        raise handle_backend_error(exc) from exc
    return {"saved": True, "applied": body.apply, **value}


@app.get("/api/dongle")
async def dongle_status(_: None = Depends(require_admin)) -> dict:
    if settings.demo_mode:
        return {"status": DEMO_DONGLE_STATUS, "simulated": True}
    try:
        return {"status": await ami.command("dongle show devices")}
    except Exception as exc:
        raise handle_backend_error(exc) from exc


class DongleAction(BaseModel):
    action: Literal["reset", "ussd", "rxgain", "txgain"]
    value: str = ""
    confirmed: bool = False


@app.post("/api/dongle/action")
async def dongle_action(body: DongleAction, _: None = Depends(require_admin)) -> dict:
    try:
        if body.action == "reset":
            if not body.confirmed:
                raise HTTPException(status_code=400, detail="Confirm the dongle reset")
            command = "dongle reset dongle0"
        elif body.action == "ussd":
            if not re.fullmatch(r"\*[0-9*#]{1,30}#", body.value):
                raise HTTPException(status_code=400, detail="USSD must use digits, * and # only, and end with #")
            command = f"dongle ussd dongle0 {body.value}"
        elif body.action in {"rxgain", "txgain"}:
            try:
                gain = float(body.value)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Gain must be a number from -10 to 10") from exc
            if not -10 <= gain <= 10:
                raise HTTPException(status_code=400, detail="Gain must be between -10 and 10")
            command = f"dongle set {body.action} dongle0 {gain:g}"
        else:
            raise HTTPException(status_code=400, detail="Unsupported dongle action")
        if settings.demo_mode:
            return {"result": f"DEMO ONLY: {body.action} was simulated; no command was sent to Asterisk.", "simulated": True}
        require_live_actions()
        return {"result": await ami.command(command)}
    except (AMIError, ConfigError) as exc:
        raise handle_backend_error(exc) from exc


def insert_message(direction: str, number: str, message: str, source: str, thread_id: str | None = None) -> dict:
    thread = thread_id or number
    with database.connect() as db:
        cursor = db.execute(
            """INSERT INTO messages(thread_id, direction, phone_number, message, source, created_at)
               VALUES(?,?,?,?,?,?)""",
            (thread, direction, number, message, source, utc_now()),
        )
        return {"id": cursor.lastrowid, "thread_id": thread, "direction": direction,
                "phone_number": number, "message": message, "source": source}


async def send_sms(number: str, message: str) -> str:
    if any(char in message for char in '\r\n"\\'):
        raise HTTPException(status_code=400, detail="Message must not contain newlines, quotes, or backslashes")
    if settings.demo_mode:
        return "DEMO ONLY: SMS was simulated; it was not sent to the PBX or carrier."
    require_sms_sending()
    result = await ami.command(f'dongle sms dongle0 {number.lstrip("+")} "{message}"')
    normalized_result = result.casefold()
    if "sms queued for send" not in normalized_result:
        raise AMIError(result.strip() or "Asterisk did not confirm that dongle0 queued the SMS")
    return result


def update_sms_campaign_status(db, campaign_id: int) -> str:
    counts = {
        row["status"]: row["count"]
        for row in db.execute(
            "SELECT status, COUNT(*) AS count FROM sms_campaign_recipients WHERE campaign_id=? GROUP BY status",
            (campaign_id,),
        ).fetchall()
    }
    pending = counts.get("pending", 0)
    sending = counts.get("sending", 0)
    submitted = counts.get("submitted", 0)
    failed = counts.get("failed", 0)
    cancelled = counts.get("cancelled", 0)

    if pending or sending:
        status = "sending" if sending or submitted or failed else "queued"
        finished_at = None
    elif cancelled and not submitted and not failed:
        status = "cancelled"
        finished_at = utc_now()
    elif failed:
        status = "partial" if submitted or cancelled else "failed"
        finished_at = utc_now()
    elif cancelled:
        status = "partial" if submitted else "cancelled"
        finished_at = utc_now()
    else:
        status = "completed"
        finished_at = utc_now()

    db.execute(
        "UPDATE sms_campaigns SET status=?, finished_at=? WHERE id=?",
        (status, finished_at, campaign_id),
    )
    return status


def recover_interrupted_sms_campaigns() -> None:
    with database.connect() as db:
        campaign_ids = [
            row["campaign_id"]
            for row in db.execute(
                "SELECT DISTINCT campaign_id FROM sms_campaign_recipients WHERE status='sending'"
            ).fetchall()
        ]
        if not campaign_ids:
            return
        db.execute(
            """UPDATE sms_campaign_recipients
               SET status='failed',
                   error='PBIX Server restarted while this SMS was in progress; delivery status is unknown. Verify before retrying.',
                   finished_at=?
               WHERE status='sending'""",
            (utc_now(),),
        )
        for campaign_id in campaign_ids:
            update_sms_campaign_status(db, campaign_id)


def claim_sms_campaign_recipient() -> dict | None:
    with database.connect() as db:
        row = db.execute(
            """SELECT r.id AS recipient_id, r.campaign_id, r.number, c.message
               FROM sms_campaign_recipients r
               JOIN sms_campaigns c ON c.id=r.campaign_id
               WHERE r.status='pending' AND c.status IN ('queued','sending')
               ORDER BY c.id, r.id LIMIT 1"""
        ).fetchone()
        if not row:
            return None
        cursor = db.execute(
            "UPDATE sms_campaign_recipients SET status='sending' WHERE id=? AND status='pending'",
            (row["recipient_id"],),
        )
        if not cursor.rowcount:
            return None
        db.execute(
            """UPDATE sms_campaigns
               SET status='sending', started_at=COALESCE(started_at, ?)
               WHERE id=?""",
            (utc_now(), row["campaign_id"]),
        )
        return dict(row)


def finish_sms_campaign_recipient(
    recipient_id: int,
    campaign_id: int,
    status: str,
    error: str | None = None,
    response: str | None = None,
) -> None:
    with database.connect() as db:
        cursor = db.execute(
            """UPDATE sms_campaign_recipients
               SET status=?, error=?, response=?, finished_at=?
               WHERE id=? AND status='sending'""",
            (status, error, response, utc_now(), recipient_id),
        )
        if cursor.rowcount:
            update_sms_campaign_status(db, campaign_id)


async def process_next_sms_campaign_recipient() -> bool:
    recipient = claim_sms_campaign_recipient()
    if recipient is None:
        return False
    try:
        response = await send_sms(recipient["number"], recipient["message"])
    except Exception as exc:
        error = handle_backend_error(exc)
        finish_sms_campaign_recipient(
            recipient["recipient_id"],
            recipient["campaign_id"],
            "failed",
            error=str(error.detail),
        )
        return True

    try:
        insert_message("outbound", recipient["number"], recipient["message"], "dashboard")
    except Exception:
        logger.exception("Could not save an SMS campaign message to the dashboard history")
    finish_sms_campaign_recipient(
        recipient["recipient_id"],
        recipient["campaign_id"],
        "submitted",
        response=response.strip(),
    )
    return True


async def sms_campaign_worker() -> None:
    while True:
        if not settings.demo_mode and settings.sms_send_enabled:
            try:
                if await process_next_sms_campaign_recipient():
                    continue
            except Exception:
                logger.exception("SMS campaign worker failed while processing a recipient")
        await asyncio.sleep(1)


def sms_campaign_message(campaign: dict, counts: dict[str, int]) -> str:
    submitted = counts.get("submitted", 0)
    failed = counts.get("failed", 0)
    pending = counts.get("pending", 0) + counts.get("sending", 0)
    cancelled = counts.get("cancelled", 0)
    if campaign["simulated"]:
        return f"Demo only: {submitted} recipient(s) simulated; no SMS was sent."
    if campaign["status"] == "queued":
        return f"Campaign queued: {campaign['total']} SMS recipient(s) are waiting."
    if campaign["status"] == "sending":
        return f"Campaign in progress: {submitted} of {campaign['total']} queued by Asterisk; {pending} remaining."
    if campaign["status"] == "completed":
        return f"Campaign complete: Asterisk queued {submitted} SMS; carrier delivery is not confirmed."
    if campaign["status"] == "partial":
        return f"Campaign finished: {submitted} queued, {failed} failed, {cancelled} cancelled."
    if campaign["status"] == "failed":
        return f"Campaign finished: all {failed} SMS attempts failed."
    return f"Campaign cancelled: {submitted} queued, {cancelled} not sent."


def sms_campaign_detail(campaign_id: int) -> dict:
    campaign = database.row("SELECT * FROM sms_campaigns WHERE id=?", (campaign_id,))
    if not campaign:
        raise HTTPException(status_code=404, detail="SMS campaign not found")
    counts = {
        row["status"]: row["count"]
        for row in database.rows(
            "SELECT status, COUNT(*) AS count FROM sms_campaign_recipients WHERE campaign_id=? GROUP BY status",
            (campaign_id,),
        )
    }
    terminal = campaign["status"] in {"completed", "partial", "failed", "cancelled"}
    results = database.rows(
        """SELECT number, status, error, response
           FROM sms_campaign_recipients WHERE campaign_id=? ORDER BY id""",
        (campaign_id,),
    ) if terminal else []
    return {
        "id": campaign["id"],
        "status": campaign["status"],
        "total": campaign["total"],
        "submitted": counts.get("submitted", 0),
        "failed": counts.get("failed", 0),
        "pending": counts.get("pending", 0) + counts.get("sending", 0),
        "cancelled": counts.get("cancelled", 0),
        "simulated": bool(campaign["simulated"]),
        "created_at": campaign["created_at"],
        "message": sms_campaign_message(campaign, counts),
        "results": results,
    }


@app.post("/api/hooks/incoming-sms")
async def incoming_sms(request: Request, _: None = Depends(require_hook)) -> dict:
    try:
        payload = await request.json()
        encoded = payload.get("sms_base64") or payload.get("SMS_BASE64") or payload.get("sms")
        sender = str(payload.get("from") or payload.get("caller") or payload.get("callerid") or "")
        if not re.fullmatch(r"\+?[0-9]{7,16}", sender):
            raise HTTPException(status_code=400, detail="Invalid sender number")
        try:
            message = base64.b64decode(encoded, validate=True).decode("utf-8") if encoded else str(payload["message"])
        except (ValueError, UnicodeDecodeError, KeyError) as exc:
            raise HTTPException(status_code=400, detail="Invalid SMS payload") from exc
        if not message or len(message) > 1600:
            raise HTTPException(status_code=400, detail="SMS is empty or too long")
        result = insert_message("inbound", sender, message, "dongle0")
        webhook = "" if settings.demo_mode or not settings.live_actions_enabled else (settings.webhook_url or database.setting("webhook").get("url", ""))
        if webhook:
            try:
                async with httpx.AsyncClient(timeout=5) as client:
                    response = await client.post(
                        webhook,
                        json={"from": sender, "message": message, "timestamp": utc_now(), "thread_id": result["thread_id"]},
                        headers={"Authorization": f"Bearer {settings.webhook_token}"} if settings.webhook_token else {},
                    )
                    response.raise_for_status()
            except httpx.HTTPError as exc:
                return {"received": True, "id": result["id"], "webhook_error": str(exc)}
        return {"received": True, "id": result["id"]}
    except HTTPException:
        raise
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Malformed incoming SMS request") from exc


@app.get("/api/messages")
def list_messages(status: str | None = None, department_id: int | None = None, _: None = Depends(require_admin)) -> list[dict]:
    clauses, params = [], []
    if status:
        clauses.append("m.status=?")
        params.append(status)
    if department_id is not None:
        clauses.append("m.department_id=?")
        params.append(department_id)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    return database.rows(
        """SELECT m.id, m.thread_id, m.direction, m.phone_number, m.message, m.source,
                  m.department_id, d.name AS department, m.assigned_to, m.status, m.created_at
           FROM messages m LEFT JOIN departments d ON d.id=m.department_id""" + where + " ORDER BY m.id DESC LIMIT 500",
        tuple(params),
    )

@app.post("/api/broadcasts/preview")
def preview_broadcast(body: BroadcastPreviewBody, _: None = Depends(require_admin)) -> dict:
    sms_numbers = body.sms_numbers
    voice_extensions = body.voice_extensions
    voice_numbers = body.voice_numbers
    total_recipients = len(sms_numbers) + len(voice_extensions) + len(voice_numbers)
    if not total_recipients:
        raise HTTPException(status_code=400, detail="Select at least one broadcast recipient")
    if len(set(sms_numbers)) != len(sms_numbers) or len(set(voice_extensions)) != len(voice_extensions) or len(set(voice_numbers)) != len(voice_numbers):
        raise HTTPException(status_code=400, detail="Duplicate recipients are not allowed within a delivery type")
    if any(not re.fullmatch(r"\+?[0-9]{7,16}", number) for number in [*sms_numbers, *voice_numbers]):
        raise HTTPException(status_code=400, detail="Broadcast phone numbers must contain 7 to 16 digits and an optional leading +")
    if sms_numbers and (not body.sms_message.strip() or any(char in body.sms_message for char in '\r\n"\\')):
        raise HTTPException(status_code=400, detail="Enter an SMS message without newlines, quotes, or backslashes")
    if (voice_extensions or voice_numbers) and not body.voice_script.strip():
        raise HTTPException(status_code=400, detail="Enter a voice script for the selected voice recipients")
    if any(not EXTENSION_RE.fullmatch(number) for number in voice_extensions):
        raise HTTPException(status_code=400, detail="Voice recipients must be valid SIP extension numbers")
    if voice_extensions:
        placeholders = ",".join("?" for _ in voice_extensions)
        available = {
            row["number"]
            for row in database.rows(
                f"SELECT number FROM extensions WHERE available=1 AND number IN ({placeholders})",
                tuple(voice_extensions),
            )
        }
        if available != set(voice_extensions):
            raise HTTPException(status_code=400, detail="Choose only available extensions recorded by the dashboard")
    return {
        "preview_only": True,
        "delivery_enabled": False,
        "sent": False,
        "called": False,
        "recipient_count": total_recipients,
        "counts": {
            "sms": len(sms_numbers),
            "sip_voice": len(voice_extensions),
            "external_voice": len(voice_numbers),
        },
        "message": "Preview only. No SMS or calls were sent, and no AMI action was issued.",
    }


@app.post("/api/broadcasts/send")
async def send_broadcast_sms(body: BroadcastSMSBody, _: None = Depends(require_admin)) -> dict:
    require_sms_sending()
    numbers = body.sms_numbers
    if any(not re.fullmatch(r"\+?[0-9]{7,16}", number) for number in numbers):
        raise HTTPException(status_code=400, detail="Phone numbers must contain 7 to 16 digits and an optional leading +")
    if len({number.lstrip("+") for number in numbers}) != len(numbers):
        raise HTTPException(status_code=400, detail="Duplicate recipients are not allowed")
    if not body.sms_message.strip() or any(char in body.sms_message for char in '\r\n"\\'):
        raise HTTPException(status_code=400, detail="Enter an SMS message without newlines, quotes, or backslashes")

    created_at = utc_now()
    initial_status = "completed" if settings.demo_mode else "queued"
    recipient_status = "submitted" if settings.demo_mode else "pending"
    response = "DEMO ONLY: SMS was simulated; it was not sent to the PBX or carrier." if settings.demo_mode else None
    with database.connect() as db:
        cursor = db.execute(
            """INSERT INTO sms_campaigns(message, status, total, simulated, created_at, started_at, finished_at)
               VALUES(?,?,?,?,?,?,?)""",
            (
                body.sms_message,
                initial_status,
                len(numbers),
                int(settings.demo_mode),
                created_at,
                created_at if settings.demo_mode else None,
                created_at if settings.demo_mode else None,
            ),
        )
        campaign_id = cursor.lastrowid
        for number in numbers:
            db.execute(
                """INSERT INTO sms_campaign_recipients
                   (campaign_id, number, status, response, created_at, finished_at)
                   VALUES(?,?,?,?,?,?)""",
                (
                    campaign_id,
                    number,
                    recipient_status,
                    response,
                    created_at,
                    created_at if settings.demo_mode else None,
                ),
            )
            if settings.demo_mode:
                db.execute(
                    """INSERT INTO messages(thread_id, direction, phone_number, message, source, created_at)
                       VALUES(?, 'outbound', ?, ?, 'dashboard', ?)""",
                    (number, number, body.sms_message, created_at),
                )
    return sms_campaign_detail(campaign_id)


@app.get("/api/broadcasts")
def list_sms_campaigns(_: None = Depends(require_admin)) -> list[dict]:
    campaigns = database.rows(
        """SELECT c.*,
                  COALESCE(SUM(CASE WHEN r.status='submitted' THEN 1 ELSE 0 END), 0) AS submitted,
                  COALESCE(SUM(CASE WHEN r.status='failed' THEN 1 ELSE 0 END), 0) AS failed,
                  COALESCE(SUM(CASE WHEN r.status IN ('pending','sending') THEN 1 ELSE 0 END), 0) AS pending,
                  COALESCE(SUM(CASE WHEN r.status='cancelled' THEN 1 ELSE 0 END), 0) AS cancelled
           FROM sms_campaigns c
           LEFT JOIN sms_campaign_recipients r ON r.campaign_id=c.id
           GROUP BY c.id ORDER BY c.id DESC"""
    )
    return [
        {
            "id": campaign["id"],
            "status": campaign["status"],
            "total": campaign["total"],
            "submitted": campaign["submitted"],
            "failed": campaign["failed"],
            "pending": campaign["pending"],
            "cancelled": campaign["cancelled"],
            "simulated": bool(campaign["simulated"]),
            "created_at": campaign["created_at"],
            "message": sms_campaign_message(campaign, campaign),
            "results": [],
        }
        for campaign in campaigns
    ]


@app.get("/api/broadcasts/{campaign_id}")
def get_sms_campaign(campaign_id: int, _: None = Depends(require_admin)) -> dict:
    return sms_campaign_detail(campaign_id)


@app.post("/api/broadcasts/{campaign_id}/cancel")
def cancel_sms_campaign(campaign_id: int, _: None = Depends(require_admin)) -> dict:
    with database.connect() as db:
        if not db.execute("SELECT id FROM sms_campaigns WHERE id=?", (campaign_id,)).fetchone():
            raise HTTPException(status_code=404, detail="SMS campaign not found")
        db.execute(
            """UPDATE sms_campaign_recipients
               SET status='cancelled', finished_at=?
               WHERE campaign_id=? AND status='pending'""",
            (utc_now(), campaign_id),
        )
        update_sms_campaign_status(db, campaign_id)
    return sms_campaign_detail(campaign_id)


@app.post("/api/messages/{thread_id}/reply")
async def reply_message(thread_id: str, body: SMSBody, _: None = Depends(require_admin)) -> dict:
    require_sms_sending()
    try:
        await send_sms(body.to, body.message)
    except Exception as exc:
        raise handle_backend_error(exc) from exc
    result = insert_message("outbound", body.to, body.message, "dashboard", thread_id)
    return {"sent": not settings.demo_mode, "simulated": settings.demo_mode, **result}


@app.post("/api/messages/send")
async def send_dashboard_sms(body: SMSBody, _: None = Depends(require_admin)) -> dict:
    require_sms_sending()
    try:
        command_result = await send_sms(body.to, body.message)
    except Exception as exc:
        raise handle_backend_error(exc) from exc
    result = insert_message("outbound", body.to, body.message, "dashboard")
    return {
        "sent": not settings.demo_mode,
        "simulated": settings.demo_mode,
        "result": command_result,
        **result,
    }


@app.put("/api/messages/{thread_id}/assignment")
def assign_thread(thread_id: str, department_id: int | None = None, assigned_to: str | None = None, _: None = Depends(require_admin)) -> dict:
    with database.connect() as db:
        cursor = db.execute("UPDATE messages SET department_id=?, assigned_to=? WHERE thread_id=?", (department_id, assigned_to, thread_id))
        if not cursor.rowcount:
            raise HTTPException(status_code=404, detail="Message thread not found")
    return {"updated": True}


@app.put("/api/messages/{thread_id}/status")
def set_thread_status(thread_id: str, status: Literal["open", "closed"], _: None = Depends(require_admin)) -> dict:
    with database.connect() as db:
        cursor = db.execute("UPDATE messages SET status=? WHERE thread_id=?", (status, thread_id))
        if not cursor.rowcount:
            raise HTTPException(status_code=404, detail="Message thread not found")
    return {"updated": True, "status": status}


@app.post("/api/v1/messages/send")
async def api_send_sms(body: SMSBody, authorization: str | None = Header(default=None)) -> dict:
    api_key_auth(authorization)
    require_sms_sending()
    try:
        await send_sms(body.to, body.message)
        result = insert_message("outbound", body.to, body.message, body.source)
        return {"sent": not settings.demo_mode, "simulated": settings.demo_mode, "id": result["id"], "thread_id": result["thread_id"]}
    except Exception as exc:
        raise handle_backend_error(exc) from exc


@app.get("/api/keys")
def list_api_keys(_: None = Depends(require_admin)) -> list[dict]:
    return database.rows("SELECT id, label, created_at, revoked_at FROM api_keys ORDER BY id DESC")


@app.post("/api/keys")
def create_api_key(body: ApiKeyBody, _: None = Depends(require_admin)) -> dict:
    token = new_api_key()
    with database.connect() as db:
        cursor = db.execute("INSERT INTO api_keys(label, key_hash, created_at) VALUES(?,?,?)", (body.label, hash_api_key(token), utc_now()))
    return {"id": cursor.lastrowid, "label": body.label, "key": token}


@app.delete("/api/keys/{key_id}")
def revoke_api_key(key_id: int, _: None = Depends(require_admin)) -> dict:
    with database.connect() as db:
        cursor = db.execute("UPDATE api_keys SET revoked_at=? WHERE id=? AND revoked_at IS NULL", (utc_now(), key_id))
        if not cursor.rowcount:
            raise HTTPException(status_code=404, detail="Active API key not found")
    return {"revoked": key_id}


@app.get("/api/cdr")
def get_cdr(q: str = "", limit: int = 100, _: None = Depends(require_admin)) -> list[dict]:
    sync_cdr_csv_if_live()
    limit = min(max(limit, 1), 500)
    like = f"%{q[:100]}%"
    return database.rows(
        """SELECT id, started_at, caller, destination, direction, duration_seconds, disposition
           FROM cdr WHERE caller LIKE ? OR destination LIKE ? ORDER BY id DESC LIMIT ?""",
        (like, like, limit),
    )


RECORDING_EXTENSIONS = {".wav", ".mp3", ".ogg"}
DEMO_RECORDING_PATH = "call-20261205-101530-880171234567-101-1764913530.1.wav"
RECORDING_FILENAME_RE = re.compile(
    r"^call-(?P<date>\d{8})-(?P<time>\d{6})-(?P<caller>[^-]+)-(?P<callee>[^-]+)-(?P<uniqueid>.+)\.(?:wav|mp3|ogg)$",
    re.IGNORECASE,
)


def _recordings_root() -> Path:
    return Path(os.environ.get("PBIX_RECORDINGS_DIR") or "/var/spool/asterisk/monitor").resolve()


def _demo_recording_audio() -> bytes:
    audio = io.BytesIO()
    with wave.open(audio, "wb") as sample:
        sample.setnchannels(1)
        sample.setsampwidth(2)
        sample.setframerate(8_000)
        sample.writeframes(bytes(16_000))
    return audio.getvalue()


def _recording_metadata(filename: str) -> dict:
    match = RECORDING_FILENAME_RE.fullmatch(filename)
    if not match:
        return {"timestamp": None, "caller": None, "callee": None}
    try:
        timestamp = datetime.strptime(
            f"{match.group('date')}-{match.group('time')}", "%Y%m%d-%H%M%S"
        ).replace(tzinfo=timezone.utc)
    except ValueError:
        return {"timestamp": None, "caller": None, "callee": None}
    return {
        "timestamp": timestamp.isoformat(),
        "caller": match.group("caller"),
        "callee": match.group("callee"),
    }


@app.get("/api/recordings")
def list_recordings(_: None = Depends(require_admin)) -> list[dict]:
    if settings.demo_mode:
        return [
            {
                "id": DEMO_RECORDING_PATH,
                "path": DEMO_RECORDING_PATH,
                "filename": DEMO_RECORDING_PATH,
                "size_bytes": 16_044,
                "modified_at": "2026-12-05T10:15:30+00:00",
                **_recording_metadata(DEMO_RECORDING_PATH),
                "simulated": True,
            },
        ]

    root_dir = _recordings_root()
    if not root_dir.is_dir():
        raise HTTPException(status_code=503, detail="Asterisk recordings directory is unavailable")

    entries: list[tuple[float, dict]] = []
    pending_directories = [(root_dir, 0)]
    visited_entries = 0
    try:
        while pending_directories and visited_entries < 20_000:
            directory, depth = pending_directories.pop()
            with os.scandir(directory) as children:
                for child in children:
                    visited_entries += 1
                    if visited_entries > 20_000:
                        break
                    if child.is_symlink():
                        continue
                    if child.is_dir(follow_symlinks=False):
                        if depth < 5:
                            pending_directories.append((Path(child.path), depth + 1))
                        continue
                    if not child.is_file(follow_symlinks=False):
                        continue
                    filename = child.name
                    if Path(filename).suffix.lower() not in RECORDING_EXTENSIONS:
                        continue
                    resolved = Path(child.path).resolve(strict=True)
                    if not resolved.is_relative_to(root_dir):
                        continue
                    stat = resolved.stat()
                    relative_path = resolved.relative_to(root_dir).as_posix()
                    recording = {
                        "id": relative_path,
                        "path": relative_path,
                        "filename": filename,
                        "size_bytes": stat.st_size,
                        "modified_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
                        **_recording_metadata(filename),
                    }
                    entries.append((stat.st_mtime, recording))
    except OSError as exc:
        raise HTTPException(status_code=503, detail="Could not read Asterisk recordings directory") from exc

    entries.sort(key=lambda item: item[0], reverse=True)
    return [recording for _, recording in entries[:200]]


@app.get("/api/recordings/stream")
def stream_recording(file: str, _: None = Depends(require_admin)) -> FileResponse:
    if not file or "\\" in file or "\x00" in file:
        raise HTTPException(status_code=400, detail="Invalid recording path")
    relative_path = Path(file)
    if relative_path.is_absolute() or ".." in relative_path.parts:
        raise HTTPException(status_code=400, detail="Invalid recording path")
    if relative_path.suffix.lower() not in RECORDING_EXTENSIONS:
        raise HTTPException(status_code=400, detail="Unsupported recording format")

    if settings.demo_mode:
        if file != DEMO_RECORDING_PATH:
            raise HTTPException(status_code=404, detail="Recording not found")
        return Response(
            content=_demo_recording_audio(),
            media_type="audio/wav",
            headers={"Content-Disposition": f'inline; filename="{DEMO_RECORDING_PATH}"'},
        )

    root_dir = _recordings_root()
    try:
        resolved = (root_dir / relative_path).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise HTTPException(status_code=404, detail="Recording not found") from exc
    if not resolved.is_relative_to(root_dir) or not resolved.is_file():
        raise HTTPException(status_code=404, detail="Recording not found")

    media_types = {".wav": "audio/wav", ".mp3": "audio/mpeg", ".ogg": "audio/ogg"}
    safe_filename = re.sub(r"[^A-Za-z0-9._-]", "_", resolved.name) or "recording"
    return FileResponse(
        resolved,
        media_type=media_types[resolved.suffix.lower()],
        headers={"Content-Disposition": f'inline; filename="{safe_filename}"'},
    )


def country_for_number(number: str) -> str:
    digits = re.sub(r"\D", "", number)
    if digits.startswith("880"):
        return "Bangladesh"
    if digits.startswith("44"):
        return "United Kingdom"
    if digits.startswith("1"):
        return "North America"
    if digits.startswith("91"):
        return "India"
    if digits.startswith("61"):
        return "Australia"
    if digits.startswith("49"):
        return "Germany"
    return "Unknown"


@app.get("/api/cdr/analytics")
def cdr_analytics(days: int = 30, _: None = Depends(require_admin)) -> dict:
    sync_cdr_csv_if_live()
    days = min(max(days, 1), 90)
    today = datetime.now(timezone.utc).date()
    start_date = today - timedelta(days=days - 1)
    end_date = today + timedelta(days=1)
    rows = database.rows(
        """SELECT started_at, caller, destination, direction, duration_seconds, disposition
           FROM cdr WHERE started_at >= ? AND started_at < ? ORDER BY id""",
        (datetime.combine(start_date, datetime.min.time(), timezone.utc).isoformat(),
         datetime.combine(end_date, datetime.min.time(), timezone.utc).isoformat()),
    )
    dates = [start_date + timedelta(days=offset) for offset in range(days)]
    daily_counts = {day.isoformat(): {"calls": 0, "answered": 0} for day in dates}
    hourly_counts = [{"hour": hour, "calls": 0, "answered": 0} for hour in range(24)]
    heatmap = {weekday: [0] * 24 for weekday in range(7)}
    country_counts: dict[str, int] = {}
    total_duration = 0

    for row in rows:
        try:
            started_at = datetime.fromisoformat(row["started_at"].replace("Z", "+00:00"))
        except (ValueError, AttributeError):
            continue
        if started_at.tzinfo is None:
            started_at = started_at.replace(tzinfo=timezone.utc)
        started_at = started_at.astimezone(timezone.utc)
        if started_at.date() < start_date or started_at.date() > today:
            continue
        answered = str(row["disposition"]).upper() == "ANSWERED"
        day_key = started_at.date().isoformat()
        daily_counts[day_key]["calls"] += 1
        daily_counts[day_key]["answered"] += int(answered)
        hour = started_at.hour
        hourly_counts[hour]["calls"] += 1
        hourly_counts[hour]["answered"] += int(answered)
        heatmap[started_at.weekday()][hour] += 1
        total_duration += int(row["duration_seconds"] or 0)
        if row["direction"] == "inbound":
            country = country_for_number(row["caller"])
            country_counts[country] = country_counts.get(country, 0) + 1

    return {
        "days": days,
        "total_calls": sum(item["calls"] for item in daily_counts.values()),
        "answered_calls": sum(item["answered"] for item in daily_counts.values()),
        "total_talk_seconds": total_duration,
        "daily": [{"date": date, **values} for date, values in daily_counts.items()],
        "hourly": hourly_counts,
        "weekday_hour": [
            {"weekday": weekday, "label": ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"][weekday],
             "hours": hours}
            for weekday, hours in heatmap.items()
        ],
        "countries": [
            {"country": country, "calls": count}
            for country, count in sorted(country_counts.items(), key=lambda item: item[1], reverse=True)
        ],
    }


@app.get("/api/calls")
async def get_calls(_: None = Depends(require_admin)) -> dict:
    if settings.demo_mode:
        return {"channels": "\n".join(DEMO_CHANNELS), "simulated": True}
    try:
        return {"channels": await ami.command("core show channels concise")}
    except Exception as exc:
        raise handle_backend_error(exc) from exc


class CallAction(BaseModel):
    channel: str = Field(min_length=1, max_length=200)


@app.post("/api/calls/hangup")
async def hangup_call(body: CallAction, _: None = Depends(require_admin)) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9_./@-]{1,200}", body.channel):
        raise HTTPException(status_code=400, detail="Invalid channel name")
    if settings.demo_mode:
        return {"simulated": True, "message": "Demo hangup simulated; no Asterisk action was sent."}
    require_live_actions()
    try:
        return await ami.action("Hangup", Channel=body.channel)
    except Exception as exc:
        raise handle_backend_error(exc) from exc


@app.post("/api/calls/record")
async def record_call(body: CallAction, _: None = Depends(require_admin)) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9_./@-]{1,200}", body.channel):
        raise HTTPException(status_code=400, detail="Invalid channel name")
    if settings.demo_mode:
        return {"simulated": True, "message": "Demo recording simulated; no recording was made."}
    require_live_actions()
    try:
        return await ami.action("MixMonitor", Channel=body.channel, File=f"/var/spool/asterisk/monitor/{int(time.time())}.wav")
    except Exception as exc:
        raise handle_backend_error(exc) from exc


@app.get("/api/backups")
def list_backups(_: None = Depends(require_admin)) -> list[dict]:
    if settings.demo_mode:
        return demo_backup_list()
    if not settings.backup_dir.exists():
        return []
    files = []
    for item in sorted(settings.backup_dir.glob("*.bak"), key=lambda path: path.stat().st_mtime, reverse=True):
        if item.is_file() and not item.is_symlink():
            files.append({"name": item.name, "size": item.stat().st_size, "modified": item.stat().st_mtime})
    return files


@app.post("/api/backups/{filename}/restore")
async def restore_backup(filename: str, _: None = Depends(require_admin)) -> dict:
    if settings.demo_mode:
        if not any(item["name"] == filename for item in demo_backup_list()):
            raise HTTPException(status_code=404, detail="Demo backup not found")
        return {"restored": filename, "simulated": True, "message": "Demo restore simulated; no file was changed."}
    require_config_writes()
    try:
        await asterisk.restore(filename)
    except Exception as exc:
        raise handle_backend_error(exc) from exc
    return {"restored": filename}


AUDIO_PROMPT_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
ALLOWED_AUDIO_EXTS = {".wav", ".mp3", ".ogg", ".sln", ".ulaw", ".alaw", ".gsm"}
MAX_AUDIO_BYTES = 10 * 1024 * 1024


def _audio_prompts_dir() -> Path:
    base_dir = Path(settings.db_path).resolve().parent / "audio_prompts"
    base_dir.mkdir(parents=True, exist_ok=True)
    return base_dir


@app.get("/api/audio/prompts")
def list_audio_prompts(_: None = Depends(require_admin)) -> list[dict]:
    if settings.demo_mode:
        return [
            {"name": "ivr-menu", "prompt_path": "pbix/ivr-menu", "size_bytes": 48200, "simulated": True},
            {"name": "wrong-button", "prompt_path": "pbix/wrong-button", "size_bytes": 24100, "simulated": True},
        ]
    prompts_dir = _audio_prompts_dir()
    items = []
    for file_path in sorted(prompts_dir.iterdir()):
        if file_path.is_file():
            stem = file_path.stem
            items.append({
                "name": stem,
                "filename": file_path.name,
                "prompt_path": f"pbix/{stem}",
                "size_bytes": file_path.stat().st_size,
            })
    return items


@app.post("/api/audio/prompts")
async def upload_audio_prompt(
    name: str,
    file: UploadFile = File(...),
    _: None = Depends(require_admin),
) -> dict:
    clean_name = name.strip()
    if not AUDIO_PROMPT_NAME_RE.fullmatch(clean_name):
        raise HTTPException(status_code=400, detail="Prompt name must use letters, numbers, underscores, or hyphens (1-64 chars)")
    ext = Path(file.filename or "").suffix.lower()
    if ext not in ALLOWED_AUDIO_EXTS:
        raise HTTPException(status_code=400, detail=f"Unsupported audio format '{ext or 'none'}'. Allowed: {', '.join(sorted(ALLOWED_AUDIO_EXTS))}")
    payload = await file.read()
    if not payload:
        raise HTTPException(status_code=400, detail="Uploaded audio file is empty")
    if len(payload) > MAX_AUDIO_BYTES:
        raise HTTPException(status_code=413, detail="Audio file exceeds 10 MB limit")
    if settings.demo_mode:
        return {
            "name": clean_name,
            "prompt_path": f"pbix/{clean_name}",
            "size_bytes": len(payload),
            "simulated": True,
            "message": "Demo mode: audio prompt validated without writing files to disk.",
        }
    require_config_writes()
    prompts_dir = _audio_prompts_dir()
    target = prompts_dir / f"{clean_name}{ext}"
    tmp_target = prompts_dir / f".{clean_name}{ext}.tmp.{os.getpid()}"
    tmp_target.write_bytes(payload)
    os.replace(tmp_target, target)
    return {
        "name": clean_name,
        "filename": target.name,
        "prompt_path": f"pbix/{clean_name}",
        "size_bytes": len(payload),
    }


@app.get("/api/config/status")
def config_status(_: None = Depends(require_admin)) -> dict:
    return {
        "demo_mode": settings.demo_mode,
        "writes_enabled": settings.config_write_enabled and not settings.demo_mode,
        "live_actions_enabled": settings.live_actions_enabled and not settings.demo_mode,
        "endpoint_creation_enabled": endpoint_creation_enabled(),
        "asterisk_directory_present": None if settings.demo_mode else settings.asterisk_dir.is_dir(),
        "ami_configured": None if settings.demo_mode else bool(settings.ami_username and settings.ami_password),
        "cdr_csv_path": None if settings.demo_mode else str(settings.cdr_csv_path),
        "cdr_csv_available": None if settings.demo_mode else settings.cdr_csv_path.is_file() and os.access(settings.cdr_csv_path, os.R_OK),
    }


@app.websocket("/api/ws/live")
async def live_websocket(websocket: WebSocket) -> None:
    if not security.verify_session(websocket.cookies.get("pbix_session")):
        await websocket.close(code=1008)
        return
    await websocket.accept()
    try:
        while True:
            channels = "\n".join(DEMO_CHANNELS) if settings.demo_mode else await ami.command("core show channels concise")
            await websocket.send_json({"channels": channels, "at": utc_now(), "simulated": settings.demo_mode})
            await asyncio.sleep(3)
    except (WebSocketDisconnect, AMIError):
        await websocket.close()


frontend_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if frontend_dist.is_dir():
    app.mount("/", StaticFiles(directory=frontend_dist, html=True), name="frontend")
