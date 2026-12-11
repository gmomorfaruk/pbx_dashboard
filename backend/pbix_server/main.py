from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

import httpx
from fastapi import File, UploadFile, Depends, FastAPI, Header, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .ami import AMIClient, AMIError
from .asterisk import AsteriskConfig, ConfigError, EXTENSION_RE, parse_custom_pjsip_endpoints
from .cdr_csv import CDRCSVError, sync_cdr_csv
from .config import Settings
from .db import Database, utc_now
from .security import Security, SecurityConfigurationError, hash_api_key, new_api_key, new_sip_password

settings = Settings.from_env()
database = Database(settings.db_path)
security = Security(settings.session_secret, settings.secret_key, settings.admin_username, settings.admin_password)
ami = AMIClient(settings.ami_host, settings.ami_port, settings.ami_username, settings.ami_password)
asterisk = AsteriskConfig(settings, database, security, ami)
login_attempts: dict[str, list[float]] = {}
logger = logging.getLogger(__name__)
SAFE_RELOAD_COMMANDS = (
    "dialplan reload",
    "module reload res_pjsip.so",
)
USSD_RESPONSE_TIMEOUT_SECONDS = 30


@asynccontextmanager
async def lifespan(_: FastAPI):
    database.initialize()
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
    private_ip: str = ""
    vpn_ip: str = ""
    local_subnets: list[str] = Field(default_factory=list)
    ddns_hostname: str = ""
    transport_name: str = "pbix-transport-udp"
    apply: bool = False


class ExtensionBody(BaseModel):
    number: str = Field(pattern=r"^[0-9]{2,8}$")
    display_name: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9 _.-]+$")
    password: str | None = Field(default=None, min_length=16, max_length=128)
    codecs: list[Literal["ulaw", "alaw", "opus"]] = Field(default_factory=lambda: ["ulaw", "alaw"], min_length=1)
    max_contacts: int = Field(default=1, ge=1, le=1)
    qualify_frequency: int = Field(default=60, ge=0, le=3600)
    allow_outbound: bool = False
    department_id: int | None = None
    priority: int = Field(default=1, ge=1, le=1000)
    available: bool = True


class DepartmentBody(BaseModel):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9 _.-]+$")


class DepartmentAssignmentBody(BaseModel):
    department_id: int | None


class GroupPriorityBody(BaseModel):
    extensions: list[str] = Field(min_length=1, max_length=30)


class RoutingBody(BaseModel):
    mode: Literal["sequential"] = "sequential"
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
        raise HTTPException(status_code=409, detail="Asterisk configuration writes are disabled in demo mode")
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
    if settings.demo_mode:
        return False
    config_dir = settings.asterisk_dir
    pjsip_config = config_dir / "pjsip.conf"
    return (
        settings.endpoint_create_enabled
        and pjsip_config.is_file()
        and os.access(pjsip_config, os.R_OK)
        and os.access(config_dir, os.W_OK)
        and _directory_writable_or_creatable(settings.backup_dir)
    )


def require_endpoint_creation() -> None:
    if settings.demo_mode:
        raise HTTPException(status_code=409, detail="SIP endpoint creation is disabled in demo mode")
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


def configured_pjsip_endpoints() -> dict[str, str]:
    try:
        content = settings.pjsip_custom_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise HTTPException(status_code=503, detail="Could not read the configured custom PJSIP file") from exc
    return parse_custom_pjsip_endpoints(content)


def require_live_actions() -> None:
    if settings.demo_mode:
        raise HTTPException(status_code=409, detail="Live PBX actions are disabled in demo mode")
    if not settings.live_actions_enabled:
        raise HTTPException(status_code=409, detail="Live PBX actions are disabled in read-only mode")


def require_sms_sending() -> None:
    if settings.demo_mode:
        raise HTTPException(status_code=409, detail="Outbound SMS sending is disabled in demo mode")
    if not settings.sms_send_enabled:
        raise HTTPException(status_code=409, detail="Outbound SMS sending is disabled; set PBIX_SMS_SEND_ENABLED=1 to enable it")


def require_pbx_reload() -> None:
    if settings.demo_mode:
        raise HTTPException(status_code=409, detail="PBX reload is disabled in demo mode")
    if not settings.reload_enabled:
        raise HTTPException(status_code=409, detail="PBX reload is disabled; set PBIX_RELOAD_ENABLED=1 to enable it")


def network_settings() -> dict:
    saved = database.setting("network")
    dashboard_saved = saved.get("_dashboard_saved", False)

    def configured_value(name: str, default: str | list[str]) -> str | list[str]:
        return saved.get(name, default) if dashboard_saved else saved.get(name) or default

    return {
        "mode": saved.get("mode", "static"),
        "public_ip": configured_value("public_ip", settings.public_ip),
        "private_ip": configured_value("private_ip", settings.private_ip),
        "vpn_ip": configured_value("vpn_ip", settings.vpn_ip),
        "local_subnets": configured_value("local_subnets", settings.local_subnets),
        "ddns_hostname": saved.get("ddns_hostname", ""),
        "transport_name": saved.get("transport_name", "pbix-transport-udp"),
    }


def active_group_id(routing: dict | None = None) -> int | None:
    value = routing if routing is not None else database.setting("routing")
    for step in value.get("steps", []):
        if isinstance(step, dict) and step.get("type") == "department":
            group_id = step.get("department_id")
            if isinstance(group_id, int) and not isinstance(group_id, bool) and database.row(
                "SELECT id FROM departments WHERE id=?", (group_id,)
            ):
                return group_id
            return None
    return None


async def sync_group_priority_database(
    routing: dict | None = None,
    removed_group_ids: tuple[int, ...] = (),
) -> None:
    require_config_writes()
    try:
        await asterisk.sync_group_priorities(active_group_id(routing), removed_group_ids)
    except Exception as exc:
        raise handle_backend_error(exc) from exc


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
    if isinstance(exc, OSError):
        return HTTPException(status_code=503, detail=f"Local PBX file operation failed: {exc}")
    if isinstance(exc, HTTPException):
        return exc
    return HTTPException(status_code=500, detail="The requested PBX operation failed")


def sync_cdr_csv_if_live() -> None:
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
        "reload_enabled": settings.reload_enabled and not settings.demo_mode,
    }


@app.post("/api/login")
def login(body: LoginBody, request: Request, response: Response) -> dict:
    now = time.time()
    client = request.client.host if request.client else "unknown"
    attempts = [stamp for stamp in login_attempts.get(client, []) if now - stamp < 900]
    if len(attempts) >= 10:
        raise HTTPException(status_code=429, detail="Too many login attempts")
    if not settings.admin_username or not settings.admin_password or not settings.session_secret:
        raise HTTPException(status_code=503, detail="Configure PBIX_ADMIN_USERNAME, PBIX_ADMIN_PASSWORD, and PBIX_SESSION_SECRET before logging in")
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
        "reload_enabled": settings.reload_enabled and not settings.demo_mode,
    }


@app.post("/api/pbx/reload")
async def reload_pbx(_: None = Depends(require_admin)) -> dict:
    require_pbx_reload()
    completed: list[dict[str, str]] = []
    for command in SAFE_RELOAD_COMMANDS:
        try:
            output = await ami.command(command)
        except AMIError as exc:
            detail = f"PBX reload stopped at '{command}' after {len(completed)} command(s): {exc}"
            raise HTTPException(status_code=503, detail=detail) from exc
        if re.search(r"\b(error|failed|unable|no such command)\b", output, re.IGNORECASE):
            raise HTTPException(
                status_code=503,
                detail=f"PBX reload stopped at '{command}': {output[:500]}",
            )
        completed.append({"command": command, "output": output.strip()})
    return {"success": True, "commands": completed}


@app.get("/api/overview")
async def overview(_: None = Depends(require_admin)) -> dict:
    try:
        channels = await ami.command("core show channels concise")
        dongle = await ami.command("dongle show devices")
        endpoints = await ami.command("pjsip show endpoints")
        dongle_lines = [line for line in dongle.splitlines() if re.search(r"^\s*dongle0\b", line)]
        return {
            "active_channels": sum(bool(line.strip()) for line in channels.splitlines()),
            "channels": channels.splitlines()[:100],
            "dongle": dongle,
            "dongle_available": any(
                re.search(r"\b(?:free|dialing|alerting|incoming|waiting|busy|in\s+use)\b", line, re.IGNORECASE)
                for line in dongle_lines
            ),
            "extensions": len(numeric_pjsip_endpoints(endpoints)),
            "messages": database.row("SELECT COUNT(*) AS count FROM messages WHERE status='open'")["count"],
        }
    except Exception as exc:
        raise handle_backend_error(exc) from exc


@app.get("/api/network")
def get_network(_: None = Depends(require_admin)) -> dict:
    return network_settings()


@app.post("/api/network/detect")
async def detect_ip(_: None = Depends(require_admin)) -> dict:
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
        value["public_ip"] = str(ipaddress.ip_address(body.public_ip.strip())) if body.public_ip.strip() else ""
        value["private_ip"] = str(ipaddress.ip_address(body.private_ip.strip())) if body.private_ip.strip() else ""
        value["vpn_ip"] = str(ipaddress.ip_address(body.vpn_ip.strip())) if body.vpn_ip.strip() else ""
        local_subnets = [str(ipaddress.ip_network(item.strip(), strict=False)) for item in body.local_subnets]
        for address in (body.private_ip, body.vpn_ip):
            if address.strip():
                parsed_address = ipaddress.ip_address(address.strip())
                local_subnets.append(f"{parsed_address}/{parsed_address.max_prefixlen}")
        if body.mode == "static" and body.apply:
            await asterisk.apply_transport(value["public_ip"], local_subnets, body.transport_name)
        elif body.mode == "ddns" and body.apply:
            await asterisk.apply_transport(
                body.ddns_hostname,
                local_subnets,
                body.transport_name,
                ddns_hostname=body.ddns_hostname,
            )
        database.save_setting("network", {**value, "_dashboard_saved": True})
    except Exception as exc:
        if isinstance(exc, ValueError):
            raise HTTPException(status_code=400, detail=f"Invalid IP address or local subnet: {exc}") from exc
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
    try:
        endpoints = await ami.command("pjsip show endpoints")
        contacts = await ami.command("pjsip show contacts")
    except AMIError as exc:
        raise handle_backend_error(exc) from exc
    endpoint_numbers = numeric_pjsip_endpoints(endpoints)
    configured = configured_pjsip_endpoints()
    discovered_numbers = endpoint_numbers
    rows = [row for row in rows if row["number"] in discovered_numbers]
    existing_numbers = {row["number"] for row in rows}
    for row in rows:
        row["discovered"] = row["number"] in discovered_numbers
    for number in discovered_numbers - existing_numbers:
        rows.append({
            "number": number,
            "display_name": configured.get(number, f"PJSIP endpoint {number}"),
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
        contact = next(
            (
                line.strip()
                for line in contacts.splitlines()
                if re.match(rf"^\s*Contact:\s*{re.escape(row['number'])}/", line)
            ),
            None,
        )
        row["registration"] = "Avail" if contact and re.search(r"\bAvail\b", contact) else "Unavail"
        rtt_match = re.search(
            r"(?:\bRTT:\s*|\bAvail\s+)([0-9]+(?:\.[0-9]+)?\s*(?:ms|msec|s)?)",
            contact or "",
            re.IGNORECASE,
        )
        row["rtt"] = rtt_match.group(1) if rtt_match else None
        row["contact"] = contact
        if not row["managed"] and row["number"] in configured:
            row["display_name"] = configured[row["number"]]
    return sorted(rows, key=lambda row: row["number"])


@app.post("/api/extensions")
async def create_extension(body: ExtensionBody, _: None = Depends(require_admin)) -> dict:
    require_endpoint_creation()
    if "\r" in body.display_name or "\n" in body.display_name:
        raise HTTPException(status_code=400, detail="Display name must be a single line")
    password = body.password or new_sip_password()
    inserted = False
    try:
        if database.row("SELECT number FROM extensions WHERE number=?", (body.number,)):
            raise HTTPException(status_code=409, detail="Extension is already recorded")
        if body.department_id is not None and not database.row(
            "SELECT id FROM departments WHERE id=?", (body.department_id,)
        ):
            raise HTTPException(status_code=404, detail="Department not found")
        if body.number in configured_pjsip_endpoints():
            raise HTTPException(status_code=409, detail="Extension already exists in the configured PJSIP file")
        endpoints = await ami.command("pjsip show endpoints")
        if body.number in numeric_pjsip_endpoints(endpoints):
            raise HTTPException(status_code=409, detail="Extension already exists on Asterisk")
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
        inserted = True
        config_path = await asterisk.sync_endpoints(endpoint_create=True)
        if body.department_id is not None:
            await sync_group_priority_database()
    except Exception as exc:
        if inserted:
            with database.connect() as db:
                db.execute("DELETE FROM extensions WHERE number=? AND managed=1", (body.number,))
            try:
                await asterisk.sync_endpoints(endpoint_create=True)
                if body.department_id is not None:
                    await sync_group_priority_database()
            except Exception:
                logger.exception("Could not reconcile Asterisk after extension creation failed")
        raise handle_backend_error(exc) from exc
    return {"extension": body.number, "password": password, "config": config_path}


@app.put("/api/extensions/{number}")
async def update_extension(number: str, body: ExtensionBody, _: None = Depends(require_admin)) -> dict:
    require_config_writes()
    if not EXTENSION_RE.fullmatch(number) or body.number != number:
        raise HTTPException(status_code=400, detail="Path and body extension numbers must match")
    if "\r" in body.display_name or "\n" in body.display_name:
        raise HTTPException(status_code=400, detail="Display name must be a single line")
    config_applied = False
    try:
        existing = database.row("SELECT * FROM extensions WHERE number=?", (number,))
        if not existing:
            raise HTTPException(status_code=404, detail="Extension not found")
        if not existing["managed"]:
            raise HTTPException(status_code=409, detail="Imported extension is protected; reconcile it before editing")
        if body.department_id is not None and not database.row(
            "SELECT id FROM departments WHERE id=?", (body.department_id,)
        ):
            raise HTTPException(status_code=404, detail="Department not found")
        encrypted = security.encrypt_secret(body.password) if body.password else existing["secret_enc"]
        if not encrypted and body.password is None:
            raise HTTPException(status_code=409, detail="Set a SIP password before managing this imported extension")
        with database.connect() as db:
            db.execute(
                """UPDATE extensions SET display_name=?, secret_enc=?, codecs=?, max_contacts=1,
                   qualify_frequency=?, allow_outbound=?, department_id=?, priority=?, available=?, managed=1
                   WHERE number=?""",
                (body.display_name, encrypted, json.dumps(body.codecs), body.qualify_frequency,
                 int(body.allow_outbound), body.department_id, body.priority, int(body.available), number),
            )
        config_path = await asterisk.sync_endpoints()
        config_applied = True
        await sync_group_priority_database()
    except Exception as exc:
        if "existing" in locals() and existing:
            with database.connect() as db:
                db.execute(
                    """UPDATE extensions SET display_name=?, secret_enc=?, codecs=?, max_contacts=?,
                       qualify_frequency=?, allow_outbound=?, department_id=?, priority=?, available=?, managed=?
                       WHERE number=?""",
                    (
                        existing["display_name"], existing["secret_enc"], existing["codecs"],
                        existing["max_contacts"], existing["qualify_frequency"], existing["allow_outbound"],
                        existing["department_id"], existing["priority"], existing["available"],
                        existing["managed"], number,
                    ),
                )
            if config_applied:
                try:
                    await asterisk.sync_endpoints()
                    await sync_group_priority_database()
                except Exception:
                    logger.exception("Could not reconcile Asterisk after extension update failed")
        raise handle_backend_error(exc) from exc
    return {"updated": number, "config": config_path}


@app.delete("/api/extensions/{number}")
async def delete_extension(number: str, _: None = Depends(require_admin)) -> dict:
    if not EXTENSION_RE.fullmatch(number):
        raise HTTPException(status_code=400, detail="Invalid extension number")
    with database.connect() as db:
        row = db.execute("SELECT * FROM extensions WHERE number=?", (number,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Extension not found")
        if not row["managed"]:
            extension = dict(row)
            if row["department_id"] is not None:
                require_config_writes()
            db.execute("DELETE FROM extensions WHERE number=?", (number,))
        else:
            require_config_writes()
            extension = dict(row)
            db.execute("DELETE FROM extensions WHERE number=?", (number,))
    if not extension["managed"]:
        if extension["department_id"] is not None:
            try:
                await sync_group_priority_database()
            except Exception as exc:
                with database.connect() as db:
                    db.execute(
                        """INSERT OR IGNORE INTO extensions
                           (number, display_name, secret_enc, codecs, max_contacts, qualify_frequency,
                            allow_outbound, department_id, priority, available, managed, created_at)
                           VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                        tuple(extension[key] for key in (
                            "number", "display_name", "secret_enc", "codecs", "max_contacts",
                            "qualify_frequency", "allow_outbound", "department_id", "priority",
                            "available", "managed", "created_at",
                        )),
                    )
                try:
                    await sync_group_priority_database()
                except Exception:
                    logger.exception("Could not reconcile AstDB after imported extension deletion failed")
                raise handle_backend_error(exc) from exc
        return {
            "deleted": number,
            "local_only": True,
            "message": f"Imported extension {number} removed from the dashboard only; Asterisk configuration was not changed.",
        }
    config_applied = False
    try:
        path = await asterisk.sync_endpoints()
        config_applied = True
        await sync_group_priority_database()
    except Exception as exc:
        with database.connect() as db:
            db.execute(
                """INSERT OR IGNORE INTO extensions
                   (number, display_name, secret_enc, codecs, max_contacts, qualify_frequency, allow_outbound,
                    department_id, priority, available, managed, created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                tuple(extension[key] for key in (
                    "number", "display_name", "secret_enc", "codecs", "max_contacts", "qualify_frequency",
                    "allow_outbound", "department_id", "priority", "available", "managed", "created_at",
                )),
            )
        if config_applied:
            try:
                await asterisk.sync_endpoints()
                await sync_group_priority_database()
            except Exception:
                logger.exception("Could not reconcile Asterisk after extension deletion failed")
        raise handle_backend_error(exc) from exc
    return {"deleted": number, "config": path}


@app.post("/api/extensions/{number}/unregister")
async def unregister_extension(number: str, _: None = Depends(require_admin)) -> dict:
    if not EXTENSION_RE.fullmatch(number):
        raise HTTPException(status_code=400, detail="Invalid extension number")
    require_live_actions()
    try:
        return {"result": await ami.command(f"pjsip send unregister {number}")}
    except Exception as exc:
        raise handle_backend_error(exc) from exc


@app.get("/api/departments")
def departments(_: None = Depends(require_admin)) -> list[dict]:
    return database.rows("SELECT id, name FROM departments ORDER BY name")


@app.post("/api/departments")
async def create_department(body: DepartmentBody, _: None = Depends(require_admin)) -> dict:
    require_config_writes()
    department_id = None
    try:
        with database.connect() as db:
            cursor = db.execute("INSERT INTO departments(name, created_at) VALUES(?,?)", (body.name, utc_now()))
            department_id = cursor.lastrowid
        await sync_group_priority_database()
    except sqlite3.IntegrityError as exc:
        if department_id is not None:
            with database.connect() as db:
                db.execute("DELETE FROM departments WHERE id=?", (department_id,))
        raise HTTPException(status_code=409, detail="Department name already exists") from exc
    except Exception as exc:
        if department_id is not None:
            with database.connect() as db:
                db.execute("DELETE FROM departments WHERE id=?", (department_id,))
        raise handle_backend_error(exc) from exc
    return {"id": department_id, "name": body.name}


@app.put("/api/departments/{department_id}")
async def update_department(department_id: int, body: DepartmentBody, _: None = Depends(require_admin)) -> dict:
    require_config_writes()
    existing = database.row("SELECT name FROM departments WHERE id=?", (department_id,))
    if not existing:
        raise HTTPException(status_code=404, detail="Department not found")
    try:
        with database.connect() as db:
            cursor = db.execute("UPDATE departments SET name=? WHERE id=?", (body.name, department_id))
            if not cursor.rowcount:
                raise HTTPException(status_code=404, detail="Department not found")
        await sync_group_priority_database()
    except sqlite3.IntegrityError as exc:
        with database.connect() as db:
            db.execute("UPDATE departments SET name=? WHERE id=?", (existing["name"], department_id))
        raise HTTPException(status_code=409, detail="Department name already exists") from exc
    except Exception as exc:
        with database.connect() as db:
            db.execute("UPDATE departments SET name=? WHERE id=?", (existing["name"], department_id))
        raise handle_backend_error(exc) from exc
    return {"id": department_id, "name": body.name}


@app.delete("/api/departments/{department_id}")
async def delete_department(department_id: int, _: None = Depends(require_admin)) -> dict:
    require_config_writes()
    existing = database.row("SELECT * FROM departments WHERE id=?", (department_id,))
    if not existing:
        raise HTTPException(status_code=404, detail="Department not found")
    members = database.rows("SELECT number FROM extensions WHERE department_id=?", (department_id,))
    with database.connect() as db:
        cursor = db.execute("DELETE FROM departments WHERE id=?", (department_id,))
        if not cursor.rowcount:
            raise HTTPException(status_code=404, detail="Department not found")
    try:
        await sync_group_priority_database(removed_group_ids=(department_id,))
    except Exception as exc:
        with database.connect() as db:
            db.execute(
                "INSERT INTO departments(id, name, created_at) VALUES(?,?,?)",
                (existing["id"], existing["name"], existing["created_at"]),
            )
            for member in members:
                db.execute("UPDATE extensions SET department_id=? WHERE number=?", (department_id, member["number"]))
        try:
            await sync_group_priority_database()
        except Exception:
            logger.exception("Could not reconcile AstDB after group deletion failed")
        raise handle_backend_error(exc) from exc
    return {"deleted": department_id}


@app.put("/api/departments/{department_id}/priorities")
async def update_group_priorities(
    department_id: int,
    body: GroupPriorityBody,
    _: None = Depends(require_admin),
) -> dict:
    require_config_writes()
    if not database.row("SELECT id FROM departments WHERE id=?", (department_id,)):
        raise HTTPException(status_code=404, detail="Group not found")
    current = database.rows(
        "SELECT number, priority FROM extensions WHERE department_id=? ORDER BY priority, number",
        (department_id,),
    )
    numbers = body.extensions
    if len(set(numbers)) != len(numbers) or set(numbers) != {row["number"] for row in current}:
        raise HTTPException(status_code=400, detail="Priority order must include each group member exactly once")
    with database.connect() as db:
        for priority, number in enumerate(numbers, start=1):
            db.execute("UPDATE extensions SET priority=? WHERE number=?", (priority, number))
    try:
        await sync_group_priority_database()
    except Exception as exc:
        with database.connect() as db:
            for row in current:
                db.execute("UPDATE extensions SET priority=? WHERE number=?", (row["priority"], row["number"]))
        try:
            await sync_group_priority_database()
        except Exception:
            logger.exception("Could not reconcile AstDB after group priority update failed")
        raise handle_backend_error(exc) from exc
    return {"group_id": department_id, "priority_order": numbers}


@app.put("/api/extensions/{number}/department")
async def assign_extension_department(
    number: str,
    body: DepartmentAssignmentBody,
    _: None = Depends(require_admin),
) -> dict:
    require_config_writes()
    if not EXTENSION_RE.fullmatch(number):
        raise HTTPException(status_code=400, detail="Invalid extension number")
    if body.department_id is not None and not database.row(
        "SELECT id FROM departments WHERE id=?", (body.department_id,)
    ):
        raise HTTPException(status_code=404, detail="Department not found")

    existing = database.row("SELECT number, department_id, priority FROM extensions WHERE number=?", (number,))
    if not existing:
        if body.department_id is None:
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
        next_priority = 1
        if body.department_id is not None:
            maximum = db.execute(
                "SELECT COALESCE(MAX(priority), 0) AS priority FROM extensions WHERE department_id=?",
                (body.department_id,),
            ).fetchone()["priority"]
            next_priority = int(maximum) + 1
        db.execute(
            """INSERT INTO extensions(number, display_name, department_id, priority, created_at)
               VALUES(?,?,?,?,?)
               ON CONFLICT(number) DO UPDATE SET department_id=excluded.department_id,
                   priority=excluded.priority""",
            (number, f"PJSIP endpoint {number}", body.department_id, next_priority, utc_now()),
        )
    try:
        await sync_group_priority_database()
    except Exception as exc:
        with database.connect() as db:
            if existing:
                db.execute(
                    "UPDATE extensions SET department_id=?, priority=? WHERE number=?",
                    (existing["department_id"], existing["priority"], number),
                )
            else:
                db.execute("DELETE FROM extensions WHERE number=?", (number,))
        try:
            await sync_group_priority_database()
        except Exception:
            logger.exception("Could not reconcile AstDB after group assignment failed")
        raise handle_backend_error(exc) from exc
    return {
        "extension": number,
        "department_id": body.department_id,
        "local_only": False,
    }


@app.get("/api/routing")
def get_routing(_: None = Depends(require_admin)) -> dict:
    return database.setting("routing")


@app.put("/api/routing")
async def put_routing(body: RoutingBody, _: None = Depends(require_admin)) -> dict:
    if body.apply:
        require_config_writes()
    previous_routing = database.setting("routing")
    previous_business_hours = database.setting("business_hours")
    previous_routing["business_hours"] = previous_business_hours
    value = body.model_dump(exclude={"apply", "business_hours"})
    business_hours = body.business_hours or database.setting("business_hours")
    value["business_hours"] = business_hours
    astdb_applied = False
    routes_applied = False
    try:
        if body.apply:
            await sync_group_priority_database(value)
            astdb_applied = True
            await asterisk.sync_routes(value)
            routes_applied = True
        if body.business_hours is not None:
            database.save_setting("business_hours", body.business_hours)
        value.pop("business_hours", None)
        database.save_setting("routing", value)
    except Exception as exc:
        if body.apply:
            if routes_applied:
                try:
                    await asterisk.sync_routes(previous_routing)
                except Exception:
                    logger.exception("Could not restore the previous dialplan after routing update failed")
            if astdb_applied:
                try:
                    await sync_group_priority_database(previous_routing)
                except Exception:
                    logger.exception("Could not restore AstDB after routing update failed")
        if body.business_hours is not None:
            database.save_setting("business_hours", previous_business_hours)
        raise handle_backend_error(exc) from exc
    return {"saved": True, "applied": body.apply, **value}


@app.get("/api/dongle")
async def dongle_status(_: None = Depends(require_admin)) -> dict:
    try:
        return {"status": await ami.command("dongle show devices")}
    except Exception as exc:
        raise handle_backend_error(exc) from exc


class DongleAction(BaseModel):
    action: Literal["reset", "ussd", "rxgain", "txgain"]
    value: str = ""
    confirmed: bool = False


class DongleCallBody(BaseModel):
    extension: str = Field(pattern=r"^[0-9]{2,8}$")
    number: str = Field(pattern=r"^\+?[0-9]{7,16}$")
    confirmed: bool = False


@app.post("/api/dongle/call")
async def start_dongle_call(body: DongleCallBody, _: None = Depends(require_admin)) -> dict:
    if not body.confirmed:
        raise HTTPException(status_code=400, detail="Confirm the SIM call")
    require_live_actions()
    try:
        endpoints = await ami.command("pjsip show endpoints")
    except Exception as exc:
        raise handle_backend_error(exc) from exc
    if body.extension not in numeric_pjsip_endpoints(endpoints):
        raise HTTPException(status_code=404, detail="The selected PJSIP extension was not found on this Asterisk server")
    try:
        contacts = await ami.command("pjsip show contacts")
    except Exception as exc:
        raise handle_backend_error(exc) from exc
    if not any(
        re.match(rf"^\s*Contact:\s*{re.escape(body.extension)}/", line)
        and re.search(r"\bAvail\b", line)
        for line in contacts.splitlines()
    ):
        raise HTTPException(status_code=409, detail="The selected PJSIP extension is not registered and available")
    try:
        result = await ami.action(
            "Originate",
            Channel=f"PJSIP/{body.extension}",
            Application="Dial",
            Data=f"Dongle/dongle0/{body.number.lstrip('+')},60",
            Async="true",
            Timeout="30000",
        )
        return {
            "queued": True,
            "extension": body.extension,
            "number": body.number,
            "message": result.get("Message", "Call request queued by Asterisk"),
        }
    except Exception as exc:
        raise handle_backend_error(exc) from exc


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
        require_live_actions()
        if body.action == "ussd":
            request_id = secrets.token_urlsafe(18)
            now = utc_now()
            with database.connect() as db:
                pending = db.execute(
                    "SELECT id, created_at FROM ussd_requests WHERE device='dongle0' AND status='pending' LIMIT 1"
                ).fetchone()
                if pending:
                    created_at = datetime.fromisoformat(pending["created_at"])
                    expired = datetime.now(timezone.utc) - created_at.astimezone(timezone.utc) >= timedelta(
                        seconds=USSD_RESPONSE_TIMEOUT_SECONDS
                    )
                    if expired:
                        db.execute(
                            """UPDATE ussd_requests
                               SET status='timeout', response=?, updated_at=?
                               WHERE id=? AND status='pending'""",
                            ("The network did not return a USSD response before the timeout.", now, pending["id"]),
                        )
                    else:
                        raise HTTPException(
                            status_code=409,
                            detail="A USSD request is already waiting for a network response",
                        )
                db.execute(
                    """INSERT INTO ussd_requests(id, device, code, status, created_at, updated_at)
                       VALUES(?, 'dongle0', ?, 'pending', ?, ?)""",
                    (request_id, body.value, now, now),
                )
            try:
                result = await ami.command(command)
            except Exception:
                with database.connect() as db:
                    db.execute(
                        "UPDATE ussd_requests SET status='failed', updated_at=? WHERE id=?",
                        (utc_now(), request_id),
                    )
                raise
            return {
                "request_id": request_id,
                "status": "pending",
                "result": result.strip() or "USSD request sent; waiting for the network response.",
            }
        return {"result": await ami.command(command)}
    except (AMIError, ConfigError) as exc:
        raise handle_backend_error(exc) from exc


@app.get("/api/dongle/ussd/{request_id}")
def get_ussd_result(request_id: str, _: None = Depends(require_admin)) -> dict:
    row = database.row("SELECT * FROM ussd_requests WHERE id=?", (request_id,))
    if not row:
        raise HTTPException(status_code=404, detail="USSD request not found")
    if row["status"] == "pending":
        created_at = datetime.fromisoformat(row["created_at"])
        if datetime.now(timezone.utc) - created_at.astimezone(timezone.utc) >= timedelta(seconds=USSD_RESPONSE_TIMEOUT_SECONDS):
            with database.connect() as db:
                db.execute(
                    "UPDATE ussd_requests SET status='timeout', updated_at=? WHERE id=? AND status='pending'",
                    (utc_now(), request_id),
                )
            row = database.row("SELECT * FROM ussd_requests WHERE id=?", (request_id,)) or row
    return {
        "request_id": row["id"],
        "status": row["status"],
        "response": row["response"],
        "network_type": row["network_type"],
    }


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
        if settings.sms_send_enabled:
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
        "created_at": campaign["created_at"],
        "message": sms_campaign_message(campaign, counts),
        "results": results,
    }


@app.post("/api/hooks/incoming-sms")
async def incoming_sms(request: Request, _: None = Depends(require_hook)) -> dict:
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Incoming SMS payload must be a JSON object")
        encoded = payload.get("sms_base64") or payload.get("SMS_BASE64")
        sender = str(payload.get("from") or payload.get("caller") or payload.get("callerid") or "")
        if not re.fullmatch(r"(?=.*[A-Za-z0-9])[A-Za-z0-9+._ -]{1,32}", sender):
            raise HTTPException(status_code=400, detail="Invalid sender number")
        try:
            if encoded:
                message = base64.b64decode(encoded, validate=True).decode("utf-8")
            else:
                message = str(payload.get("message") or payload.get("sms") or "")
        except (ValueError, UnicodeDecodeError, KeyError) as exc:
            raise HTTPException(status_code=400, detail="Invalid SMS payload") from exc
        if not message or len(message) > 1600:
            raise HTTPException(status_code=400, detail="SMS is empty or too long")
        result = insert_message("inbound", sender, message, "dongle0")
        webhook = (settings.webhook_url or database.setting("webhook").get("url", "")) if settings.live_actions_enabled else ""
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


@app.post("/api/hooks/incoming-ussd")
async def incoming_ussd(request: Request, _: None = Depends(require_hook)) -> dict:
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Incoming USSD payload must be a JSON object")
        encoded = payload.get("ussd_base64") or payload.get("USSD_BASE64")
        device = str(payload.get("device") or payload.get("dongle") or "dongle0")
        network_type = str(payload.get("type") or payload.get("USSD_TYPE") or "")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", device):
            raise HTTPException(status_code=400, detail="Invalid dongle device name")
        try:
            response_text = base64.b64decode(encoded, validate=True).decode("utf-8") if encoded else str(payload.get("response") or payload.get("ussd") or "")
        except (ValueError, UnicodeDecodeError) as exc:
            raise HTTPException(status_code=400, detail="Invalid USSD response payload") from exc
        if not response_text and network_type != "5":
            raise HTTPException(status_code=400, detail="USSD response is empty")
        if len(response_text) > 4000:
            raise HTTPException(status_code=400, detail="USSD response is too long")
        status = "timeout" if network_type == "5" else "responded"
        if status == "timeout" and not response_text:
            response_text = "The network did not return a USSD response."
        with database.connect() as db:
            pending = db.execute(
                """SELECT id FROM ussd_requests
                   WHERE device=? AND status='pending' ORDER BY created_at DESC LIMIT 1""",
                (device,),
            ).fetchone()
            if not pending:
                return {"received": True, "matched": False}
            db.execute(
                """UPDATE ussd_requests
                   SET status=?, response=?, network_type=?, updated_at=?
                   WHERE id=? AND status='pending'""",
                (status, response_text, network_type, utc_now(), pending["id"]),
            )
        return {"received": True, "matched": True, "request_id": pending["id"]}
    except HTTPException:
        raise
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Malformed incoming USSD request") from exc


@app.get("/api/messages")
def list_messages(
    status: str | None = None,
    department_id: int | None = None,
    limit: int = Query(default=500, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _: None = Depends(require_admin),
) -> list[dict]:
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
           FROM messages m LEFT JOIN departments d ON d.id=m.department_id""" + where + " ORDER BY m.id DESC LIMIT ? OFFSET ?",
        (*params, limit, offset),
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
    with database.connect() as db:
        cursor = db.execute(
            """INSERT INTO sms_campaigns(message, status, total, created_at)
               VALUES(?,?,?,?)""",
            (body.sms_message, "queued", len(numbers), created_at),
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
                    "pending",
                    None,
                    created_at,
                    None,
                ),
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
    return {"sent": True, **result}


@app.post("/api/messages/send")
async def send_dashboard_sms(body: SMSBody, _: None = Depends(require_admin)) -> dict:
    require_sms_sending()
    try:
        command_result = await send_sms(body.to, body.message)
    except Exception as exc:
        raise handle_backend_error(exc) from exc
    result = insert_message("outbound", body.to, body.message, "dashboard")
    return {
        "sent": True,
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
        return {"sent": True, "id": result["id"], "thread_id": result["thread_id"]}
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
RECORDING_FILENAME_RE = re.compile(
    r"^call-(?P<date>\d{8})-(?P<time>\d{6})-(?P<caller>[^-]+)-(?P<callee>[^-]+)-(?P<uniqueid>.+)\.(?:wav|mp3|ogg)$",
    re.IGNORECASE,
)


def _recordings_root() -> Path:
    return settings.recordings_dir.resolve()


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
    require_live_actions()
    try:
        return await ami.action("Hangup", Channel=body.channel)
    except Exception as exc:
        raise handle_backend_error(exc) from exc


@app.post("/api/calls/record")
async def record_call(body: CallAction, _: None = Depends(require_admin)) -> dict:
    if not re.fullmatch(r"[A-Za-z0-9_./@-]{1,200}", body.channel):
        raise HTTPException(status_code=400, detail="Invalid channel name")
    require_live_actions()
    try:
        recordings_dir = _recordings_root()
        recordings_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        channel_identity = re.sub(r"[^A-Za-z0-9._-]", "_", body.channel.split("/", 1)[-1].split("-", 1)[0])[:64] or "call"
        filename = f"call-{stamp}-{channel_identity}-active-{secrets.token_hex(8)}.wav"
        result = await ami.action(
            "MixMonitor",
            Channel=body.channel,
            File=str(recordings_dir / filename),
        )
        return {**result, "file": filename}
    except Exception as exc:
        raise handle_backend_error(exc) from exc


@app.get("/api/backups")
def list_backups(_: None = Depends(require_admin)) -> list[dict]:
    if not settings.backup_dir.exists():
        return []
    files = []
    for item in sorted(settings.backup_dir.glob("*.bak"), key=lambda path: path.stat().st_mtime, reverse=True):
        if item.is_file() and not item.is_symlink():
            files.append({"name": item.name, "size": item.stat().st_size, "modified": item.stat().st_mtime})
    return files


@app.post("/api/backups/{filename}/restore")
async def restore_backup(filename: str, _: None = Depends(require_admin)) -> dict:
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
        "writes_enabled": settings.config_write_enabled,
        "live_actions_enabled": settings.live_actions_enabled,
        "endpoint_creation_enabled": endpoint_creation_enabled(),
        "reload_enabled": settings.reload_enabled,
        "asterisk_directory_present": settings.asterisk_dir.is_dir(),
        "ami_configured": bool(settings.ami_username and settings.ami_password),
        "cdr_csv_path": str(settings.cdr_csv_path),
        "cdr_csv_available": settings.cdr_csv_path.is_file() and os.access(settings.cdr_csv_path, os.R_OK),
    }


@app.websocket("/api/ws/live")
async def live_websocket(websocket: WebSocket) -> None:
    if not security.verify_session(websocket.cookies.get("pbix_session")):
        await websocket.close(code=1008)
        return
    await websocket.accept()
    try:
        while True:
            channels = await ami.command("core show channels concise")
            await websocket.send_json({"channels": channels, "at": utc_now()})
            await asyncio.sleep(3)
    except (WebSocketDisconnect, AMIError):
        await websocket.close()


frontend_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
if frontend_dist.is_dir():
    app.mount("/", StaticFiles(directory=frontend_dist, html=True), name="frontend")
