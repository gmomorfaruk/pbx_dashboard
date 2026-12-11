from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Database:
    def __init__(self, path: Path):
        self.path = path

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA journal_mode = WAL")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        with self.connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS departments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS extensions (
                    number TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    secret_enc TEXT,
                    codecs TEXT NOT NULL DEFAULT '["ulaw","alaw"]',
                    max_contacts INTEGER NOT NULL DEFAULT 1,
                    qualify_frequency INTEGER NOT NULL DEFAULT 60,
                    allow_outbound INTEGER NOT NULL DEFAULT 0,
                    department_id INTEGER REFERENCES departments(id) ON DELETE SET NULL,
                    priority INTEGER NOT NULL DEFAULT 1,
                    available INTEGER NOT NULL DEFAULT 1,
                    managed INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS public_ip_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    public_ip TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    thread_id TEXT NOT NULL,
                    direction TEXT NOT NULL CHECK(direction IN ('inbound','outbound')),
                    phone_number TEXT NOT NULL,
                    message TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'dashboard',
                    department_id INTEGER REFERENCES departments(id) ON DELETE SET NULL,
                    assigned_to TEXT,
                    status TEXT NOT NULL DEFAULT 'open',
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS messages_thread_idx ON messages(thread_id, id);
                CREATE TABLE IF NOT EXISTS sms_campaigns (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    message TEXT NOT NULL,
                    status TEXT NOT NULL,
                    total INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT
                );
                CREATE TABLE IF NOT EXISTS sms_campaign_recipients (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    campaign_id INTEGER NOT NULL REFERENCES sms_campaigns(id) ON DELETE CASCADE,
                    number TEXT NOT NULL,
                    status TEXT NOT NULL,
                    error TEXT,
                    response TEXT,
                    created_at TEXT NOT NULL,
                    finished_at TEXT,
                    UNIQUE(campaign_id, number)
                );
                CREATE INDEX IF NOT EXISTS sms_campaign_recipient_queue_idx
                    ON sms_campaign_recipients(status, campaign_id, id);
                CREATE TABLE IF NOT EXISTS api_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    label TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    revoked_at TEXT
                );
                CREATE TABLE IF NOT EXISTS cdr (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL,
                    caller TEXT NOT NULL,
                    destination TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    duration_seconds INTEGER NOT NULL DEFAULT 0,
                    disposition TEXT NOT NULL,
                    source_key TEXT
                );
                CREATE TABLE IF NOT EXISTS cdr_csv_import_state (
                    path TEXT PRIMARY KEY,
                    device INTEGER NOT NULL,
                    inode INTEGER NOT NULL,
                    offset INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ussd_requests (
                    id TEXT PRIMARY KEY,
                    device TEXT NOT NULL,
                    code TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('pending','responded','timeout','failed')),
                    response TEXT,
                    network_type TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            cdr_columns = {row["name"] for row in db.execute("PRAGMA table_info(cdr)").fetchall()}
            if "source_key" not in cdr_columns:
                db.execute("ALTER TABLE cdr ADD COLUMN source_key TEXT")
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS cdr_source_key_idx ON cdr(source_key)")
            db.execute(
                """DELETE FROM extensions
                   WHERE display_name LIKE 'Imported extension % (unverified)'
                     AND managed=0 AND secret_enc IS NULL"""
            )
            db.execute(
                "INSERT OR IGNORE INTO settings(key, value) VALUES('network', ?)",
                (json.dumps({"mode": "static", "public_ip": "", "private_ip": "", "vpn_ip": "", "local_subnets": [], "ddns_hostname": "", "transport_name": ""}),),
            )
            db.execute(
                "INSERT OR IGNORE INTO settings(key, value) VALUES('routing', ?)",
                (json.dumps({"mode": "sequential", "steps": [], "fallback": "hangup"}),),
            )
            db.execute(
                "INSERT OR IGNORE INTO settings(key, value) VALUES('business_hours', ?)",
                (json.dumps({"enabled": False, "timezone": "UTC", "start": "09:00", "end": "17:00", "days": [1, 2, 3, 4, 5]}),),
            )

    def setting(self, key: str) -> dict:
        with self.connect() as db:
            row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return json.loads(row["value"]) if row else {}

    def save_setting(self, key: str, value: dict) -> None:
        with self.connect() as db:
            db.execute(
                "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, json.dumps(value, separators=(",", ":"))),
            )

    def rows(self, query: str, params: tuple = ()) -> list[dict]:
        with self.connect() as db:
            return [dict(row) for row in db.execute(query, params).fetchall()]

    def row(self, query: str, params: tuple = ()) -> dict | None:
        with self.connect() as db:
            row = db.execute(query, params).fetchone()
        return dict(row) if row else None
