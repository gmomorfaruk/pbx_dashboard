from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .db import Database, utc_now


DEMO_CHANNELS = [
    "PJSIP/101-000001a1!internal!8801700000101!1!Up!Dial!PJSIP/103!20",
    "Dongle/dongle0-0100002!from-gsm!s!1!Ring!Dial!PJSIP/104!8",
]

DEMO_DONGLE_STATUS = """ID         Group State      RSSI  Mode  Provider        Model
dongle0    0     Free       24    3G    Demo Mobile     Huawei E1550
  IMEI: 000000000000000
  IMSI: 000000000000000"""

DEMO_COUNTRY_CALLERS = [
    ("+12025550101", "North America"),
    ("+12025550102", "North America"),
    ("+447700900101", "United Kingdom"),
    ("+447700900102", "United Kingdom"),
    ("+8801700000101", "Bangladesh"),
    ("+8801700000102", "Bangladesh"),
    ("+919876543210", "India"),
]


def seed_demo_database(database: Database) -> None:
    with database.connect() as db:
        if db.execute("SELECT 1 FROM settings WHERE key='demo_seeded'").fetchone():
            return

        db.execute("INSERT OR IGNORE INTO departments(name, created_at) VALUES('Support', ?)", (utc_now(),))
        db.execute("INSERT OR IGNORE INTO departments(name, created_at) VALUES('Sales', ?)", (utc_now(),))
        support_id = db.execute("SELECT id FROM departments WHERE name='Support'").fetchone()["id"]
        sales_id = db.execute("SELECT id FROM departments WHERE name='Sales'").fetchone()["id"]

        demo_extensions = [
            ("101", "Support desk", support_id, 1),
            ("103", "Sales desk", sales_id, 1),
            ("104", "Support backup", support_id, 2),
            ("105", "Sales backup", sales_id, 2),
            ("106", "Billing desk", None, 1),
        ]
        for number, name, department_id, priority in demo_extensions:
            db.execute(
                """INSERT INTO extensions(number, display_name, secret_enc, department_id, priority, managed, created_at)
                   VALUES(?,?,NULL,?,?,0,?)
                   ON CONFLICT(number) DO UPDATE SET display_name=excluded.display_name,
                       department_id=excluded.department_id, priority=excluded.priority, managed=0""",
                (number, name, department_id, priority, utc_now()),
            )

        now = datetime.now(timezone.utc)
        dispositions = ["ANSWERED", "ANSWERED", "NO ANSWER", "ANSWERED", "BUSY", "ANSWERED"]
        for day_offset in range(30):
            daily_count = 2 + (day_offset * 7) % 9
            for index in range(daily_count):
                caller, _ = DEMO_COUNTRY_CALLERS[(day_offset + index * 2) % len(DEMO_COUNTRY_CALLERS)]
                direction = "inbound" if index % 4 != 0 else "outbound"
                if direction == "outbound":
                    caller, destination = "101", "+8801700000101"
                else:
                    destination = ["101", "103", "104", "105", "106"][index % 5]
                hour = (day_offset * 5 + index * 3) % 24
                started = (now - timedelta(days=day_offset)).replace(
                    hour=hour, minute=(index * 11) % 60, second=0, microsecond=0
                )
                disposition = dispositions[(day_offset + index) % len(dispositions)]
                duration = 0 if disposition != "ANSWERED" else 35 + ((day_offset * 19 + index * 31) % 480)
                db.execute(
                    """INSERT INTO cdr(started_at, caller, destination, direction, duration_seconds, disposition)
                       VALUES(?,?,?,?,?,?)""",
                    (started.isoformat(), caller, destination, direction, duration, disposition),
                )

        demo_messages = [
            ("+12025550101", "inbound", "Hello, I need help with my order.", "open"),
            ("+447700900101", "inbound", "Could someone call me back?", "open"),
            ("+8801700000101", "outbound", "Your support request has been updated.", "closed"),
        ]
        for number, direction, message, status in demo_messages:
            db.execute(
                """INSERT INTO messages(thread_id, direction, phone_number, message, source, status, created_at)
                   VALUES(?,?,?,?,?,?,?)""",
                (number, direction, number, message, "demo", status, utc_now()),
            )
        db.execute("INSERT INTO settings(key, value) VALUES('demo_seeded', 'true')")


def demo_backup_list() -> list[dict]:
    now = datetime.now(timezone.utc).timestamp()
    return [
        {"name": "pjsip.conf.20261201T090000Z.bak", "size": 2048, "modified": now - 86400},
        {"name": "extensions.conf.20261130T160000Z.bak", "size": 1536, "modified": now - 2 * 86400},
    ]
