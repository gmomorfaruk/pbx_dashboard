from __future__ import annotations

import csv
import hashlib
import io
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .db import Database, utc_now


class CDRCSVError(Exception):
    pass


def _last_complete_record_end(data: bytes) -> int:
    quoted = False
    boundary = 0
    index = 0
    while index < len(data):
        byte = data[index]
        if byte == ord('"'):
            if quoted and index + 1 < len(data) and data[index + 1] == ord('"'):
                index += 2
                continue
            quoted = not quoted
        elif byte == ord("\n") and not quoted:
            boundary = index + 1
        index += 1
    return boundary


def _started_at(value: str, timezone_mode: str) -> str:
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise CDRCSVError(f"Invalid CDR start time: {value!r}") from exc

    if parsed.tzinfo is None:
        if timezone_mode == "utc":
            parsed = parsed.replace(tzinfo=timezone.utc)
        elif timezone_mode == "local":
            parsed = parsed.astimezone()
        else:
            raise CDRCSVError("PBIX_CDR_CSV_TIMEZONE must be 'local' or 'utc'")
    return parsed.astimezone(timezone.utc).isoformat()


def _direction(context: str, destination: str) -> str:
    normalized_context = context.lower()
    if any(marker in normalized_context for marker in ("from-gsm", "from-trunk", "from-pstn", "from-external")):
        return "inbound"
    if any(marker in normalized_context for marker in ("outbound", "to-gsm", "to-dongle")):
        return "outbound"
    digits = "".join(character for character in destination if character.isdigit())
    return "outbound" if len(digits) >= 7 else "internal"


def sync_cdr_csv(database: Database, path: Path, timezone_mode: str = "local") -> int:
    if timezone_mode not in {"local", "utc"}:
        raise CDRCSVError("PBIX_CDR_CSV_TIMEZONE must be 'local' or 'utc'")
    source_path = path.resolve()
    try:
        source = source_path.open("rb")
    except OSError as exc:
        raise CDRCSVError(f"Could not open Asterisk CDR CSV at {source_path}: {exc}") from exc

    with source:
        file_stat = source.fileno()
        stat = os.fstat(file_stat)
        with database.connect() as db:
            state = db.execute(
                "SELECT device, inode, offset FROM cdr_csv_import_state WHERE path=?",
                (str(source_path),),
            ).fetchone()
            offset = 0
            if state and state["device"] == stat.st_dev and state["inode"] == stat.st_ino and state["offset"] <= stat.st_size:
                offset = state["offset"]

            source.seek(offset)
            chunk = source.read()
            complete = chunk[:_last_complete_record_end(chunk)]
            new_offset = offset + len(complete)
            imported = 0

            if complete:
                try:
                    reader = csv.reader(io.StringIO(complete.decode("utf-8-sig" if offset == 0 else "utf-8", errors="replace"), newline=""))
                    for line_number, row in enumerate(reader, start=1):
                        if not row or all(not field.strip() for field in row):
                            continue
                        if len(row) < 15:
                            raise CDRCSVError(f"Malformed Asterisk CDR CSV row {line_number}: expected at least 15 columns")
                        try:
                            duration = int(row[13] or row[12] or 0)
                        except ValueError as exc:
                            raise CDRCSVError(f"Malformed duration in Asterisk CDR CSV row {line_number}") from exc

                        started_at = _started_at(row[9], timezone_mode)
                        caller = row[1].strip()
                        destination = row[2].strip()
                        disposition = row[14].strip().upper()
                        source_key = hashlib.sha256(
                            json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                        ).hexdigest()
                        cursor = db.execute(
                            """INSERT OR IGNORE INTO cdr
                               (started_at, caller, destination, direction, duration_seconds, disposition, source_key)
                               VALUES (?, ?, ?, ?, ?, ?, ?)""",
                            (
                                started_at,
                                caller,
                                destination,
                                _direction(row[3], destination),
                                duration,
                                disposition,
                                source_key,
                            ),
                        )
                        imported += cursor.rowcount
                except csv.Error as exc:
                    raise CDRCSVError(f"Could not parse Asterisk CDR CSV near line {reader.line_num}: {exc}") from exc

            db.execute(
                """INSERT INTO cdr_csv_import_state(path, device, inode, offset, updated_at)
                   VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(path) DO UPDATE SET
                       device=excluded.device, inode=excluded.inode,
                       offset=excluded.offset, updated_at=excluded.updated_at""",
                (str(source_path), stat.st_dev, stat.st_ino, new_offset, utc_now()),
            )
            return imported
