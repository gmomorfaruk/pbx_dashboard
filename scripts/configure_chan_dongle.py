#!/usr/bin/env python3
"""Apply PBIX's conservative chan_dongle defaults without replacing device settings."""

from __future__ import annotations

import os
import grp
import re
import shutil
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

OPTIONS = {
    "context": "pbix-incoming",
    "resetdongle": "no",
    "smsaspdu": "yes",
    "disablesms": "no",
}


def update_section(lines: list[str], start: int, end: int, options: dict[str, str]) -> list[str]:
    present: set[str] = set()
    for index in range(start + 1, end):
        match = re.match(r"^(\s*)([A-Za-z0-9_]+)(\s*=\s*)([^;#]*)(.*)$", lines[index])
        if not match:
            continue
        key = match.group(2).casefold()
        if key in options:
            trailing_space = match.group(4)[len(match.group(4).rstrip()):]
            lines[index] = (
                f"{match.group(1)}{match.group(2)}{match.group(3)}"
                f"{options[key]}{trailing_space}{match.group(5)}"
            )
            present.add(key)
    missing = [f"{key}={value}" for key, value in options.items() if key not in present]
    return [*lines[:end], *missing, *lines[end:]]


def configure(path: Path) -> bool:
    if path.is_symlink():
        raise RuntimeError(f"Refusing to edit symlinked chan_dongle config: {path}")
    original = path.read_text(encoding="utf-8") if path.exists() else "[general]\n\n[defaults]\n"
    lines = original.splitlines()
    sections: list[tuple[str, int, int]] = []
    for index, line in enumerate(lines):
        match = re.match(r"^\s*\[([^\]]+)\]", line)
        if match:
            if sections:
                name, start, _ = sections[-1]
                sections[-1] = (name, start, index)
            sections.append((match.group(1).strip().casefold(), index, len(lines)))
    if not any(name == "defaults" for name, _, _ in sections):
        if lines and lines[-1].strip():
            lines.append("")
        lines.extend(["[defaults]"])
        sections.append(("defaults", len(lines) - 1, len(lines)))

    targets = [
        (name, start, end)
        for name, start, end in sections
        if name == "defaults"
        or (
            name not in {"general", "defaults"}
            and any(
                re.match(r"^\s*(audio|data|imei|imsi)\s*=", line, re.IGNORECASE)
                for line in lines[start + 1:end]
            )
        )
    ]
    for _, start, end in reversed(targets):
        lines = update_section(lines, start, end, OPTIONS)
    updated = "\n".join(lines).rstrip() + "\n"
    if updated == original:
        print(f"chan_dongle defaults already configured: {path}")
        return False

    path.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    backup = path.with_name(f"{path.name}.{stamp}.bak")
    if path.exists():
        shutil.copy2(path, backup)
        backup.chmod(0o600)
        file_stat = path.stat()
    else:
        file_stat = None

    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as temporary:
            temporary.write(updated)
            temporary.flush()
            os.fsync(temporary.fileno())
        os.chmod(temporary_name, stat.S_IMODE(file_stat.st_mode) if file_stat else 0o640)
        if file_stat:
            os.chown(temporary_name, file_stat.st_uid, file_stat.st_gid)
        else:
            os.chown(temporary_name, 0, grp.getgrnam("asterisk").gr_gid)
        os.replace(temporary_name, path)
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)
    print(f"Configured chan_dongle safe defaults in {path}" + (f"; backup: {backup}" if file_stat else ""))
    return True


if __name__ == "__main__":
    config_path = Path(sys.argv[1] if len(sys.argv) > 1 else "/etc/asterisk/dongle.conf")
    try:
        configure(config_path)
    except (OSError, RuntimeError) as exc:
        print(f"Could not configure chan_dongle: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
