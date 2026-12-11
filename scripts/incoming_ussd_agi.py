#!/usr/bin/env python3
"""Forward chan_dongle USSD responses to the local PBIX API."""

from __future__ import annotations

import json
import os
import sys
from urllib.error import URLError
from urllib.request import Request, urlopen

ENV_FILE = os.getenv("PBIX_ENV_FILE", "/etc/pbix-dashboard.env")
HOOK_URL = os.getenv("PBIX_USSD_HOOK_URL", "http://127.0.0.1:8000/api/hooks/incoming-ussd")


def read_hook_token() -> str:
    token = os.getenv("PBIX_HOOK_TOKEN", "")
    if token:
        return token
    try:
        with open(ENV_FILE, encoding="utf-8") as file:
            for line in file:
                key, separator, value = line.partition("=")
                if separator and key.strip() == "PBIX_HOOK_TOKEN":
                    return value.strip().strip("\"'")
    except OSError as exc:
        raise RuntimeError(f"Unable to read PBIX hook credentials from {ENV_FILE}") from exc
    raise RuntimeError("PBIX_HOOK_TOKEN is not configured")


def read_agi_environment() -> dict[str, str]:
    values: dict[str, str] = {}
    for line in sys.stdin:
        line = line.rstrip("\r\n")
        if not line:
            break
        key, separator, value = line.partition(":")
        if separator:
            values[key.strip().lower()] = value.strip()
    return values


def main() -> int:
    agi = read_agi_environment()
    response = agi.get("ussd_base64", "") or agi.get("agi_ussd_base64", "")
    if not response:
        print("PBIX USSD hook missing USSD_BASE64 AGI variable", file=sys.stderr)
        return 1
    payload = {
        "ussd_base64": response,
        "type": agi.get("ussd_type", "") or agi.get("agi_ussd_type", ""),
        "device": agi.get("donglename", "") or agi.get("agi_donglename", "") or "dongle0",
    }
    try:
        request = Request(
            HOOK_URL,
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "X-Hook-Token": read_hook_token()},
            method="POST",
        )
        with urlopen(request, timeout=5) as response:
            if not 200 <= response.status < 300:
                print(f"PBIX USSD hook returned HTTP {response.status}", file=sys.stderr)
                return 1
    except (RuntimeError, URLError, TimeoutError) as exc:
        print(f"PBIX USSD hook delivery failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
