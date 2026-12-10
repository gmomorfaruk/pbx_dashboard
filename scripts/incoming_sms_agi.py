#!/usr/bin/env python3
"""Safely forward chan_dongle SMS data to the local PBIX API."""

from __future__ import annotations

import json
import os
import sys
from urllib.error import URLError
from urllib.request import Request, urlopen

ENV_FILE = os.getenv("PBIX_ENV_FILE", "/etc/pbix-dashboard.env")
HOOK_URL = os.getenv("PBIX_SMS_HOOK_URL", "http://127.0.0.1:8000/api/hooks/incoming-sms")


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
    caller = agi.get("agi_callerid", "")
    sms_base64 = agi.get("sms_base64", "") or agi.get("agi_sms_base64", "")
    if not caller or not sms_base64:
        print("PBIX SMS hook missing caller or SMS_BASE64 AGI variable", file=sys.stderr)
        return 1
    try:
        token = read_hook_token()
        body = json.dumps({"from": caller, "sms_base64": sms_base64}).encode()
        request = Request(
            HOOK_URL,
            data=body,
            headers={"Content-Type": "application/json", "X-Hook-Token": token},
            method="POST",
        )
        with urlopen(request, timeout=5) as response:
            if not 200 <= response.status < 300:
                print(f"PBIX SMS hook returned HTTP {response.status}", file=sys.stderr)
                return 1
    except (RuntimeError, URLError, TimeoutError) as exc:
        print(f"PBIX SMS hook delivery failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
