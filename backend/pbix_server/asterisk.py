from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .ami import AMIClient
from .config import Settings
from .db import Database
from .security import Security


class ConfigError(RuntimeError):
    pass


EXTENSION_RE = re.compile(r"^[0-9]{2,8}$")
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
CODECS = {"ulaw", "alaw", "opus"}


class AsteriskConfig:
    def __init__(self, settings: Settings, db: Database, security: Security, ami: AMIClient):
        self.settings, self.db, self.security, self.ami = settings, db, security, ami

    def _require_write_enabled(self, *, endpoint_create: bool = False) -> None:
        if self.settings.demo_mode:
            raise ConfigError("Asterisk config writes are disabled in demo mode")
        if endpoint_create and not self.settings.endpoint_create_enabled:
            raise ConfigError("SIP endpoint creation is disabled; set PBIX_ENDPOINT_CREATE_ENABLED=1 after reviewing the target system")
        if not endpoint_create and not self.settings.config_write_enabled:
            raise ConfigError("Asterisk config writes are disabled; set PBIX_CONFIG_WRITE_ENABLED=1 after reviewing the target system")

    def _backup(self, path: Path) -> Path:
        self.settings.backup_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        backup = self.settings.backup_dir / f"{path.name}.{stamp}.bak"
        if path.exists():
            backup.write_bytes(path.read_bytes())
            backup.chmod(0o600)
        else:
            backup.write_bytes(b"")
            backup.chmod(0o600)
            backup.with_suffix(backup.suffix + ".absent").write_text("The file did not exist before this write.\n")
            backup.with_suffix(backup.suffix + ".absent").chmod(0o600)
        return backup

    def _atomic_write(self, path: Path, content: str, *, endpoint_create: bool = False) -> Path:
        self._require_write_enabled(endpoint_create=endpoint_create)
        path.parent.mkdir(parents=True, exist_ok=True)
        backup = self._backup(path)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as file:
                file.write(content)
                file.flush()
                os.fsync(file.fileno())
            mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o640
            os.chmod(tmp_name, mode)
            os.replace(tmp_name, path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        return backup

    def _include_change(self, base_name: str, include_name: str) -> tuple[Path, str] | None:
        base = self.settings.asterisk_dir / base_name
        if not base.is_file():
            raise ConfigError(f"{base} does not exist; refusing to initialize includes against an unverified Asterisk installation")
        content = base.read_text(encoding="utf-8")
        if any(re.fullmatch(rf'\s*#include\s+"?{re.escape(include_name)}"?\s*', line) for line in content.splitlines()):
            return None
        directive = f'#include "{include_name}"'
        return base, content.rstrip() + "\n\n" + directive + "\n"

    def _validate_generated_config(self, content: str, dialplan: bool = False) -> None:
        for line_number, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith((";", "#")):
                continue
            if "\x00" in line or "\r" in line:
                raise ConfigError(f"Invalid control character in generated config at line {line_number}")
            if stripped.startswith("["):
                if not re.fullmatch(r"\[[A-Za-z0-9_.-]+\](?:\(\+\))?", stripped):
                    raise ConfigError(f"Invalid section header in generated config at line {line_number}")
            elif dialplan:
                if not re.match(r"^(?:exten\s*=>|same\s*=>|include\s*=>)\s*.+$", stripped):
                    raise ConfigError(f"Invalid dialplan statement at line {line_number}")
            elif "=" not in stripped:
                raise ConfigError(f"Invalid Asterisk option at line {line_number}")

    def _restore_backup(self, target: Path, backup: Path, *, endpoint_create: bool = False) -> None:
        if backup.with_suffix(backup.suffix + ".absent").is_file():
            target.unlink(missing_ok=True)
        else:
            self._atomic_write(target, backup.read_text(encoding="utf-8"), endpoint_create=endpoint_create)

    async def _write_and_reload(
        self, changes: list[tuple[Path, str]], command: str, *, endpoint_create: bool = False
    ) -> None:
        backups: list[tuple[Path, Path]] = []
        try:
            for path, content in changes:
                backups.append((path, self._atomic_write(path, content, endpoint_create=endpoint_create)))
            output = await self.ami.command(command)
            if re.search(r"\b(error|failed|unable|no such command)\b", output, re.IGNORECASE):
                raise ConfigError(f"Asterisk reported a reload error: {output[:500]}")
        except Exception as exc:
            rollback_errors: list[str] = []
            for path, backup in reversed(backups):
                try:
                    self._restore_backup(path, backup, endpoint_create=endpoint_create)
                except Exception as rollback_error:
                    rollback_errors.append(str(rollback_error))
            if backups:
                try:
                    await self.ami.command(command)
                except Exception as rollback_error:
                    rollback_errors.append(str(rollback_error))
            if rollback_errors:
                raise ConfigError(f"Apply failed ({exc}); rollback/reload also reported: {'; '.join(rollback_errors)}") from exc
            raise

    async def apply_transport(self, public_ip: str | None, subnets: list[str], transport_name: str) -> str:
        self._require_write_enabled()
        if not NAME_RE.fullmatch(transport_name):
            raise ConfigError("Transport name contains unsupported characters")
        try:
            normalized_ip = str(ipaddress.ip_address(public_ip)) if public_ip else ""
            normalized_subnets = [str(ipaddress.ip_network(item, strict=False)) for item in subnets]
        except ValueError as exc:
            raise ConfigError(f"Invalid IP address or local subnet: {exc}") from exc
        if not normalized_ip and not normalized_subnets:
            raise ConfigError("Enter a public IP address and/or at least one local subnet")
        options = [
            f"[{transport_name}]",
            "type=transport",
            "protocol=udp",
            "allow_reload=no",
        ]
        if normalized_ip:
            options += [f"external_media_address={normalized_ip}", f"external_signaling_address={normalized_ip}"]
        options.extend(f"local_net={network}" for network in normalized_subnets)
        target = self.settings.asterisk_dir / "pjsip_transport_custom.conf"
        content = "\n".join(options) + "\n"
        self._validate_generated_config(content)
        changes = [(target, content)]
        include_change = self._include_change("pjsip.conf", target.name)
        if include_change:
            changes.append(include_change)
        await self._write_and_reload(changes, "pjsip reload")
        return str(target)

    async def apply_ddns(self, hostname: str, enabled: bool) -> str:
        self._require_write_enabled()
        if enabled and not re.fullmatch(r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", hostname):
            raise ConfigError("Enter a valid DDNS hostname")
        target = self.settings.asterisk_dir / "dnsmgr.conf"
        previous = target.read_text(encoding="utf-8") if target.exists() else ""
        lines = previous.splitlines()
        if not any(line.strip().lower() == "[general]" for line in lines):
            lines += ["", "[general]"]
        general = next(i for i, line in enumerate(lines) if line.strip().lower() == "[general]")
        end = next((i for i in range(general + 1, len(lines)) if lines[i].strip().startswith("[")), len(lines))
        section = lines[general + 1:end]
        section = [line for line in section if not re.match(r"(?i)^\s*(enable|refreshinterval)\s*=", line)]
        lines[general + 1:end] = [f"enable={'yes' if enabled else 'no'}", "refreshinterval=60", *section]
        content = "\n".join(lines).rstrip() + "\n"
        self._validate_generated_config(content)
        await self._write_and_reload([(target, content)], "dnsmgr reload")
        return str(target)

    async def sync_endpoints(self, *, endpoint_create: bool = False) -> str:
        self._require_write_enabled(endpoint_create=endpoint_create)
        rows = self.db.rows(
            "SELECT number, display_name, secret_enc, codecs, max_contacts, qualify_frequency, managed FROM extensions WHERE managed=1 ORDER BY number"
        )
        blocks = ["; Generated by PBIX Server. Do not edit by hand."]
        for row in rows:
            if not row["secret_enc"]:
                raise ConfigError(f"Extension {row['number']} has no stored SIP secret; save its credentials before generating config")
            number = row["number"]
            if not EXTENSION_RE.fullmatch(number):
                raise ConfigError(f"Invalid extension number in database: {number}")
            secret = self.security.decrypt_secret(row["secret_enc"])
            if any(char in secret for char in "\r\n"):
                raise ConfigError(f"Invalid SIP secret stored for extension {number}")
            codecs = [item for item in json.loads(row["codecs"]) if item in CODECS]
            network = self.db.setting("network")
            transport_name = network.get("transport_name") or "pbix-transport-udp"
            transport_file = self.settings.asterisk_dir / "pjsip_transport_custom.conf"
            transport_configured = transport_file.exists() and re.search(
                rf"(?m)^\[{re.escape(transport_name)}\]\s*$", transport_file.read_text(encoding="utf-8")
            )
            blocks.extend([
                f"\n[{number}]",
                "type=endpoint",
                "context=internal",
                f"callerid={row['display_name']} <{number}>",
                "disallow=all",
                *(f"allow={codec}" for codec in codecs),
                "auth=" + number,
                "aors=" + number,
                "rtp_symmetric=yes",
                "force_rport=yes",
                "rewrite_contact=yes",
                "direct_media=no",
                *([f"transport={transport_name}"] if transport_configured else []),
                f"\n[{number}]",
                "type=auth",
                "auth_type=userpass",
                f"username={number}",
                f"password={secret}",
                f"\n[{number}]",
                "type=aor",
                f"max_contacts={int(row['max_contacts'])}",
                f"qualify_frequency={int(row['qualify_frequency'])}",
            ])
        target = self.settings.asterisk_dir / "pjsip_users_custom.conf"
        content = "\n".join(blocks) + "\n"
        self._validate_generated_config(content)
        changes = [(target, content)]
        include_change = self._include_change("pjsip.conf", target.name)
        if include_change:
            changes.append(include_change)
        await self._write_and_reload(changes, "pjsip reload", endpoint_create=endpoint_create)
        return str(target)

    async def sync_routes(self, routing: dict) -> str:
        self._require_write_enabled()
        steps = routing.get("steps", [])
        if not isinstance(steps, list) or len(steps) > 30:
            raise ConfigError("Routing steps must be a list of at most 30 entries")
        lines = [
            "; Generated by PBIX Server. Route to this context from the existing from-gsm context after review.",
            "[pbix-from-gsm]",
            "exten => s,1,NoOp(PBIX inbound GSM route)",
        ]
        mode = routing.get("mode", "sequential")
        if mode not in {"sequential", "simultaneous"}:
            raise ConfigError("Routing mode must be sequential or simultaneous")
        hours = routing.get("business_hours") or {}
        enabled = hours.get("enabled", False)
        if not isinstance(enabled, bool):
            raise ConfigError("Business-hours enabled must be true or false")
        if enabled:
            start, end = hours.get("start", ""), hours.get("end", "")
            timezone = hours.get("timezone", "UTC")
            days = hours.get("days", [1, 2, 3, 4, 5])
            if not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", start) or not re.fullmatch(r"(?:[01][0-9]|2[0-3]):[0-5][0-9]", end):
                raise ConfigError("Business hours start/end must use HH:MM in 24-hour time")
            if not isinstance(days, list) or not days or any(not isinstance(day, int) or day < 1 or day > 7 for day in days):
                raise ConfigError("Business hours days must be a non-empty list of weekday numbers from 1 to 7")
            if not re.fullmatch(r"[A-Za-z0-9_+/-]{1,64}", timezone):
                raise ConfigError("Invalid business-hours timezone")
            try:
                ZoneInfo(timezone)
            except ZoneInfoNotFoundError as exc:
                raise ConfigError("Business-hours timezone is not available on this server") from exc
            weekdays = sorted(set(days))
            if weekdays != list(range(weekdays[0], weekdays[-1] + 1)):
                raise ConfigError("Business-hours days must be consecutive; use a weekday range or all days")
            weekday_names = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
            weekday_expr = "*" if weekdays == list(range(1, 8)) else (
                weekday_names[weekdays[0] - 1] if len(weekdays) == 1 else
                f"{weekday_names[weekdays[0] - 1]}-{weekday_names[weekdays[-1] - 1]}"
            )
            lines[2] = "exten => s,1,NoOp(PBIX inbound GSM route)"
            lines.append(f" same => n,GotoIfTime({start}-{end},{weekday_expr},*,*,{timezone}?business:afterhours)")
            lines.append(" same => n(afterhours),NoOp(PBIX after-hours route)")
            self._append_route(lines, routing.get("after_hours_steps", []), routing.get("after_hours_fallback", "hangup"), mode)
            lines.append(" same => n,Goto(route-end)")
            lines.append(" same => n(business),NoOp(PBIX business-hours route)")
            self._append_route(lines, steps, routing.get("fallback", "hangup"), mode)
            lines.append(" same => n,Goto(route-end)")
            lines.append(" same => n(route-end),Hangup()")
        else:
            if routing.get("ivr_enabled"):
                self._append_ivr_menu(lines, routing, mode)
            else:
                self._append_route(lines, steps, routing.get("fallback", "hangup"), mode)
        lines.extend([
            "",
            "[pbix-sms-hook]",
            "exten => sms,1,NoOp(Forward inbound dongle SMS to PBIX API)",
            " same => n,Set(AGIENV(SMS_BASE64)=${SMS_BASE64})",
            " same => n,AGI(/usr/local/lib/pbix-dashboard/incoming_sms_agi.py)",
            " same => n,Hangup()",
        ])
        target = self.settings.asterisk_dir / "extensions_custom.conf"
        content = "\n".join(lines) + "\n"
        self._validate_generated_config(content, dialplan=True)
        changes = [(target, content)]
        include_change = self._include_change("extensions.conf", target.name)
        if include_change:
            changes.append(include_change)
        await self._write_and_reload(changes, "dialplan reload")
        return str(target)

    def _append_ivr_menu(self, lines: list[str], routing: dict, mode: str) -> None:
        prompt = str(routing.get("ivr_prompt") or "pbix/ivr-menu").strip()
        invalid_prompt = str(routing.get("ivr_invalid_prompt") or "pbix/wrong-button").strip()
        if not re.fullmatch(r"[A-Za-z0-9_./-]{1,128}", prompt):
            raise ConfigError("Invalid IVR prompt sound path")
        if not re.fullmatch(r"[A-Za-z0-9_./-]{1,128}", invalid_prompt):
            raise ConfigError("Invalid IVR wrong-button sound path")
        digits = routing.get("ivr_digits") or {}
        if not isinstance(digits, dict):
            raise ConfigError("IVR digits mapping must be an object")
        lines.extend([
            " same => n,Answer()",
            f" same => n(ivr_start),Read(IVR_CHOICE,{prompt},1,,1,5)",
            ' same => n,GotoIf($["${IVR_CHOICE}"=""]?ivr_invalid)',
        ])
        for digit, rule in sorted(digits.items()):
            if not re.fullmatch(r"[0-9*#]", str(digit)):
                raise ConfigError(f"Invalid IVR digit key: {digit}")
            if not isinstance(rule, dict):
                raise ConfigError(f"IVR rule for digit {digit} must be an object")
            label = f"ivr_digit_{digit.replace('*', 'star').replace('#', 'pound')}"
            lines.append(f' same => n,GotoIf($["${IVR_CHOICE}"="{digit}"]?{label})')
        lines.extend([
            " same => n(ivr_invalid),NoOp(Wrong or unmatched IVR button)",
            f" same => n,Playback({invalid_prompt})",
            " same => n,Hangup()",
        ])
        for digit, rule in sorted(digits.items()):
            label = f"ivr_digit_{digit.replace('*', 'star').replace('#', 'pound')}"
            action = rule.get("action", "route")
            lines.append(f" same => n({label}),NoOp(IVR digit {digit} action={action})")
            if action == "hangup":
                lines.append(" same => n,Hangup()")
            elif action == "voicemail":
                lines.append(" same => n,VoiceMail(100@default,u)")
            else:
                step_list = rule.get("steps") if isinstance(rule.get("steps"), list) and rule.get("steps") else [rule]
                self._append_route(lines, step_list, rule.get("fallback", routing.get("fallback", "hangup")), mode)
            lines.append(" same => n,Hangup()")

    def _append_route(self, lines: list[str], steps: list[dict], fallback: str, mode: str) -> None:
        if not isinstance(steps, list) or len(steps) > 30:
            raise ConfigError("Each route must contain at most 30 routing steps")
        for step in steps:
            if not isinstance(step, dict):
                raise ConfigError("Each routing step must be an object")
            timeout = step.get("timeout", 15)
            if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout < 1 or timeout > 120:
                raise ConfigError("Each routing timeout must be between 1 and 120 seconds")
            endpoints = self._step_endpoints(step)
            if not endpoints:
                raise ConfigError("A routing step has no available users")
            groups = [[endpoint] for endpoint in endpoints] if mode == "sequential" else [endpoints]
            for group in groups:
                lines.append(f" same => n,Dial({'&'.join('PJSIP/' + user for user in group)},{timeout})")
        if fallback == "busy":
            lines.append(" same => n,Busy(5)")
        elif fallback == "voicemail":
            lines.append(" same => n,VoiceMail(100@default,u)")
        elif fallback == "hangup":
            lines.append(" same => n,Hangup()")
        else:
            raise ConfigError("Fallback must be hangup, busy, or voicemail")

    def _step_endpoints(self, step: dict) -> list[str]:
        with self.db.connect() as db:
            if step.get("type") == "user":
                number = str(step.get("extension", ""))
                if not EXTENSION_RE.fullmatch(number):
                    raise ConfigError("Routing step contains an invalid extension")
                row = db.execute("SELECT number FROM extensions WHERE number=? AND available=1", (number,)).fetchone()
                return [number] if row else []
            if step.get("type") == "department":
                department_id = step.get("department_id")
                users = db.execute(
                    "SELECT number FROM extensions WHERE department_id=? AND available=1 ORDER BY priority, number",
                    (department_id,),
                ).fetchall()
                return [row["number"] for row in users]
        raise ConfigError("Routing step type must be user or department")

    async def restore(self, filename: str) -> None:
        self._require_write_enabled()
        if Path(filename).name != filename or not filename.endswith(".bak"):
            raise ConfigError("Invalid backup filename")
        backup = self.settings.backup_dir / filename
        if not backup.is_file() or backup.is_symlink():
            raise ConfigError("Backup file does not exist")
        allowed = {"pjsip.conf", "extensions.conf", "dnsmgr.conf", "pjsip_transport_custom.conf", "pjsip_users_custom.conf", "extensions_custom.conf"}
        base_name = next((name for name in sorted(allowed, key=len, reverse=True) if filename.startswith(name + ".")), "")
        if not base_name:
            raise ConfigError("This backup file is not eligible for restoration")
        target = self.settings.asterisk_dir / base_name
        absent_marker = backup.with_suffix(backup.suffix + ".absent")
        previous = self._backup(target)
        command = "dnsmgr reload" if base_name == "dnsmgr.conf" else (
            "pjsip reload" if base_name.startswith("pjsip") else "dialplan reload"
        )
        try:
            if absent_marker.is_file():
                target.unlink(missing_ok=True)
            else:
                self._atomic_write(target, backup.read_text(encoding="utf-8"))
            output = await self.ami.command(command)
            if re.search(r"\b(error|failed|unable|no such command)\b", output, re.IGNORECASE):
                raise ConfigError(f"Asterisk reported a reload error: {output[:500]}")
        except Exception as exc:
            try:
                self._restore_backup(target, previous)
                await self.ami.command(command)
            except Exception as rollback_error:
                raise ConfigError(f"Restore failed ({exc}); rollback/reload also reported: {rollback_error}") from exc
            raise
