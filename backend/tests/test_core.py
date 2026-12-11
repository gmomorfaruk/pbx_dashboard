from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from cryptography.fernet import Fernet

from pbix_server.ami import AMIError
from pbix_server.asterisk import AsteriskConfig, ConfigError, parse_custom_pjsip_endpoints
from pbix_server.config import Settings
from pbix_server.db import Database, utc_now
from pbix_server.security import Security


class FakeAMI:
    def __init__(self) -> None:
        self.commands: list[str] = []
        self.actions: list[tuple[str, dict[str, str]]] = []
        self.fail_next = False

    async def command(self, command: str) -> str:
        self.commands.append(command)
        if self.fail_next:
            self.fail_next = False
            raise AMIError("test AMI failure")
        return "success"

    async def action(self, action: str, **fields: str) -> dict[str, str]:
        self.actions.append((action, fields))
        return {"Response": "Success"}


class SecurityTests(unittest.TestCase):
    def test_signed_session_round_trip_and_tamper_rejection(self) -> None:
        security = Security("test-session-secret", Fernet.generate_key().decode(), "admin", "password")
        token = security.issue_session("admin")
        self.assertTrue(security.verify_session(token))
        self.assertFalse(security.verify_session(token + "tampered"))
        self.assertFalse(security.verify_session(None))

    def test_sip_secret_is_encrypted_and_recovered(self) -> None:
        security = Security("session", Fernet.generate_key().decode(), "admin", "password")
        encrypted = security.encrypt_secret("a-long-random-secret")
        self.assertNotEqual(encrypted, "a-long-random-secret")
        self.assertEqual(security.decrypt_secret(encrypted), "a-long-random-secret")

    def test_fresh_database_has_no_extensions_and_reconciles_old_placeholder_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            database = Database(Path(temp_dir) / "fresh.db")
            database.initialize()
            self.assertEqual(database.rows("SELECT number FROM extensions"), [])
            with database.connect() as db:
                for number in ("101", "102", "103"):
                    db.execute(
                        """INSERT INTO extensions(number, display_name, managed, created_at)
                           VALUES(?,?,0,?)""",
                        (number, f"Imported extension {number} (unverified)", utc_now()),
                    )
                db.execute(
                    """INSERT INTO extensions(number, display_name, managed, created_at)
                       VALUES('201','Real operator extension',0,?)""",
                    (utc_now(),),
                )
            database.initialize()
            self.assertEqual(
                database.rows("SELECT number FROM extensions ORDER BY number"),
                [{"number": "201"}],
            )


class AsteriskConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        root = Path(self.temp.name)
        self.asterisk_dir = root / "asterisk"
        self.backup_dir = root / "backups"
        self.asterisk_dir.mkdir()
        (self.asterisk_dir / "pjsip.conf").write_text("[global]\ntype=global\n")
        (self.asterisk_dir / "extensions.conf").write_text("[internal]\nexten => 101,1,NoOp(existing)\n[from-gsm]\nexten => s,1,NoOp(existing)\n")
        self.settings = Settings(
            db_path=root / "dashboard.db",
            cdr_csv_path=root / "Master.csv",
            cdr_csv_timezone="utc",
            recordings_dir=root / "recordings",
            asterisk_dir=self.asterisk_dir,
            pjsip_custom_path=self.asterisk_dir / "pjsip_custom.conf",
            backup_dir=self.backup_dir,
            ami_host="127.0.0.1",
            ami_port=5038,
            ami_username="",
            ami_password="",
            admin_username="admin",
            admin_password="",
            demo_mode=False,
            session_secret="session",
            secret_key=Fernet.generate_key().decode(),
            hook_token="hook",
            config_write_enabled=True,
            endpoint_create_enabled=False,
            live_actions_enabled=False,
            sms_send_enabled=False,
            reload_enabled=False,
            public_ip="",
            private_ip="",
            vpn_ip="",
            local_subnets=[],
            public_base_url="http://127.0.0.1:8000",
            webhook_url="",
            webhook_token="",
            session_cookie_secure=False,
        )
        self.db = Database(self.settings.db_path)
        self.db.initialize()
        self.security = Security(self.settings.session_secret, self.settings.secret_key, "admin", "password")
        with self.db.connect() as db:
            for number in ("101", "104"):
                db.execute(
                    """INSERT INTO extensions(number, display_name, secret_enc, managed, created_at)
                       VALUES(?,?,?,?,?)""",
                    (
                        number,
                        f"Test extension {number}",
                        self.security.encrypt_secret("a-sufficient-test-secret"),
                        0,
                        utc_now(),
                    ),
                )
        self.ami = FakeAMI()
        self.compiler = AsteriskConfig(self.settings, self.db, self.security, self.ami)  # type: ignore[arg-type]

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _add_user(self, number: str, department_id: int) -> None:
        with self.db.connect() as db:
            db.execute(
                """INSERT INTO extensions(number, display_name, secret_enc, codecs, department_id, priority, managed, created_at)
                   VALUES(?,?,?,?,?,?,1,?)""",
                (number, f"User {number}", self.security.encrypt_secret("sufficiently-long-passphrase"), json.dumps(["ulaw"]), department_id, 1, utc_now()),
            )

    def test_endpoint_sync_writes_only_managed_include_and_snapshots_files(self) -> None:
        asyncio.run(self.compiler.apply_transport("203.0.113.10", ["192.168.1.0/24"], "pbix-transport-udp"))
        with self.db.connect() as db:
            db.execute("UPDATE extensions SET secret_enc=?, managed=1 WHERE number='101'", (self.security.encrypt_secret("a-strong-imported-secret"),))
        asyncio.run(self.compiler.sync_endpoints())

        generated = (self.asterisk_dir / "pjsip_users_custom.conf").read_text()
        base = (self.asterisk_dir / "pjsip.conf").read_text()
        transport = (self.asterisk_dir / "pjsip_transport_custom.conf").read_text()
        self.assertIn("rtp_symmetric=yes", generated)
        self.assertIn("force_rport=yes", generated)
        self.assertIn("rewrite_contact=yes", generated)
        self.assertIn("direct_media=no", generated)
        self.assertIn('callerid="Test extension 101" <101>', generated)
        endpoint_block, auth_and_aor = generated.split("\n[101]\ntype=auth", 1)
        self.assertNotIn("max_contacts=", endpoint_block)
        self.assertNotIn("qualify_frequency=", endpoint_block)
        self.assertIn("max_contacts=1", auth_and_aor)
        self.assertIn("remove_existing=yes", auth_and_aor)
        self.assertIn("qualify_frequency=60", auth_and_aor)
        self.assertIn('transport=pbix-transport-udp', generated)
        self.assertIn('allow_reload=yes', transport)
        self.assertIn('#include "pjsip_users_custom.conf"', base)
        self.assertIn("exten => 101,1,NoOp(existing)", (self.asterisk_dir / "extensions.conf").read_text())
        self.assertEqual(len(list(self.backup_dir.glob("*.bak"))), 4)
        self.assertEqual(self.ami.commands, ["pjsip reload", "pjsip reload"])

    def test_endpoint_creation_flag_does_not_enable_other_config_writes(self) -> None:
        settings = Settings(**{
            **self.settings.__dict__,
            "config_write_enabled": False,
            "endpoint_create_enabled": True,
        })
        compiler = AsteriskConfig(settings, self.db, self.security, self.ami)  # type: ignore[arg-type]
        asyncio.run(compiler.sync_endpoints(endpoint_create=True))
        self.assertTrue((self.asterisk_dir / "pjsip_users_custom.conf").is_file())
        with self.assertRaises(ConfigError):
            asyncio.run(compiler.apply_transport("203.0.113.10", ["192.168.1.0/24"], "pbix-transport-udp"))

    def test_sequential_routing_keeps_gsm_base_context_and_orders_users(self) -> None:
        with self.db.connect() as db:
            cursor = db.execute("INSERT INTO departments(name, created_at) VALUES('Support', ?)", (utc_now(),))
            department_id = cursor.lastrowid
        self._add_user("111", department_id)
        self._add_user("112", department_id)
        asyncio.run(self.compiler.sync_routes({
            "mode": "sequential",
            "steps": [{"type": "department", "department_id": department_id, "timeout": 12}],
            "fallback": "busy",
        }))
        generated = (self.asterisk_dir / "extensions_custom.conf").read_text()
        base = (self.asterisk_dir / "extensions.conf").read_text()
        self.assertIn("DB(groups/", generated)
        self.assertIn("Dial(PJSIP/${PBIX_EXT},12)", generated)
        self.assertIn("PJSIP_DIAL_CONTACTS(${PBIX_EXT})", generated)
        self.assertIn('DEVICE_STATE(PJSIP/${PBIX_EXT})', generated)
        self.assertIn("Busy(5)", generated)
        self.assertIn("[pbix-sms-hook]", generated)
        self.assertIn("[pbix-ussd-hook]", generated)
        self.assertIn("[pbix-incoming]", generated)
        self.assertIn("MixMonitor(", generated)
        self.assertIn("[from-gsm]", base)
        self.assertNotIn("[pbix-from-gsm]", base)

    def test_empty_department_route_still_reads_dynamic_astdb_slots(self) -> None:
        with self.db.connect() as db:
            group_id = db.execute(
                "INSERT INTO departments(name, created_at) VALUES('Empty group', ?)", (utc_now(),)
            ).lastrowid
        asyncio.run(self.compiler.sync_routes({
            "mode": "sequential",
            "steps": [{"type": "department", "department_id": group_id, "timeout": 12}],
            "fallback": "hangup",
        }))
        generated = (self.asterisk_dir / "extensions_custom.conf").read_text()
        self.assertIn(f"DB(groups/{group_id}/prio1)", generated)
        self.assertIn("PJSIP_DIAL_CONTACTS(${PBIX_EXT})", generated)

    def test_dynamic_dns_updates_transport_and_dns_manager_together(self) -> None:
        asyncio.run(self.compiler.apply_transport(
            "pbx.example.test",
            ["192.168.10.0/24"],
            "pbix-transport-udp",
            ddns_hostname="pbx.example.test",
        ))
        transport = (self.asterisk_dir / "pjsip_transport_custom.conf").read_text()
        dnsmgr = (self.asterisk_dir / "dnsmgr.conf").read_text()
        self.assertIn("external_media_address=pbx.example.test", transport)
        self.assertIn("external_signaling_address=pbx.example.test", transport)
        self.assertIn("allow_reload=yes", transport)
        self.assertIn("enable=yes", dnsmgr)
        self.assertEqual(self.ami.commands, ["dnsmgr reload", "pjsip reload"])

    def test_simultaneous_routing_is_rejected(self) -> None:
        with self.assertRaises(ConfigError):
            asyncio.run(self.compiler.sync_routes({
                "mode": "simultaneous",
                "steps": [{"type": "user", "extension": "101", "timeout": 20}],
                "fallback": "hangup",
            }))

    def test_schedule_compiles_business_and_after_hours_branches(self) -> None:
        asyncio.run(self.compiler.sync_routes({
            "mode": "sequential",
            "steps": [{"type": "user", "extension": "101", "timeout": 20}],
            "fallback": "hangup",
            "business_hours": {"enabled": True, "start": "09:00", "end": "17:00", "timezone": "UTC", "days": [1, 2, 3, 4, 5]},
            "after_hours_steps": [{"type": "user", "extension": "104", "timeout": 10}],
            "after_hours_fallback": "busy",
        }))
        generated = (self.asterisk_dir / "extensions_custom.conf").read_text()
        self.assertIn("GotoIfTime(09:00-17:00,mon-fri,*,*,UTC?business:afterhours)", generated)
        self.assertIn("same => n(afterhours)", generated)
        self.assertIn("Dial(PJSIP/104,10)", generated)
        self.assertIn("same => n(business)", generated)
        self.assertIn("Dial(PJSIP/101,20)", generated)

    def test_custom_pjsip_parser_discovers_only_numeric_endpoint_sections(self) -> None:
        endpoints = parse_custom_pjsip_endpoints(
            """[201]
type=endpoint
callerid="Billing desk" <201>
[provider]
type=endpoint
[202]
type=auth
[203]
type=endpoint
"""
        )
        self.assertEqual(endpoints, {"201": "Billing desk", "203": "PJSIP endpoint 203"})

    def test_group_priorities_clear_stale_slots_and_active_group(self) -> None:
        with self.db.connect() as db:
            group_id = db.execute(
                "INSERT INTO departments(name, created_at) VALUES('Routing', ?)", (utc_now(),)
            ).lastrowid
        self._add_user("211", group_id)
        self._add_user("212", group_id)
        with self.db.connect() as db:
            db.execute("UPDATE extensions SET available=0 WHERE number='211'")
        asyncio.run(self.compiler.sync_group_priorities(group_id))
        self.assertIn(
            ("DBDelTree", {"Family": "groups", "KeyTree": f"{group_id}/prio"}),
            self.ami.actions,
        )
        self.assertIn(
            ("DBPut", {"Family": "groups", "Key": f"{group_id}/prio2", "Val": "212"}),
            self.ami.actions,
        )
        self.assertIn(
            ("DBPut", {"Family": "routing", "Key": "active_group", "Val": str(group_id)}),
            self.ami.actions,
        )
        self.ami.actions.clear()
        asyncio.run(self.compiler.sync_group_priorities(None, (group_id,)))
        self.assertIn(
            ("DBDelTree", {"Family": "groups", "KeyTree": f"{group_id}/prio"}),
            self.ami.actions,
        )
        self.assertIn(("DBDel", {"Family": "routing", "Key": "active_group"}), self.ami.actions)

    def test_failed_ami_reload_restores_existing_files_and_removes_new_include(self) -> None:
        original_pjsip = (self.asterisk_dir / "pjsip.conf").read_text()
        self.ami.fail_next = True
        with self.assertRaises(AMIError):
            asyncio.run(self.compiler.apply_transport("203.0.113.8", ["192.168.10.0/24"], "pbix-transport-udp"))
        self.assertEqual((self.asterisk_dir / "pjsip.conf").read_text(), original_pjsip)
        self.assertFalse((self.asterisk_dir / "pjsip_transport_custom.conf").exists())
        self.assertEqual(self.ami.commands, ["pjsip reload", "pjsip reload"])

    def test_config_writes_are_gated_and_bad_addresses_rejected(self) -> None:
        disabled = Settings(**{**self.settings.__dict__, "config_write_enabled": False})
        blocked = AsteriskConfig(disabled, self.db, self.security, self.ami)  # type: ignore[arg-type]
        with self.assertRaises(ConfigError):
            asyncio.run(blocked.apply_transport("203.0.113.3", ["10.0.0.0/8"], "pbix-transport-udp"))
        with self.assertRaises(ConfigError):
            asyncio.run(self.compiler.apply_transport("not-an-ip", ["10.0.0.0/8"], "pbix-transport-udp"))
        self.assertFalse((self.asterisk_dir / "pjsip_transport_custom.conf").exists())

    def test_missing_base_config_fails_before_initializing_include(self) -> None:
        (self.asterisk_dir / "pjsip.conf").unlink()
        with self.assertRaises(ConfigError):
            asyncio.run(self.compiler.apply_transport("203.0.113.3", ["10.0.0.0/8"], "pbix-transport-udp"))
        self.assertFalse((self.asterisk_dir / "pjsip_transport_custom.conf").exists())


if __name__ == "__main__":
    unittest.main()
