from __future__ import annotations

import asyncio
import base64
import csv
import os
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

_test_directory = tempfile.TemporaryDirectory()
os.environ.update({
    "PBIX_DB_PATH": str(Path(_test_directory.name) / "dashboard.db"),
    "PBIX_ADMIN_USERNAME": "admin",
    "PBIX_ADMIN_PASSWORD": "test-password",
    "PBIX_SESSION_SECRET": "test-session-secret",
    "PBIX_SECRET_KEY": Fernet.generate_key().decode(),
    "PBIX_HOOK_TOKEN": "test-hook",
    "PBIX_CONFIG_WRITE_ENABLED": "1",
    "PBIX_LIVE_ACTIONS_ENABLED": "0",
    "PBIX_SMS_SEND_ENABLED": "0",
    "AMI_USERNAME": "",
    "AMI_PASSWORD": "",
})

from pbix_server import main as main_module  # noqa: E402
from pbix_server.db import Database  # noqa: E402
from pbix_server.main import app  # noqa: E402


class ApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ami_command_patch = patch.object(
            main_module.ami,
            "command",
            new_callable=AsyncMock,
            side_effect=lambda command: "" if command in {"pjsip show endpoints", "pjsip show contacts"} else "success",
        )
        self.ami_action_patch = patch.object(
            main_module.ami, "action", new_callable=AsyncMock, return_value={"Response": "Success"}
        )
        self.ami_command_patch.start()
        self.ami_action_patch.start()
        self.addCleanup(self.ami_command_patch.stop)
        self.addCleanup(self.ami_action_patch.stop)
        self.client_context = TestClient(app)
        self.client = self.client_context.__enter__()
        with main_module.database.connect() as db:
            db.execute("DELETE FROM sms_campaign_recipients")
            db.execute("DELETE FROM sms_campaigns")
            db.execute("DELETE FROM messages")
            db.execute("DELETE FROM extensions")
            db.execute("DELETE FROM departments")
            db.execute("DELETE FROM settings")
            db.execute("DELETE FROM public_ip_history")
            db.execute("DELETE FROM cdr")
            db.execute("DELETE FROM cdr_csv_import_state")
            db.execute("DELETE FROM ussd_requests")
            db.execute("DELETE FROM api_keys")
        main_module.database.initialize()
        with main_module.database.connect() as db:
            db.execute(
                """INSERT INTO extensions(number, display_name, managed, created_at)
                   VALUES('101', 'Imported test endpoint', 0, ?)""",
                (main_module.utc_now(),),
            )

    def tearDown(self) -> None:
        self.client_context.__exit__(None, None, None)

    def test_authentication_and_live_extension_list(self) -> None:
        self.assertEqual(self.client.get("/api/extensions").status_code, 401)
        response = self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        self.assertEqual(response.status_code, 200)
        session = self.client.get("/api/session").json()
        self.assertTrue(session["authenticated"])
        extensions = self.client.get("/api/extensions")
        self.assertEqual(extensions.status_code, 200)
        self.assertEqual(extensions.json(), [])

    def test_demo_mode_disables_all_live_mutations_and_is_reported(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        with patch.object(
            main_module,
            "settings",
            replace(
                main_module.settings,
                demo_mode=True,
                config_write_enabled=True,
                endpoint_create_enabled=True,
                live_actions_enabled=True,
                sms_send_enabled=True,
                reload_enabled=True,
            ),
        ):
            session = self.client.get("/api/session").json()
            health = self.client.get("/api/health").json()
            reload_response = self.client.post("/api/pbx/reload")
            action_response = self.client.post(
                "/api/dongle/action",
                json={"action": "reset", "confirmed": True},
            )
        self.assertTrue(session["demo_mode"])
        self.assertTrue(health["demo_mode"])
        self.assertFalse(session["config_writes_enabled"])
        self.assertFalse(session["live_actions_enabled"])
        self.assertEqual(reload_response.status_code, 409)
        self.assertEqual(action_response.status_code, 409)

    def test_live_recordings_list_and_stream_reject_path_traversal(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            nested = root / "pbix"
            nested.mkdir()
            filename = "call-20261205-101530-880171234567-101-1764913530.1.wav"
            recording = nested / filename
            recording.write_bytes(b"RIFFsample")
            with patch.object(main_module, "settings", replace(main_module.settings)):
                with patch.object(main_module, "_recordings_root", return_value=root):
                    listed = self.client.get("/api/recordings")
                    streamed = self.client.get(
                        "/api/recordings/stream",
                        params={"file": f"pbix/{filename}"},
                    )
                    traversal = self.client.get(
                        "/api/recordings/stream",
                        params={"file": "../outside.wav"},
                    )

        self.assertEqual(listed.status_code, 200)
        self.assertEqual(listed.json()[0]["path"], f"pbix/{filename}")
        self.assertEqual(listed.json()[0]["caller"], "880171234567")
        self.assertEqual(listed.json()[0]["callee"], "101")
        self.assertEqual(streamed.status_code, 200)
        self.assertEqual(streamed.headers["content-type"], "audio/wav")
        self.assertEqual(streamed.headers["content-disposition"], f'inline; filename="{filename}"')
        self.assertEqual(streamed.content, b"RIFFsample")
        self.assertEqual(traversal.status_code, 400)

    def test_live_sip_users_discover_numeric_pjsip_endpoints_without_persisting(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        endpoint_number = "98765432"

        async def command(command: str) -> str:
            if command == "pjsip show endpoints":
                return f"Endpoint: {endpoint_number}/{endpoint_number} Unavailable 0 of inf\nEndpoint: provider/provider"
            if command == "pjsip show contacts":
                return f"Contact: {endpoint_number}/sip:{endpoint_number}@192.0.2.20:5060 Avail 23.45"
            raise AssertionError(f"Unexpected AMI command: {command}")

        with tempfile.TemporaryDirectory() as temp_dir:
            pjsip_custom = Path(temp_dir) / "pjsip_custom.conf"
            pjsip_custom.write_text(
                f"[{endpoint_number}]\ntype=endpoint\ncallerid=\"Billing desk\" <{endpoint_number}>\n"
                "[98765433]\ntype=endpoint\n"
            )
            settings = replace(main_module.settings, pjsip_custom_path=pjsip_custom)
            with patch.object(main_module, "settings", settings):
                with patch.object(main_module.ami, "command", new_callable=AsyncMock, side_effect=command) as ami_command:
                    response = self.client.get("/api/extensions")

        self.assertEqual(response.status_code, 200)
        discovered = next(item for item in response.json() if item["number"] == endpoint_number)
        self.assertEqual(discovered["display_name"], "Billing desk")
        self.assertTrue(discovered["discovered"])
        self.assertEqual(discovered["registration"], "Avail")
        self.assertEqual(discovered["rtt"], "23.45")
        self.assertNotIn("98765433", {item["number"] for item in response.json()})
        self.assertEqual(discovered["managed"], 0)
        self.assertFalse(any(item["number"] == "provider" for item in response.json()))
        self.assertIsNone(main_module.database.row("SELECT number FROM extensions WHERE number=?", (endpoint_number,)))
        self.assertEqual([call.args[0] for call in ami_command.await_args_list], ["pjsip show endpoints", "pjsip show contacts"])

    def test_live_sip_user_list_hides_managed_database_rows_missing_from_asterisk(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        with main_module.database.connect() as db:
            db.execute(
                """INSERT INTO extensions(number, display_name, secret_enc, managed, created_at)
                   VALUES('98765429', 'Stale endpoint', 'encrypted', 1, ?)""",
                (main_module.utc_now(),),
            )
        response = self.client.get("/api/extensions")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("98765429", {row["number"] for row in response.json()})

    def test_endpoint_creation_requires_its_own_enabled_flag_and_local_pjsip_config(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        endpoint_number = "98765431"
        with tempfile.TemporaryDirectory() as temp_dir:
            config_dir = Path(temp_dir)
            (config_dir / "pjsip.conf").write_text("[global]\ntype=global\n")
            settings = replace(
                main_module.settings,
                config_write_enabled=False,
                endpoint_create_enabled=True,
                asterisk_dir=config_dir,
                backup_dir=config_dir / "backups",
            )
            with patch.object(main_module, "settings", settings):
                with patch.object(main_module.asterisk, "sync_endpoints", new_callable=AsyncMock) as sync_endpoints:
                    response = self.client.post(
                        "/api/extensions",
                        json={"number": endpoint_number, "display_name": "Test endpoint"},
                    )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["extension"], endpoint_number)
        sync_endpoints.assert_awaited_once_with(endpoint_create=True)
        with main_module.database.connect() as db:
            db.execute("DELETE FROM extensions WHERE number=?", (endpoint_number,))

    def test_extension_config_write_failure_is_returned_and_database_change_rolled_back(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        number = "98765428"
        with tempfile.TemporaryDirectory() as temp_dir:
            config_dir = Path(temp_dir)
            (config_dir / "pjsip.conf").write_text("[global]\ntype=global\n")
            settings = replace(
                main_module.settings,
                config_write_enabled=False,
                endpoint_create_enabled=True,
                asterisk_dir=config_dir,
                backup_dir=config_dir / "backups",
            )
            with patch.object(main_module, "settings", settings):
                with patch.object(
                    main_module.asterisk,
                    "sync_endpoints",
                    new_callable=AsyncMock,
                    side_effect=[
                        PermissionError("permission denied writing pjsip_users_custom.conf"),
                        "rollback",
                    ],
                ):
                    response = self.client.post(
                        "/api/extensions",
                        json={"number": number, "display_name": "Write failure"},
                    )
        self.assertEqual(response.status_code, 503)
        self.assertIn("permission denied", response.json()["detail"])
        self.assertIsNone(main_module.database.row("SELECT number FROM extensions WHERE number=?", (number,)))

    def test_group_assignment_updates_astdb_and_requires_config_writes(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        department = self.client.post("/api/departments", json={"name": "Read only team"}).json()
        with patch.object(main_module.ami, "action", new_callable=AsyncMock) as ami_action:
            response = self.client.put(
                "/api/extensions/101/department",
                json={"department_id": department["id"]},
            )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["local_only"])
        row = main_module.database.row(
            "SELECT department_id, managed FROM extensions WHERE number='101'"
        )
        self.assertEqual(row, {"department_id": department["id"], "managed": 0})
        ami_action.assert_any_await(
            "DBPut",
            Family="groups",
            Key=f"{department['id']}/prio1",
            Val="101",
        )

    def test_group_assignment_can_import_a_discovered_endpoint_without_managing_it(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        department = self.client.post("/api/departments", json={"name": "Discovered team"}).json()
        endpoint_number = "98765432"
        self.assertIsNone(main_module.database.row(
            "SELECT number FROM extensions WHERE number=?", (endpoint_number,)
        ))
        settings = replace(
            main_module.settings,
            config_write_enabled=True,
        )
        with patch.object(main_module, "settings", settings):
            with patch.object(
                main_module.ami,
                "command",
                new_callable=AsyncMock,
                return_value=f"Endpoint: {endpoint_number}/{endpoint_number} Unavailable 0 of inf",
            ) as ami_command:
                with patch.object(main_module.asterisk, "sync_endpoints", new_callable=AsyncMock) as sync_endpoints:
                    response = self.client.put(
                        f"/api/extensions/{endpoint_number}/department",
                        json={"department_id": department["id"]},
                    )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(ami_command.await_args.args[0], "pjsip show endpoints")
        row = main_module.database.row(
            "SELECT department_id, managed, secret_enc FROM extensions WHERE number=?",
            (endpoint_number,),
        )
        self.assertEqual(row, {"department_id": department["id"], "managed": 0, "secret_enc": None})
        sync_endpoints.assert_not_awaited()
        with main_module.database.connect() as db:
            db.execute("DELETE FROM extensions WHERE number=?", (endpoint_number,))
            db.execute("DELETE FROM departments WHERE id=?", (department["id"],))

    def test_group_priority_reorder_synchronizes_astdb_slots_and_active_group(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        department = self.client.post("/api/departments", json={"name": "Priority team"}).json()
        with main_module.database.connect() as db:
            db.execute(
                "UPDATE extensions SET department_id=?, priority=1 WHERE number='101'",
                (department["id"],),
            )
            db.execute(
                """INSERT INTO extensions(number, display_name, department_id, priority, managed, created_at)
                   VALUES('102', 'Second endpoint', ?, 2, 0, ?)""",
                (department["id"], main_module.utc_now()),
            )
        main_module.database.save_setting("routing", {
            "mode": "sequential",
            "steps": [{"type": "department", "department_id": department["id"], "timeout": 15}],
        })
        with patch.object(main_module.ami, "action", new_callable=AsyncMock) as ami_action:
            response = self.client.put(
                f"/api/departments/{department['id']}/priorities",
                json={"extensions": ["102", "101"]},
            )
        self.assertEqual(response.status_code, 200)
        ami_action.assert_any_await(
            "DBPut",
            Family="groups",
            Key=f"{department['id']}/prio1",
            Val="102",
        )
        ami_action.assert_any_await(
            "DBPut",
            Family="groups",
            Key=f"{department['id']}/prio2",
            Val="101",
        )
        ami_action.assert_any_await(
            "DBPut",
            Family="routing",
            Key="active_group",
            Val=str(department["id"]),
        )
        self.assertEqual(
            [row["number"] for row in main_module.database.rows(
                "SELECT number FROM extensions WHERE department_id=? ORDER BY priority",
                (department["id"],),
            )],
            ["102", "101"],
        )

    def test_live_update_rejects_unmanaged_imported_extension(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        settings = replace(main_module.settings, config_write_enabled=True)
        with patch.object(main_module, "settings", settings):
            with patch.object(main_module.asterisk, "sync_endpoints", new_callable=AsyncMock) as sync_endpoints:
                response = self.client.put(
                    "/api/extensions/101",
                    json={"number": "101", "display_name": "Imported endpoint"},
                )

        self.assertEqual(response.status_code, 409)
        self.assertIn("protected", response.json()["detail"])
        sync_endpoints.assert_not_awaited()

    def test_live_delete_removes_unmanaged_import_only_from_dashboard(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        settings = replace(main_module.settings, config_write_enabled=False)
        with patch.object(main_module, "settings", settings):
            with patch.object(main_module.asterisk, "sync_endpoints", new_callable=AsyncMock) as sync_endpoints:
                response = self.client.delete("/api/extensions/101")

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["local_only"])
        self.assertIsNone(main_module.database.row("SELECT number FROM extensions WHERE number='101'"))
        sync_endpoints.assert_not_awaited()

    def test_live_extension_create_update_delete(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        number = "98765430"
        with tempfile.TemporaryDirectory() as temp_dir:
            config_dir = Path(temp_dir)
            (config_dir / "pjsip.conf").write_text("[global]\ntype=global\n")
            settings = replace(
                main_module.settings,
                config_write_enabled=True,
                endpoint_create_enabled=True,
                asterisk_dir=config_dir,
                pjsip_custom_path=config_dir / "pjsip_custom.conf",
                backup_dir=config_dir / "backups",
            )
            with patch.object(main_module, "settings", settings):
                with patch.object(
                    main_module.asterisk, "sync_endpoints", new_callable=AsyncMock, return_value="managed.conf"
                ) as sync_endpoints:
                    created = self.client.post(
                        "/api/extensions",
                        json={"number": number, "display_name": "Test desk"},
                    )
                    self.assertEqual(created.status_code, 200)
                    self.assertTrue(created.json()["password"])
                    updated = self.client.put(
                        f"/api/extensions/{number}",
                        json={
                            "number": number,
                            "display_name": "Billing desk",
                            "priority": 4,
                            "allow_outbound": True,
                            "available": False,
                        },
                    )
                    deleted = self.client.delete(f"/api/extensions/{number}")

        self.assertEqual(updated.status_code, 200)
        self.assertEqual(deleted.status_code, 200)
        self.assertIsNone(main_module.database.row("SELECT number FROM extensions WHERE number=?", (number,)))
        self.assertEqual(sync_endpoints.await_count, 3)

    def test_broadcast_preview_validates_without_sending_or_originating(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        with patch.object(main_module.ami, "command", new_callable=AsyncMock) as command:
            with patch.object(main_module.ami, "action", new_callable=AsyncMock) as action:
                response = self.client.post(
                    "/api/broadcasts/preview",
                    json={
                        "sms_numbers": ["+8801712345678"],
                        "sms_message": "Service update",
                        "voice_extensions": ["101"],
                        "voice_numbers": ["+8801812345678"],
                        "voice_script": "This is a service update.",
                    },
                )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["preview_only"])
        self.assertFalse(response.json()["delivery_enabled"])
        self.assertFalse(response.json()["sent"])
        self.assertFalse(response.json()["called"])
        self.assertEqual(response.json()["recipient_count"], 3)
        self.assertEqual(response.json()["counts"], {"sms": 1, "sip_voice": 1, "external_voice": 1})
        command.assert_not_awaited()
        action.assert_not_awaited()

    def test_broadcast_preview_accepts_more_than_30_recipients(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        response = self.client.post(
            "/api/broadcasts/preview",
            json={
                "sms_numbers": [f"+88017123{number:05d}" for number in range(31)],
                "sms_message": "Service update",
            },
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["recipient_count"], 31)

    def test_reload_is_authenticated_and_uses_only_allowlisted_commands(self) -> None:
        self.assertEqual(self.client.post("/api/pbx/reload").status_code, 401)
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        with patch.object(main_module, "settings", replace(main_module.settings, reload_enabled=True)):
            with patch.object(main_module.ami, "command", new_callable=AsyncMock, return_value="success") as command:
                response = self.client.post("/api/pbx/reload")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            [call.args[0] for call in command.await_args_list],
            ["dialplan reload", "module reload res_pjsip.so"],
        )
        self.assertTrue(response.json()["success"])

    def test_reload_is_disabled_by_default_and_stops_on_command_failure(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        with patch.object(main_module.ami, "command", new_callable=AsyncMock) as command:
            disabled = self.client.post("/api/pbx/reload")
        self.assertEqual(disabled.status_code, 409)
        command.assert_not_awaited()
        with patch.object(main_module, "settings", replace(main_module.settings, reload_enabled=True)):
            with patch.object(
                main_module.ami,
                "command",
                new_callable=AsyncMock,
                side_effect=main_module.AMIError("AMI unavailable"),
            ) as command:
                failed = self.client.post("/api/pbx/reload")
        self.assertEqual(failed.status_code, 503)
        self.assertEqual(command.await_count, 1)

    def test_live_cdr_csv_is_imported_and_missing_file_is_reported(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            csv_path = temp_path / "Master.csv"
            isolated_database = Database(temp_path / "dashboard.db")
            isolated_database.initialize()
            live_settings = replace(
                main_module.settings,
                cdr_csv_path=csv_path,
                cdr_csv_timezone="utc",
            )
            with patch.object(main_module, "database", isolated_database):
                with patch.object(main_module, "settings", live_settings):
                    missing = self.client.get("/api/cdr/analytics")
                    self.assertEqual(missing.status_code, 503)
                    self.assertIn("Could not open Asterisk CDR CSV", missing.json()["detail"])

                    row = ["", "880171234567", "101", "from-gsm", "", "", "", "", "",
                           datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"), "", "", "42", "35",
                           "ANSWERED", "DOCUMENTATION", "test-call-1", ""]
                    row[4] = 'Caller,\n"Quoted"'
                    with csv_path.open("w", newline="") as output:
                        csv.writer(output).writerow(row)

                    first = self.client.get("/api/cdr/analytics")
                    second = self.client.get("/api/cdr/analytics")
                    appended_row = [*row]
                    appended_row[1] = "880181234567"
                    appended_row[9] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                    appended_row[16] = "test-call-2"
                    with csv_path.open("a", newline="") as output:
                        csv.writer(output).writerow(appended_row)
                    appended = self.client.get("/api/cdr/analytics")

        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.json()["total_calls"], 1)
        self.assertEqual(first.json()["answered_calls"], 1)
        self.assertEqual(second.json()["total_calls"], 1)
        self.assertEqual(appended.json()["total_calls"], 2)

    def test_network_settings_use_environment_defaults_then_allow_dashboard_clearing(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        settings = replace(
            main_module.settings,
            public_ip="198.51.100.8",
            private_ip="192.0.2.8",
            vpn_ip="203.0.113.8",
            local_subnets=["192.0.2.0/24"],
        )
        with patch.object(main_module, "settings", settings):
            defaults = self.client.get("/api/network").json()
            saved = self.client.put("/api/network", json={
                "mode": "static",
                "public_ip": "",
                "private_ip": "",
                "vpn_ip": "",
                "local_subnets": [],
                "apply": False,
            })
            cleared = self.client.get("/api/network").json()
        self.assertEqual(defaults["public_ip"], "198.51.100.8")
        self.assertEqual(defaults["private_ip"], "192.0.2.8")
        self.assertEqual(defaults["vpn_ip"], "203.0.113.8")
        self.assertEqual(defaults["local_subnets"], ["192.0.2.0/24"])
        self.assertEqual(saved.status_code, 200)
        self.assertEqual(cleared["public_ip"], "")
        self.assertEqual(cleared["local_subnets"], [])

    def test_hook_auth_and_live_sms_reply(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        unauthorized_hook = self.client.post("/api/hooks/incoming-sms", json={"from": "880123456789", "sms_base64": "SGk="})
        self.assertEqual(unauthorized_hook.status_code, 401)
        main_module.database.save_setting("webhook", {"url": "https://example.test/sms"})
        with patch.object(main_module.httpx, "AsyncClient") as http_client:
            accepted_hook = self.client.post(
                "/api/hooks/incoming-sms",
                headers={"X-Hook-Token": "test-hook"},
                json={"from": "880123456789", "sms_base64": "SGk="},
            )
            http_client.assert_not_called()
        self.assertEqual(accepted_hook.status_code, 200)
        self.assertEqual(accepted_hook.json()["received"], True)
        with patch.object(main_module, "settings", replace(main_module.settings, sms_send_enabled=True)):
            with patch.object(
                main_module.ami, "command", new_callable=AsyncMock, return_value="[dongle0] SMS queued for send"
            ):
                reply = self.client.post(
                    "/api/messages/880123456789/reply",
                    json={"to": "880123456789", "message": "Test reply", "source": "dashboard"},
                )
        self.assertEqual(reply.status_code, 200)
        self.assertTrue(reply.json()["sent"])

    def test_incoming_sms_preserves_message_text_and_paginates_history(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        original_message = "Hello, SIM!\nYour package is active: ৳ ৫০"
        received = self.client.post(
            "/api/hooks/incoming-sms",
            headers={"X-Hook-Token": "test-hook"},
            json={
                "from": "880123456789",
                "sms_base64": base64.b64encode(original_message.encode()).decode(),
            },
        )
        self.assertEqual(received.status_code, 200)
        main_module.insert_message("outbound", "880123456789", "Reply", "dashboard")

        newest = self.client.get("/api/messages?limit=1&offset=0")
        older = self.client.get("/api/messages?limit=1&offset=1")

        self.assertEqual(newest.status_code, 200)
        self.assertEqual(newest.json()[0]["message"], "Reply")
        self.assertEqual(older.status_code, 200)
        self.assertEqual(older.json()[0]["message"], original_message)
        self.assertEqual(older.json()[0]["direction"], "inbound")

    def test_incoming_carrier_sms_accepts_short_and_alphanumeric_sender_ids(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        response = self.client.post(
            "/api/hooks/incoming-sms",
            headers={"X-Hook-Token": "test-hook"},
            json={"from": "CarrierInfo", "message": "Your data package is active"},
        )
        self.assertEqual(response.status_code, 200)
        stored = main_module.database.row(
            "SELECT phone_number, message FROM messages WHERE id=?",
            (response.json()["id"],),
        )
        self.assertEqual(stored, {
            "phone_number": "CarrierInfo",
            "message": "Your data package is active",
        })

    def test_ussd_command_returns_correlated_network_response(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        with patch.object(main_module, "settings", replace(main_module.settings, live_actions_enabled=True)):
            with patch.object(
                main_module.ami,
                "command",
                new_callable=AsyncMock,
                return_value="USSD request sent",
            ):
                submitted = self.client.post(
                    "/api/dongle/action",
                    json={"action": "ussd", "value": "*123#", "confirmed": True},
                )
                request_id = submitted.json()["request_id"]
                callback = self.client.post(
                    "/api/hooks/incoming-ussd",
                    headers={"X-Hook-Token": "test-hook"},
                    json={
                        "device": "dongle0",
                        "type": "1",
                        "ussd_base64": base64.b64encode("Balance: 50".encode()).decode(),
                    },
                )
                result = self.client.get(f"/api/dongle/ussd/{request_id}")
        self.assertEqual(submitted.status_code, 200)
        self.assertEqual(submitted.json()["status"], "pending")
        self.assertEqual(callback.status_code, 200)
        self.assertTrue(callback.json()["matched"])
        self.assertEqual(result.json()["status"], "responded")
        self.assertEqual(result.json()["response"], "Balance: 50")
        self.assertEqual(result.json()["network_type"], "1")

    def test_ussd_network_timeout_is_reported_as_timeout(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        with patch.object(main_module, "settings", replace(main_module.settings, live_actions_enabled=True)):
            with patch.object(main_module.ami, "command", new_callable=AsyncMock, return_value="USSD request sent"):
                submitted = self.client.post(
                    "/api/dongle/action",
                    json={"action": "ussd", "value": "*123#", "confirmed": True},
                )
                request_id = submitted.json()["request_id"]
                callback = self.client.post(
                    "/api/hooks/incoming-ussd",
                    headers={"X-Hook-Token": "test-hook"},
                    json={"device": "dongle0", "type": "5", "ussd_base64": ""},
                )
                result = self.client.get(f"/api/dongle/ussd/{request_id}")
        self.assertEqual(callback.status_code, 200)
        self.assertEqual(result.json()["status"], "timeout")
        self.assertIn("network", result.json()["response"])

    def test_sim_call_rings_pjsip_then_dials_through_chan_dongle(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        with patch.object(main_module, "settings", replace(main_module.settings, live_actions_enabled=True)):
            with patch.object(
                main_module.ami,
                "command",
                new_callable=AsyncMock,
                side_effect=[
                    "Endpoint: 101/101 Unavailable 0 of inf",
                    "Contact: 101/sip:101@192.0.2.10:5060 Avail 23.45",
                ],
            ) as ami_command:
                with patch.object(
                    main_module.ami,
                    "action",
                    new_callable=AsyncMock,
                    return_value={"Response": "Success", "Message": "Originate successfully queued"},
                ) as ami_action:
                    response = self.client.post(
                        "/api/dongle/call",
                        json={"extension": "101", "number": "+880123456789", "confirmed": True},
                    )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["queued"])
        self.assertEqual(
            [call.args[0] for call in ami_command.await_args_list],
            ["pjsip show endpoints", "pjsip show contacts"],
        )
        ami_action.assert_awaited_once_with(
            "Originate",
            Channel="PJSIP/101",
            Application="Dial",
            Data="Dongle/dongle0/880123456789,60",
            Async="true",
            Timeout="30000",
        )

    def test_sim_call_requires_confirmation_and_a_live_pjsip_endpoint(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        with patch.object(main_module, "settings", replace(main_module.settings, live_actions_enabled=True)):
            unconfirmed = self.client.post(
                "/api/dongle/call",
                json={"extension": "101", "number": "880123456789"},
            )
            with patch.object(
                main_module.ami,
                "command",
                new_callable=AsyncMock,
                side_effect=["Endpoint: provider/provider"],
            ):
                missing_endpoint = self.client.post(
                    "/api/dongle/call",
                    json={"extension": "101", "number": "880123456789", "confirmed": True},
                )
                invalid_number = self.client.post(
                    "/api/dongle/call",
                    json={"extension": "101", "number": "880123456789;hangup", "confirmed": True},
                )
            with patch.object(
                main_module.ami,
                "command",
                new_callable=AsyncMock,
                side_effect=[
                    "Endpoint: 101/101 Unavailable 0 of inf",
                    "Contact: 101/sip:101@192.0.2.10:5060 Unavail",
                ],
            ):
                unregistered_endpoint = self.client.post(
                    "/api/dongle/call",
                    json={"extension": "101", "number": "880123456789", "confirmed": True},
                )

        self.assertEqual(unconfirmed.status_code, 400)
        self.assertEqual(missing_endpoint.status_code, 404)
        self.assertEqual(invalid_number.status_code, 422)
        self.assertEqual(unregistered_endpoint.status_code, 409)

    def test_live_actions_are_blocked_in_read_only_mode(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        read_only_settings = replace(
            main_module.settings,
            live_actions_enabled=False,
            sms_send_enabled=False,
        )
        with patch.object(main_module, "settings", read_only_settings):
            with patch.object(main_module.ami, "command", new_callable=AsyncMock) as command:
                action = self.client.post("/api/dongle/action", json={"action": "reset", "confirmed": True})
                self.assertEqual(action.status_code, 409)
                sim_call = self.client.post(
                    "/api/dongle/call",
                    json={"extension": "101", "number": "880123456789", "confirmed": True},
                )
                self.assertEqual(sim_call.status_code, 409)
                command.assert_not_awaited()
            with patch.object(main_module.ami, "action", new_callable=AsyncMock) as ami_action:
                hangup = self.client.post("/api/calls/hangup", json={"channel": "PJSIP/101-0001"})
                self.assertEqual(hangup.status_code, 409)
                ami_action.assert_not_awaited()
            reply = self.client.post(
                "/api/messages/880123456789/reply",
                json={"to": "880123456789", "message": "Must not send", "source": "dashboard"},
            )
            self.assertEqual(reply.status_code, 409)

    def test_dashboard_can_send_sms_to_number_without_existing_thread(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        number = "+8801604419501"
        settings = replace(main_module.settings, live_actions_enabled=False, sms_send_enabled=True)
        with patch.object(main_module, "settings", settings):
            with patch.object(main_module.ami, "command", new_callable=AsyncMock, return_value="[dongle0] SMS queued for send") as command:
                response = self.client.post(
                    "/api/messages/send",
                    json={"to": number, "message": "PBIX test", "source": "dashboard"},
                )

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["sent"])
        self.assertEqual(response.json()["thread_id"], number)
        command.assert_awaited_once_with('dongle sms dongle0 8801604419501 "PBIX test"')
        stored = main_module.database.row(
            "SELECT direction, phone_number, message, source FROM messages WHERE thread_id=?",
            (number,),
        )
        self.assertEqual(stored, {
            "direction": "outbound",
            "phone_number": number,
            "message": "PBIX test",
            "source": "dashboard",
        })

    def test_dashboard_sms_failure_is_reported_without_recording_a_sent_message(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        number = "+8801604419502"
        settings = replace(main_module.settings, live_actions_enabled=False, sms_send_enabled=True)
        with patch.object(main_module, "settings", settings):
            with patch.object(
                main_module.ami,
                "command",
                new_callable=AsyncMock,
                side_effect=main_module.AMIError("No such dongle: dongle0"),
            ) as command:
                response = self.client.post(
                    "/api/messages/send",
                    json={"to": number, "message": "PBIX test"},
                )

        self.assertEqual(response.status_code, 503)
        self.assertIn("No such dongle: dongle0", response.json()["detail"])
        command.assert_awaited_once()
        self.assertIsNone(main_module.database.row(
            "SELECT id FROM messages WHERE thread_id=? AND direction='outbound'",
            (number,),
        ))

    def test_dashboard_sms_is_rejected_when_sms_sending_is_disabled(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        number = "+8801604419503"
        settings = replace(main_module.settings, live_actions_enabled=True, sms_send_enabled=False)
        with patch.object(main_module, "settings", settings):
            with patch.object(main_module.ami, "command", new_callable=AsyncMock) as command:
                response = self.client.post(
                    "/api/messages/send",
                    json={"to": number, "message": "PBIX test"},
                )

                self.assertEqual(response.status_code, 409)
                self.assertIn("PBIX_SMS_SEND_ENABLED=1", response.json()["detail"])
                campaign_count = main_module.database.row("SELECT COUNT(*) AS count FROM sms_campaigns")["count"]
                bulk_response = self.client.post(
                    "/api/broadcasts/send",
                    json={"sms_numbers": [number], "sms_message": "PBIX test"},
                )
                self.assertEqual(bulk_response.status_code, 409)
                self.assertIn("PBIX_SMS_SEND_ENABLED=1", bulk_response.json()["detail"])
                self.assertEqual(
                    main_module.database.row("SELECT COUNT(*) AS count FROM sms_campaigns")["count"],
                    campaign_count,
                )
                command.assert_not_awaited()
        self.assertIsNone(main_module.database.row(
            "SELECT id FROM messages WHERE thread_id=? AND direction='outbound'",
            (number,),
        ))

    def test_bulk_sms_queues_campaign_then_continues_after_individual_failure(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        numbers = ["+8801604419504", "8801604419505", "+8801604419506"]
        settings = replace(main_module.settings, live_actions_enabled=False, sms_send_enabled=True)
        with patch.object(main_module, "settings", settings):
            with patch.object(
                main_module.ami,
                "command",
                new_callable=AsyncMock,
                side_effect=[
                    "[dongle0] SMS queued for send",
                    main_module.AMIError("dongle0 could not send"),
                    "[dongle0] SMS queued for send",
                ],
            ) as command:
                response = self.client.post(
                    "/api/broadcasts/send",
                    json={"sms_numbers": numbers, "sms_message": "Service update"},
                )

                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["status"], "queued")
                self.assertEqual(response.json()["submitted"], 0)
                self.assertEqual(response.json()["pending"], 3)
                command.assert_not_awaited()

                for _ in numbers:
                    self.assertTrue(asyncio.run(main_module.process_next_sms_campaign_recipient()))
                result = self.client.get(f"/api/broadcasts/{response.json()['id']}").json()

        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["submitted"], 2)
        self.assertEqual(result["failed"], 1)
        self.assertEqual([item["number"] for item in result["results"]], numbers)
        self.assertEqual(result["results"][1]["error"], "dongle0 could not send")
        self.assertEqual(command.await_count, 3)
        self.assertEqual(
            [call.args[0] for call in command.await_args_list],
            [
                'dongle sms dongle0 8801604419504 "Service update"',
                'dongle sms dongle0 8801604419505 "Service update"',
                'dongle sms dongle0 8801604419506 "Service update"',
            ],
        )
        self.assertIsNone(main_module.database.row(
            "SELECT id FROM messages WHERE thread_id=? AND direction='outbound'",
            (numbers[1],),
        ))
        self.assertIsNotNone(main_module.database.row(
            "SELECT id FROM messages WHERE thread_id=? AND direction='outbound'",
            (numbers[0],),
        ))

    def test_bulk_sms_persists_chan_dongle_command_failure(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        number = "+8801604419510"
        settings = replace(main_module.settings, sms_send_enabled=True)
        with patch.object(main_module, "settings", settings):
            with patch.object(
                main_module.ami,
                "command",
                new_callable=AsyncMock,
                return_value="[dongle0] Device not connected / initialized / registered",
            ):
                response = self.client.post(
                    "/api/broadcasts/send",
                    json={"sms_numbers": [number], "sms_message": "Service update"},
                )
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["status"], "queued")
                self.assertTrue(asyncio.run(main_module.process_next_sms_campaign_recipient()))
                result = self.client.get(f"/api/broadcasts/{response.json()['id']}").json()

        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["submitted"], 0)
        self.assertEqual(result["failed"], 1)
        self.assertIn("Device not connected", result["results"][0]["error"])
        self.assertIsNone(main_module.database.row(
            "SELECT id FROM messages WHERE thread_id=? AND direction='outbound'",
            (number,),
        ))

    def test_bulk_sms_campaign_can_be_cancelled_before_processing(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        now = main_module.utc_now()
        with main_module.database.connect() as db:
            campaign_id = db.execute(
                """INSERT INTO sms_campaigns(message, status, total, created_at)
                   VALUES('Service update', 'queued', 2, ?)""",
                (now,),
            ).lastrowid
            db.executemany(
                """INSERT INTO sms_campaign_recipients(campaign_id, number, status, created_at)
                   VALUES(?, ?, 'pending', ?)""",
                [(campaign_id, "+8801604419520", now), (campaign_id, "+8801604419521", now)],
            )

        with patch.object(main_module, "settings", replace(main_module.settings, sms_send_enabled=False)):
            response = self.client.post(f"/api/broadcasts/{campaign_id}/cancel")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "cancelled")
        self.assertEqual(response.json()["cancelled"], 2)
        self.assertEqual([item["status"] for item in response.json()["results"]], ["cancelled", "cancelled"])

    def test_restart_recovery_marks_in_flight_delivery_as_unknown(self) -> None:
        now = main_module.utc_now()
        with main_module.database.connect() as db:
            campaign_id = db.execute(
                """INSERT INTO sms_campaigns(message, status, total, created_at)
                   VALUES('Service update', 'sending', 1, ?)""",
                (now,),
            ).lastrowid
            db.execute(
                """INSERT INTO sms_campaign_recipients(campaign_id, number, status, created_at)
                   VALUES(?, '+8801604419522', 'sending', ?)""",
                (campaign_id, now),
            )

        main_module.recover_interrupted_sms_campaigns()
        result = main_module.sms_campaign_detail(campaign_id)

        self.assertEqual(result["status"], "failed")
        self.assertIn("delivery status is unknown", result["results"][0]["error"])

    def test_bulk_sms_campaign_supports_more_than_500_recipients(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        numbers = [f"+88016044{number:06d}" for number in range(501)]
        with patch.object(main_module, "settings", replace(main_module.settings, sms_send_enabled=True)):
            response = self.client.post(
                "/api/broadcasts/send",
                json={"sms_numbers": numbers, "sms_message": "Service update"},
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["total"], 501)
        self.assertEqual(response.json()["status"], "queued")
        self.assertEqual(response.json()["pending"], 501)
        self.assertEqual(response.json()["results"], [])
        campaigns = self.client.get("/api/broadcasts")
        self.assertEqual(campaigns.status_code, 200)
        self.assertEqual(campaigns.json()[0]["total"], 501)

    def test_bulk_sms_rejects_duplicate_numbers_with_or_without_plus(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        settings = replace(main_module.settings, sms_send_enabled=True)
        with patch.object(main_module, "settings", settings):
            with patch.object(main_module.ami, "command", new_callable=AsyncMock) as command:
                response = self.client.post(
                    "/api/broadcasts/send",
                    json={
                        "sms_numbers": ["+8801604419507", "8801604419507"],
                        "sms_message": "Service update",
                    },
                )

        self.assertEqual(response.status_code, 400)
        self.assertIn("Duplicate recipients", response.json()["detail"])
        command.assert_not_awaited()

    def test_bulk_sms_endpoint_rejects_voice_targets(self) -> None:
        self.client.post("/api/login", json={"username": "admin", "password": "test-password"})
        settings = replace(main_module.settings, sms_send_enabled=True)
        with patch.object(main_module, "settings", settings):
            with patch.object(main_module.ami, "command", new_callable=AsyncMock) as command:
                response = self.client.post(
                    "/api/broadcasts/send",
                    json={
                        "sms_numbers": ["+8801604419508"],
                        "sms_message": "Service update",
                        "voice_numbers": ["+8801604419555"],
                    },
                )

        self.assertEqual(response.status_code, 422)
        command.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
