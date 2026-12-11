from __future__ import annotations

import tempfile
import subprocess
import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]


def run_setup_script(name: str, config: Path) -> None:
    subprocess.run(
        [sys.executable, str(ROOT_DIR / "scripts" / name), str(config)],
        check=True,
        capture_output=True,
        text=True,
    )


class SetupConfigTests(unittest.TestCase):
    def test_chan_dongle_defaults_are_safe_and_configuration_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "dongle.conf"
            path.write_text(
                "[general]\ninterval=15\n\n"
                "[defaults]\ncontext=old-context ; preserve comment\nresetdongle=yes\n"
                "\n[dongle0]\naudio=/dev/ttyUSB1\ndata=/dev/ttyUSB2\ncontext=custom\n",
                encoding="utf-8",
            )
            run_setup_script("configure_chan_dongle.py", path)
            configured = path.read_text(encoding="utf-8")
            self.assertIn("context=pbix-incoming ; preserve comment", configured)
            self.assertIn("resetdongle=no", configured)
            self.assertIn("smsaspdu=yes", configured)
            self.assertIn("disablesms=no", configured)
            self.assertIn("context=pbix-incoming\n", configured)
            self.assertIn("interval=15", configured)
            run_setup_script("configure_chan_dongle.py", path)
            self.assertEqual(len(list(Path(temp_dir).glob("dongle.conf.*.bak"))), 1)

    def test_cdr_csv_configuration_preserves_other_settings_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "cdr.conf"
            path.write_text(
                "[general]\nenable=no\n\n[csv]\nloguniqueid=no\n\n[custom]\nvalue=keep\n",
                encoding="utf-8",
            )
            run_setup_script("configure_cdr_csv.py", path)
            configured = path.read_text(encoding="utf-8")
            self.assertIn("enable=yes", configured)
            self.assertIn("loguniqueid=yes", configured)
            self.assertIn("usegmtime=yes", configured)
            self.assertIn("[custom]\nvalue=keep", configured)
            run_setup_script("configure_cdr_csv.py", path)
            self.assertEqual(len(list(Path(temp_dir).glob("cdr.conf.*.bak"))), 1)

    def test_cdr_csv_configuration_puts_options_in_sections_for_new_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "cdr.conf"
            path.write_text("", encoding="utf-8")
            run_setup_script("configure_cdr_csv.py", path)
            configured = path.read_text(encoding="utf-8")
            general, csv = configured.split("[csv]", maxsplit=1)
            self.assertIn("[general]\nenable=yes", general)
            self.assertNotIn("loguniqueid", general)
            self.assertNotIn("usegmtime", general)
            self.assertIn("loguniqueid=yes", csv)
            self.assertIn("usegmtime=yes", csv)


if __name__ == "__main__":
    unittest.main()
