"""Testy pakowania, kolejności wyszukiwania binarek, `--doctor`, patchera i `.gitignore`."""

from __future__ import annotations

import importlib.util
import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from namesur.cli import main
from namesur.doctor import collect_doctor_report, format_doctor_report
from namesur.ghunt_adapter import resolve_ghunt_binary, resolve_ghunt_masscan_script
from namesur.maigret_adapter import resolve_maigret_binary
from namesur.user_scanner_adapter import resolve_user_scanner_binary


class TestBinaryResolutionAndPatcher(unittest.TestCase):
    def test_ghunt_masscan_resolution_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            tools_script = root / ".tools" / "GHUNT-Masscan" / "ghunt-masscan.py"
            legacy_script = root / "ghunt_masscan" / "ghunt-masscan.py"
            explicit_script = root / "custom.py"
            tools_script.parent.mkdir(parents=True)
            legacy_script.parent.mkdir(parents=True)
            legacy_script.write_text("# legacy", encoding="utf-8")
            explicit_script.write_text("# explicit", encoding="utf-8")

            # Jawna ścieżka ma najwyższy priorytet
            self.assertEqual(resolve_ghunt_masscan_script(explicit_script), explicit_script)

            with patch("namesur.ghunt_adapter.TOOLS_GHUNT_MASSCAN_SCRIPT", tools_script):
                with patch("namesur.ghunt_adapter.DEFAULT_GHUNT_SCRIPT", legacy_script):
                    # Bez .tools -> fallback na legacy
                    self.assertEqual(resolve_ghunt_masscan_script(None), legacy_script)
                    # Z .tools -> priorytet nad legacy
                    tools_script.write_text("# tools", encoding="utf-8")
                    self.assertEqual(resolve_ghunt_masscan_script(None), tools_script)

    def test_isolated_venv_binary_preferred_over_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            us_iso = root / ".tools" / "venvs" / "user-scanner" / "bin" / "user-scanner"
            mg_iso = root / ".tools" / "venvs" / "maigret" / "bin" / "maigret"
            gh_iso = root / ".tools" / "venvs" / "ghunt-masscan" / "bin" / "ghunt"
            for p in (us_iso, mg_iso, gh_iso):
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("#!/bin/sh\n", encoding="utf-8")

            with patch("namesur.user_scanner_adapter.__file__", str(root / "namesur" / "user_scanner_adapter.py")):
                with patch("namesur.user_scanner_adapter.shutil.which", return_value="/usr/bin/user-scanner"):
                    found_us, _ = resolve_user_scanner_binary(None)
                    self.assertIsNotNone(found_us)
                    self.assertEqual(Path(found_us).resolve(), us_iso.resolve())

            with patch("namesur.maigret_adapter.__file__", str(root / "namesur" / "maigret_adapter.py")):
                with patch("namesur.maigret_adapter.shutil.which", return_value="/usr/bin/maigret"):
                    found_mg, _ = resolve_maigret_binary(None)
                    self.assertIsNotNone(found_mg)
                    self.assertEqual(Path(found_mg).resolve(), mg_iso.resolve())

            with patch("namesur.ghunt_adapter.PROJECT_ROOT", root):
                with patch("namesur.ghunt_adapter.shutil.which", return_value="/usr/bin/ghunt"):
                    found_gh = resolve_ghunt_binary()
                    self.assertIsNotNone(found_gh)
                    self.assertEqual(Path(found_gh).resolve(), gh_iso.resolve())

    def test_patch_ghunt_masscan_is_idempotent(self) -> None:
        script_path = Path(__file__).resolve().parent.parent / "scripts" / "patch_ghunt_masscan.py"
        spec = importlib.util.spec_from_file_location("patch_ghunt_masscan", script_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        sample = (
            "MAPS_HEADERS = {'User-Agent': 'x'}\n"
            "def fetch_maps_cities(cid):\n"
            "    return 'https://www.google.com/maps/contrib/1'\n"
            "def extract_cities_from_html(html):\n"
            "    return []\n"
            "def format_city_inline(x):\n"
            "    return ''\n"
            "def main():\n"
            "    parser.add_argument('--no-maps-scrape', action='store_true')\n"
            "    result['services'] = re.findall(r\"-\\s*(\\w+)\", svc_section.group(1))\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir)
            target = repo / "ghunt-masscan.py"
            target.write_text(sample, encoding="utf-8")
            self.assertFalse(mod.is_maps_disabled(target))

            changed1, _ = mod.patch_ghunt_masscan(repo)
            self.assertTrue(changed1)
            self.assertTrue(mod.is_maps_disabled(target))

            # Drugie uruchomienie jest idempotentne
            changed2, _ = mod.patch_ghunt_masscan(repo)
            self.assertFalse(changed2)
            self.assertTrue(mod.is_maps_disabled(target))


class TestDoctorAndHygiene(unittest.TestCase):
    def test_doctor_reports_statuses_offline(self) -> None:
        with patch("namesur.doctor.resolve_user_scanner_binary", return_value=(None, "missing")):
            with patch("namesur.doctor.resolve_maigret_binary", return_value=("/opt/homebrew/bin/maigret", "")):
                with patch("namesur.doctor.get_maigret_version", return_value="0.6.5"):
                    with patch("namesur.doctor.resolve_ghunt_masscan_script", return_value=None):
                        with patch("namesur.doctor.resolve_ghunt_binary", return_value=None):
                            checks, exit_code = collect_doctor_report()

        self.assertEqual(exit_code, 0)
        by_name = {c["name"]: c["status"] for c in checks}
        self.assertEqual(by_name["Python (>=3.10)"], "OK")
        self.assertEqual(by_name["Rdzeń namesur"], "OK")
        self.assertEqual(by_name["user-scanner"], "BRAK")
        self.assertEqual(by_name["maigret"], "OK")
        self.assertEqual(by_name["GHUNT-Masscan"], "BRAK")

        formatted = format_doctor_report(checks)
        self.assertIn("./install.sh", formatted)
        self.assertIn("ghunt login", formatted)

    def test_cli_doctor_flag_runs_cleanly(self) -> None:
        stdout = io.StringIO()
        with patch("namesur.doctor.collect_doctor_report", return_value=([{"name": "Rdzeń namesur", "status": "OK", "detail": "1.0.0", "fix": ""}], 0)):
            with redirect_stdout(stdout):
                code = main(["--doctor"])
        self.assertEqual(code, 0)
        self.assertIn("namesur --doctor", stdout.getvalue())

    def test_gitignore_covers_venvs_tools_cache_and_secrets(self) -> None:
        gi_path = Path(__file__).resolve().parent.parent / ".gitignore"
        content = gi_path.read_text(encoding="utf-8")
        for expected in (".venv/", ".tools/", "*.sqlite3", ".env", "creds.m", "TESTS123/", "*.egg-info/"):
            self.assertIn(expected, content)


if __name__ == "__main__":
    unittest.main()
