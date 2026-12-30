"""Testy jednostkowe dla parametru -u/--username oraz integracji z lokalnym `maigret`."""

from __future__ import annotations

import csv
import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from namesur.cli import main
from namesur.generator import generate_emails
from namesur.leaks.formatters import format_leaks_csv, format_leaks_json
from namesur.maigret_adapter import (
    DEFAULT_MAIGRET_WEIGHTS,
    MaigretCache,
    MaigretOptions,
    MaigretReport,
    MaigretUsernameResult,
    apply_maigret_to_assessments,
    build_maigret_command,
    compute_maigret_points,
    parse_maigret_json,
    run_maigret_scan,
)
from namesur.models import DepthLevel, EmailResult, GenerationInput
from namesur.normalize import expand_usernames, is_common_username, normalize_username
from namesur.user_scanner_adapter import build_baseline_assessments


class TestUsernameDirectGeneration(unittest.TestCase):
    def test_username_normalization_preserves_digits_and_separators(self) -> None:
        self.assertEqual(normalize_username("  Wojtek123  "), "wojtek123")
        self.assertEqual(normalize_username("W.Kowalski_99-pl"), "w.kowalski_99-pl")
        self.assertEqual(normalize_username("Łukasz_05"), "lukasz_05")
        self.assertEqual(
            expand_usernames(["Wojtek123", "wojtek123, w.kowalski99"]),
            ["wojtek123", "w.kowalski99"],
        )

    def test_common_username_heuristic(self) -> None:
        self.assertTrue(is_common_username("jan"))
        self.assertTrue(is_common_username("user123"))
        self.assertTrue(is_common_username("adam1"))
        self.assertFalse(is_common_username("wojtek_krk99"))
        self.assertFalse(is_common_username("acme_dev05"))

    def test_standalone_username_generation_no_explosion(self) -> None:
        data = GenerationInput(
            usernames=("Wojtek123", "wojtek_dev"),
            domains=("gmail.com", "icloud.com", "wp.pl"),
            depth=DepthLevel.DEEP,
        )
        res = generate_emails(data)
        self.assertEqual(len(res.emails), 5)
        emails = {e.email for e in res.emails}
        self.assertEqual(
            emails,
            {
                "wojtek123@gmail.com",
                "wojtek123@icloud.com",
                "wojtek123@wp.pl",
                "wojtek_dev@icloud.com",
                "wojtek_dev@wp.pl",
            },
        )
        # wojtek_dev@gmail.com odfiltrowany przez regułę Gmaila (brak _)
        self.assertEqual(len(res.emails), 5)
        for item in res.emails:
            self.assertEqual(item.pattern_type, "username_direct")
            self.assertIn(item.source_username, {"wojtek123", "wojtek_dev"})

    def test_gmail_dot_dedup_and_combined_mode(self) -> None:
        data = GenerationInput(
            first_names=("Jan",),
            last_names=("Kowalski",),
            usernames=("woj.tek123", "wojtek123"),
            domains=("gmail.com", "wp.pl"),
            depth=DepthLevel.BASIC,
        )
        res = generate_emails(data)
        gmail_u = [e for e in res.emails if e.domain == "gmail.com" and e.pattern_type == "username_direct"]
        self.assertEqual(len(gmail_u), 1)
        self.assertTrue(any(e.pattern_type == "generated" for e in res.emails))
        self.assertTrue(any(e.pattern_type == "username_direct" for e in res.emails))

    def test_cli_multiple_u_flags(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(["-u", "Wojtek123", "-u", "w.kowalski99", "-d", "icloud.com", "-q"])
        self.assertEqual(code, 0)
        lines = stdout.getvalue().splitlines()
        self.assertEqual(set(lines), {"wojtek123@icloud.com", "w.kowalski99@icloud.com"})


class TestMaigretAdapter(unittest.TestCase):
    def test_maigret_without_username_skips_gracefully(self) -> None:
        report = run_maigret_scan([], MaigretOptions())
        self.assertEqual(report.status, "skipped_no_username")
        self.assertTrue(any("--username" in w for w in report.warnings))

    def test_build_command_matches_maigret_065(self) -> None:
        cmd = build_maigret_command(
            "/opt/homebrew/bin/maigret",
            "wojtek123",
            Path("/tmp/mg_out"),
            MaigretOptions(top_sites=120, request_timeout=10),
        )
        self.assertEqual(cmd[0], "/opt/homebrew/bin/maigret")
        self.assertEqual(cmd[1], "wojtek123")
        self.assertIn("--top-sites", cmd)
        self.assertIn("120", cmd)
        self.assertIn("-J", cmd)
        self.assertIn("simple", cmd)
        self.assertIn("-fo", cmd)
        self.assertIn("--no-autoupdate", cmd)
        self.assertIn("--no-progressbar", cmd)
        self.assertIn("--no-color", cmd)
        self.assertIn("--no-recursion", cmd)

    def test_parse_maigret_065_schema_clues_and_pivots(self) -> None:
        payload = {
            "GitHub": {
                "username": "wojtek123",
                "url_user": "https://github.com/wojtek123",
                "http_status": 200,
                "status": {
                    "username": "wojtek123",
                    "site_name": "GitHub",
                    "url": "https://github.com/wojtek123",
                    "status": "Claimed",
                    "ids": {
                        "fullname": "Wojciech Kowalski",
                        "location": "Warszawa, Polska",
                        "bio": "Python dev born 1995",
                        "links": "https://wojtek.dev",
                        "twitter": "wojtek_tw",
                        "password": "MUST_BE_STRIPPED",
                    },
                    "tags": ["coding", "tech"],
                },
            },
            "IgnoredSite": {
                "status": {"status": "Available", "site_name": "IgnoredSite", "url": ""}
            },
        }
        opts = MaigretOptions(
            first_names=("Wojciech",),
            last_names=("Kowalski",),
            keywords=("warszawa",),
            birth_years=(1995,),
        )
        res = parse_maigret_json("wojtek123", payload, options=opts)
        self.assertEqual(res.found_count, 1)
        self.assertEqual(res.profiles[0].site_name, "GitHub")
        self.assertNotIn("password", res.profiles[0].metadata)

        clue_types = {c["type"] for c in res.clues}
        self.assertIn("zgodność_imienia", clue_types)
        self.assertIn("zgodność_nazwiska", clue_types)
        self.assertIn("zgodność_miasta", clue_types)
        self.assertIn("zgodność_rocznika", clue_types)
        self.assertIn("link_do_innego_profilu", clue_types)

        pivot_values = {p["value"] for p in res.discovered_pivots}
        self.assertIn("https://wojtek.dev", pivot_values)
        self.assertIn("wojtek_tw", pivot_values)

    def test_missing_binary_timeout_and_error_graceful(self) -> None:
        with patch("namesur.maigret_adapter.shutil.which", return_value=None):
            with patch("namesur.maigret_adapter._MACOS_FALLBACK_PATHS", ()):
                report = run_maigret_scan(["wojtek123"], MaigretOptions())
        self.assertEqual(report.status, "unavailable")
        self.assertEqual(report.results["wojtek123"].status, "unavailable")

        def fake_timeout(cmd, **kwargs):
            if "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="maigret 0.6.5\n", stderr="")
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=5)

        with MaigretCache(":memory:") as cache:
            with patch("namesur.maigret_adapter.resolve_maigret_binary", return_value=("/opt/homebrew/bin/maigret", "")):
                with patch("namesur.maigret_adapter.subprocess.run", side_effect=fake_timeout):
                    rep_to = run_maigret_scan(["wojtek123"], MaigretOptions(process_timeout=5), cache=cache)
        self.assertEqual(rep_to.status, "timeout")
        self.assertEqual(rep_to.results["wojtek123"].status, "timeout")

        def fake_fail(cmd, **kwargs):
            if "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="maigret 0.6.5\n", stderr="")
            return subprocess.CompletedProcess(cmd, 2, stdout="", stderr="fatal failure")

        with MaigretCache(":memory:") as cache:
            with patch("namesur.maigret_adapter.resolve_maigret_binary", return_value=("/opt/homebrew/bin/maigret", "")):
                with patch("namesur.maigret_adapter.subprocess.run", side_effect=fake_fail):
                    rep_err = run_maigret_scan(["wojtek123"], MaigretOptions(), cache=cache)
        self.assertEqual(rep_err.status, "error")
        self.assertEqual(rep_err.results["wojtek123"].status, "error")

    def test_devnull_temp_cleanup_and_save_raw(self) -> None:
        recorded: dict[str, object] = {}

        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="maigret 0.6.5\n", stderr="")
            recorded["stdin"] = kwargs.get("stdin")
            fo_idx = cmd.index("-fo") + 1
            out_dir = Path(cmd[fo_idx])
            recorded["tmp_dir"] = out_dir
            report_path = out_dir / "report_wojtek123_simple.json"
            report_path.write_text(
                json.dumps(
                    {
                        "GitHub": {
                            "url_user": "https://github.com/wojtek123",
                            "status": {
                                "username": "wojtek123",
                                "site_name": "GitHub",
                                "url": "https://github.com/wojtek123",
                                "status": "Claimed",
                                "ids": {"fullname": "Wojciech"},
                                "tags": ["coding"],
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as raw_dir:
            with MaigretCache(":memory:") as cache:
                with patch("namesur.maigret_adapter.resolve_maigret_binary", return_value=("/opt/homebrew/bin/maigret", "")):
                    with patch("namesur.maigret_adapter.subprocess.run", side_effect=fake_run):
                        report = run_maigret_scan(
                            ["Wojtek123"],
                            MaigretOptions(save_raw=True, raw_output_dir=Path(raw_dir)),
                            cache=cache,
                        )

            self.assertEqual(recorded["stdin"], subprocess.DEVNULL)
            self.assertFalse(Path(recorded["tmp_dir"]).exists())
            self.assertEqual(report.results["wojtek123"].found_count, 1)
            raw_path = Path(report.results["wojtek123"].raw_report_path)
            self.assertTrue(raw_path.is_file())


class TestMaigretScoringAndCLI(unittest.TestCase):
    def test_maigret_low_hard_cap_and_common_nick(self) -> None:
        # 50 profili z wieloma poszlakami -> nadal maks. 8 pkt!
        rich = MaigretUsernameResult(
            username="wojtek_dev99",
            status="ok",
            found_count=50,
            is_common=False,
            clues=[
                {"type": "zgodność_imienia", "detail": "wojtek", "site": "GitHub"},
                {"type": "zgodność_nazwiska", "detail": "kowalski", "site": "GitHub"},
                {"type": "zgodność_miasta", "detail": "warszawa", "site": "GitHub"},
                {"type": "zgodność_rocznika", "detail": "1995", "site": "GitHub"},
            ],
        )
        self.assertEqual(compute_maigret_points(rich), DEFAULT_MAIGRET_WEIGHTS.max_score_cap)
        self.assertLessEqual(compute_maigret_points(rich), 8)

        # Pospolity nick bez poszlak -> 0 pkt mimo 50 profili
        common = MaigretUsernameResult(
            username="jan",
            status="ok",
            found_count=50,
            is_common=True,
            clues=[],
        )
        self.assertEqual(compute_maigret_points(common), 0)

        # Błąd lub brak wyników nie obniża oceny
        missing = MaigretUsernameResult(username="wojtek_dev99", status="ok", found_count=0)
        errored = MaigretUsernameResult(username="wojtek_dev99", status="error")
        self.assertEqual(compute_maigret_points(missing), 0)
        self.assertEqual(compute_maigret_points(errored), 0)

    def test_cli_maigret_without_username_and_with_mock(self) -> None:
        # --maigret bez -u nie przerywa programu
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(["-f", "Jan", "-l", "Kowalski", "-d", "gmail.com", "--depth", "basic", "--maigret", "--format", "json"])
        self.assertEqual(code, 0)
        self.assertIn("skipped_no_username", stdout.getvalue())
        self.assertIn("wymaga podania przynajmniej jednego username'a", stderr.getvalue())

        # --maigret z -u (mock) dodaje blok maigret, maigret_hint i kolumny CSV
        fake_report = MaigretReport(
            status="ok",
            version="0.6.5",
            results={
                "wojtek123": MaigretUsernameResult(
                    username="wojtek123",
                    status="ok",
                    found_count=3,
                    is_common=False,
                    clues=[{"type": "zgodność_imienia", "detail": "wojtek", "site": "GitHub"}],
                )
            },
        )
        stdout2 = io.StringIO()
        stderr2 = io.StringIO()
        with patch("namesur.maigret_adapter.run_maigret_scan", return_value=fake_report):
            with redirect_stdout(stdout2), redirect_stderr(stderr2):
                code2 = main(["-u", "Wojtek123", "-d", "icloud.com", "--maigret", "--format", "csv"])
        self.assertEqual(code2, 0)
        rows = list(csv.DictReader(io.StringIO(stdout2.getvalue())))
        self.assertEqual(rows[0]["pattern_type"], "username_direct")
        self.assertEqual(rows[0]["source_username"], "wojtek123")
        self.assertEqual(rows[0]["maigret_status"], "ok")
        self.assertEqual(rows[0]["maigret_found_count"], "3")
        self.assertEqual(rows[0]["maigret_clues"], "zgodność_imienia")


if __name__ == "__main__":
    unittest.main()
