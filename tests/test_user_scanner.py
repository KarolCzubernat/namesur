"""Testy jednostkowe integracji z lokalnym `user-scanner` (bez ruchu sieciowego)."""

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
from namesur.leaks.formatters import format_leaks_csv, format_leaks_json, format_leaks_txt
from namesur.leaks.models import CandidateAssessment, LeaksReport
from namesur.models import EmailResult
from namesur.user_scanner_adapter import (
    DEFAULT_US_WEIGHTS,
    UserScannerCache,
    UserScannerEmailSummary,
    UserScannerHit,
    UserScannerOptions,
    UserScannerReport,
    apply_user_scanner_to_assessments,
    build_baseline_assessments,
    build_user_scanner_command,
    compute_user_scanner_base_points,
    parse_user_scanner_json,
    run_user_scanner_scan,
)


class TestUserScannerCommandAndParsing(unittest.TestCase):
    def test_command_builder_email_only_and_no_forbidden_flags(self) -> None:
        opts = UserScannerOptions(
            categories=("dev", "social"),
            modules=("github", "gitlab"),
            delay=0.5,
            concurrency=6,
            request_timeout=15,
            cross_scan=True,
        )
        cmd = build_user_scanner_command(
            "/usr/local/bin/user-scanner",
            Path("/tmp/emails.txt"),
            Path("/tmp/out.json"),
            opts,
        )
        self.assertIn("-ef", cmd)
        self.assertNotIn("-uf", cmd)
        self.assertNotIn("-u", cmd)
        self.assertNotIn("--hudson", cmd)
        self.assertNotIn("--leakcheck", cmd)
        self.assertNotIn("--allow-loud", cmd)
        self.assertIn("--all", cmd)
        self.assertIn("-f", cmd)
        self.assertIn("json", cmd)
        self.assertIn("-c", cmd)
        self.assertIn("dev,social", cmd)
        self.assertIn("-m", cmd)
        self.assertIn("github,gitlab", cmd)
        self.assertIn("--cross-scan", cmd)
        self.assertIn("--cross-links", cmd)
        self.assertIn("verified", cmd)

    def test_parse_list_schema_and_case_insensitive_statuses(self) -> None:
        payload = [
            {
                "email": "jan.kowalski@gmail.com",
                "category": "Dev",
                "site_name": "Github",
                "status": "registered",
                "url": "https://github.com",
                "reason": "",
            },
            {
                "email": "jan.kowalski@gmail.com",
                "category": "Social",
                "site_name": "Pinterest",
                "status": "Not Registered",
                "url": "https://pinterest.com",
                "reason": "",
            },
            {
                "email": "jan.kowalski@gmail.com",
                "category": "Shopping",
                "site_name": "Amazon",
                "status": "ERROR",
                "url": "https://amazon.com",
                "reason": "timeout",
            },
            {
                "email": "jan.kowalski@gmail.com",
                "category": "Social",
                "site_name": "Slowly",
                "status": "Skipped",
                "url": "",
                "reason": "loud module",
            },
        ]
        summaries = parse_user_scanner_json([payload], ["jan.kowalski@gmail.com"])
        s = summaries["jan.kowalski@gmail.com"]
        self.assertEqual(s.registered_count, 1)
        self.assertEqual(s.not_registered_count, 1)
        self.assertEqual(s.error_count, 1)
        self.assertEqual(s.skipped_count, 1)
        self.assertEqual(s.total_modules, 4)
        self.assertAlmostEqual(s.coverage, 2 / 3, places=3)
        self.assertEqual(s.registered_categories, ["Dev"])
        self.assertFalse(s.incomplete_scan)

    def test_parse_nested_dict_schema_and_cross_scan_pivots(self) -> None:
        payload = {
            "results": [
                {
                    "email": "jan.kowalski@gmail.com",
                    "category": "Dev",
                    "site_name": "Github",
                    "status": "Registered",
                    "url": "https://github.com/jankow_dev",
                },
                {
                    "username": "jankow_dev",
                    "category": "Dev",
                    "site_name": "Gitlab",
                    "status": "Taken",
                    "url": "https://gitlab.com/jankow_dev",
                },
                {
                    "email": "alt.alias@proton.me",
                    "category": "Dev",
                    "site_name": "Github",
                    "status": "Registered",
                    "url": "https://github.com/jankow_dev",
                },
            ]
        }
        summaries = parse_user_scanner_json([payload], ["jan.kowalski@gmail.com"])
        s = summaries["jan.kowalski@gmail.com"]
        self.assertEqual(s.registered_count, 1)
        self.assertEqual(len(s.discovered_pivots), 2)
        pivot_values = {p["value"] for p in s.discovered_pivots}
        self.assertEqual(pivot_values, {"jankow_dev", "alt.alias@proton.me"})


class TestUserScannerRunnerResilience(unittest.TestCase):
    def test_missing_binary_graceful_degradation(self) -> None:
        with patch("namesur.user_scanner_adapter.resolve_user_scanner_binary", return_value=(None, "Brak user-scanner")):
            report = run_user_scanner_scan(
                ["jan.kowalski@gmail.com"],
                UserScannerOptions(binary_path=None),
            )
        self.assertEqual(report.status, "unavailable")
        self.assertEqual(report.summaries["jan.kowalski@gmail.com"].status, "unavailable")
        self.assertTrue(any("user-scanner" in w for w in report.warnings))

    def test_limit_gmail_dedup_devnull_and_temp_cleanup(self) -> None:
        recorded: dict[str, object] = {}

        def fake_run(cmd, **kwargs):
            if "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="user-scanner current version -> 1.5.2.7\n", stderr="")
            recorded["cmd"] = cmd
            recorded["stdin"] = kwargs.get("stdin")
            ef_idx = cmd.index("-ef") + 1
            out_idx = cmd.index("-o") + 1
            ef_path = Path(cmd[ef_idx])
            out_path = Path(cmd[out_idx])
            recorded["tmp_dir"] = ef_path.parent
            sent_emails = [line.strip() for line in ef_path.read_text(encoding="utf-8").splitlines() if line.strip()]
            recorded["sent_emails"] = sent_emails

            # Symulacja eksportu per-target jak w user-scanner 1.5.2.7 (out_001_*.json)
            for idx, email in enumerate(sent_emails, 1):
                target_out = out_path.parent / f"{out_path.stem}_{idx:03d}_target.json"
                target_out.write_text(
                    json.dumps(
                        [
                            {
                                "email": email,
                                "category": "Dev",
                                "site_name": "Github",
                                "status": "Registered",
                                "url": "https://github.com",
                            }
                        ]
                    ),
                    encoding="utf-8",
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        candidates = [
            "jan.kowalski@gmail.com",
            "jankowalski@gmail.com",  # duplikat kanoniczny Gmaila
            "anna.nowak@wp.pl",
            "piotr.zielinski@onet.pl",  # poza limitem=2
        ]
        with UserScannerCache(":memory:") as cache:
            with patch("namesur.user_scanner_adapter.shutil.which", return_value="/usr/bin/user-scanner"):
                with patch("namesur.user_scanner_adapter.subprocess.run", side_effect=fake_run):
                    report = run_user_scanner_scan(
                        candidates,
                        UserScannerOptions(limit=2, delay=0.1, concurrency=4),
                        cache=cache,
                    )

        self.assertEqual(report.status, "ok")
        self.assertEqual(report.version, "1.5.2.7")
        self.assertEqual(recorded["stdin"], subprocess.DEVNULL)
        self.assertEqual(recorded["sent_emails"], ["jan.kowalski@gmail.com", "anna.nowak@wp.pl"])
        self.assertNotIn("--hudson", recorded["cmd"])
        self.assertNotIn("--leakcheck", recorded["cmd"])
        self.assertFalse(Path(recorded["tmp_dir"]).exists())  # pliki tymczasowe usunięte

    def test_timeout_and_nonzero_exit_graceful(self) -> None:
        def fake_timeout(cmd, **kwargs):
            if "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="1.5.2.7", stderr="")
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=5)

        with UserScannerCache(":memory:") as cache:
            with patch("namesur.user_scanner_adapter.shutil.which", return_value="/usr/bin/user-scanner"):
                with patch("namesur.user_scanner_adapter.subprocess.run", side_effect=fake_timeout):
                    report = run_user_scanner_scan(
                        ["jan@gmail.com"],
                        UserScannerOptions(process_timeout=5),
                        cache=cache,
                    )
        self.assertEqual(report.status, "timeout")
        self.assertEqual(report.summaries["jan@gmail.com"].status, "timeout")

        def fake_fail(cmd, **kwargs):
            if "--version" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="1.5.2.7", stderr="")
            return subprocess.CompletedProcess(cmd, 2, stdout="", stderr="boom error")

        with UserScannerCache(":memory:") as cache:
            with patch("namesur.user_scanner_adapter.shutil.which", return_value="/usr/bin/user-scanner"):
                with patch("namesur.user_scanner_adapter.subprocess.run", side_effect=fake_fail):
                    report_fail = run_user_scanner_scan(
                        ["jan@gmail.com"],
                        UserScannerOptions(),
                        cache=cache,
                    )
        self.assertEqual(report_fail.status, "error")
        self.assertTrue(any("boom error" in w for w in report_fail.warnings))


class TestUserScannerScoringAndCLI(unittest.TestCase):
    def test_diminishing_returns_hard_cap_and_category_diversity(self) -> None:
        # 1 trafienie, 1 kategoria -> +6
        s1 = UserScannerEmailSummary(
            email="a@gmail.com", status="ok", registered_count=1, registered_categories=["Dev"]
        )
        self.assertEqual(compute_user_scanner_base_points(s1), 6)

        # 3 trafienia, 2 kategorie -> 6 + 4 + 3 = 13
        s2 = UserScannerEmailSummary(
            email="a@gmail.com",
            status="ok",
            registered_count=3,
            registered_categories=["Dev", "Social"],
        )
        self.assertEqual(compute_user_scanner_base_points(s2), 13)

        # 25 trafień, 5 kategorii -> twardy sufit 23 pkt
        s3 = UserScannerEmailSummary(
            email="a@gmail.com",
            status="ok",
            registered_count=25,
            registered_categories=["Dev", "Social", "Shopping", "Music", "Gaming"],
        )
        self.assertEqual(compute_user_scanner_base_points(s3), DEFAULT_US_WEIGHTS.max_base_cap)
        self.assertLessEqual(compute_user_scanner_base_points(s3), 25)

    def test_incomplete_scan_and_zero_hits_penalty(self) -> None:
        incomplete = UserScannerEmailSummary(
            email="a@gmail.com",
            status="ok",
            registered_count=0,
            not_registered_count=2,
            error_count=8,
            total_modules=10,
            coverage=0.2,
            incomplete_scan=True,
        )
        self.assertEqual(compute_user_scanner_base_points(incomplete), 0)

        clean_miss = UserScannerEmailSummary(
            email="a@gmail.com",
            status="ok",
            registered_count=0,
            not_registered_count=20,
            error_count=2,
            total_modules=22,
            coverage=0.91,
            incomplete_scan=False,
        )
        self.assertEqual(compute_user_scanner_base_points(clean_miss), DEFAULT_US_WEIGHTS.zero_hits_penalty)

    def test_generic_collision_guard_and_cross_scan_correlation(self) -> None:
        # Ogólny wzorzec bez kotwic -> flaga kolizja_nazwiska i brak "wysokie" mimo 10 trafień
        generic_email = EmailResult("jan.kowalski@gmail.com", "jan.kowalski", "gmail.com", "first.last", 100)
        assessments = build_baseline_assessments([generic_email])
        us_report = UserScannerReport(
            status="ok",
            version="1.5.2.7",
            selected_emails=["jan.kowalski@gmail.com"],
            summaries={
                "jan.kowalski@gmail.com": UserScannerEmailSummary(
                    email="jan.kowalski@gmail.com",
                    status="ok",
                    registered_count=10,
                    not_registered_count=10,
                    error_count=1,
                    total_modules=21,
                    coverage=20 / 21,
                    registered_categories=["Dev", "Social", "Shopping"],
                    hits=[UserScannerHit("Github", "Dev", "https://github.com")],
                )
            },
        )
        apply_user_scanner_to_assessments(assessments, us_report)
        a = assessments[0]
        self.assertIn("kolizja_nazwiska", a.flags)
        self.assertNotEqual(a.confidence, "wysokie")

        # Z włączonym cross-scanem i zweryfikowanym pivotem pasującym do nicku użytkownika
        specific_assessments = build_baseline_assessments([generic_email])
        us_report_pivot = UserScannerReport(
            status="ok",
            version="1.5.2.7",
            selected_emails=["jan.kowalski@gmail.com"],
            summaries={
                "jan.kowalski@gmail.com": UserScannerEmailSummary(
                    email="jan.kowalski@gmail.com",
                    status="ok",
                    registered_count=3,
                    not_registered_count=10,
                    error_count=0,
                    total_modules=13,
                    coverage=1.0,
                    registered_categories=["Dev", "Social"],
                    discovered_pivots=[
                        {
                            "type": "username",
                            "value": "krakow_dev99",
                            "site_name": "Github",
                            "url": "https://github.com/krakow_dev99",
                            "verified": True,
                        }
                    ],
                )
            },
        )
        apply_user_scanner_to_assessments(
            specific_assessments,
            us_report_pivot,
            user_tokens=("krakow", "Jan", "Kowalski"),
            has_user_keyword=True,
        )
        b = specific_assessments[0]
        self.assertTrue(any("krakow" in r and "pivot" in r for r in b.reasons))
        self.assertEqual(len(b.user_scanner["discovered_pivots"]), 1)

    def test_formatters_and_cli_user_scanner_mocked(self) -> None:
        fake_us_report = UserScannerReport(
            status="ok",
            version="1.5.2.7",
            selected_emails=["jan.kowalski@gmail.com"],
            summaries={
                "jan.kowalski@gmail.com": UserScannerEmailSummary(
                    email="jan.kowalski@gmail.com",
                    status="ok",
                    registered_count=2,
                    not_registered_count=8,
                    error_count=1,
                    total_modules=11,
                    coverage=10 / 11,
                    registered_categories=["Dev", "Social"],
                    hits=[UserScannerHit("Github", "Dev", "https://github.com")],
                    discovered_pivots=[{"type": "username", "value": "jkow", "verified": True}],
                )
            },
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch("namesur.user_scanner_adapter.run_user_scanner_scan", return_value=fake_us_report):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main(
                    [
                        "-f",
                        "Jan",
                        "-l",
                        "Kowalski",
                        "-d",
                        "gmail.com",
                        "--depth",
                        "basic",
                        "--user-scanner",
                        "--format",
                        "csv",
                    ]
                )
        self.assertEqual(code, 0)
        rows = list(csv.DictReader(io.StringIO(stdout.getvalue())))
        self.assertEqual(rows[0]["us_status"], "ok")
        self.assertEqual(rows[0]["us_registered_count"], "2")
        self.assertEqual(rows[0]["us_categories"], "Dev,Social")
        self.assertEqual(rows[0]["us_pivots"], "1")


if __name__ == "__main__":
    unittest.main()
