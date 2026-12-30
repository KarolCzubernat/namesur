"""Testy samowystarczalnego raportu HTML (`--format html`, auto-save, `--no-html`)."""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from namesur.cli import main as cli_main
from namesur.formatters import format_result
from namesur.ghunt_adapter import GHuntScanResult, format_ghunt_result
from namesur.html_report import save_html_report
from namesur.i18n import set_lang
from namesur.leaks.formatters import format_leaks_result
from namesur.leaks.models import BreachIncident, CandidateAssessment, LeaksReport
from namesur.models import DepthLevel, EmailResult, GenerationResult, OutputFormat
from namesur.single_email.formatters import format_single_email_result
from namesur.single_email.models import SingleEmailReport


def _sample_v2_report() -> SingleEmailReport:
    return SingleEmailReport(
        email="alice@example.com",
        canonical_email="alice@example.com",
        provider_family="corporate",
        is_public_domain=False,
        derived_username="alice",
        domain_mx={"provider_hint": "Google Workspace"},
        assessment={
            "existence_status": "confirmed_high",
            "exposure_risk": "high",
            "existence_reasons": ["GHunt confirmed Google account."],
            "date_span": "2020–2025",
            "pastes_count": 1,
            "identity_summary": {
                "hard_matches": ["GitHub: Alice <script>alert(1)</script>"],
                "soft_clues": ["Gravatar handle match"],
            },
        },
        breach_timeline=[
            {
                "date": "2020-05",
                "title": "ExampleBreach",
                "name": "examplebreach",
                "sources": ["xposedornot", "hibp_catalog"],
                "industry": "Social",
                "data_classes": ["Email addresses", "Usernames"],
            },
            {
                "date": "2025",
                "title": "Example Stealer Logs",
                "name": "example_logs",
                "sources": ["xposedornot"],
                "data_classes": ["Email addresses"],
            },
        ],
        infostealer_summary={
            "email_hit": True,
            "details": {
                "stealer_records": [
                    {
                        "date_compromised": "2024-01-15T12:00:00.000Z",
                        "operating_system": "Windows 10 Home [x64]",
                        "computer_name": "DESKTOP-TEST",
                        "os_username": "AliceOS",
                        "ip": "203.0.***.**",
                        "total_user_services": 11,
                        "top_logins": ["a***@example.com"],
                    }
                ]
            },
        },
        registrations={
            "ghunt": {"status": "EXISTS", "gaia_id": "123456"},
            "registered_sites": [
                {"site_name": "GitHub", "category": "Dev", "url": "https://github.com"},
                {"site_name": "BadLink", "category": "Dev", "url": "javascript:alert(1)"},
            ],
            "categories": {
                "Dev": [
                    {"site_name": "GitHub", "url": "https://github.com"},
                    {"site_name": "BadLink", "url": "javascript:alert(1)"},
                ]
            },
        },
        discovered_pivots=[{"type": "os_username", "value": "AliceOS", "source": "hudsonrock"}],
        provider_statuses={"leakcheck": "hit", "xposedornot": "hit"},
        warnings=["Sample warning"],
    )


class TestHtmlReport(unittest.TestCase):
    def tearDown(self) -> None:
        set_lang("en")

    def test_v2_html_is_self_contained_and_xss_safe(self) -> None:
        rep = _sample_v2_report()
        doc = format_single_email_result(rep, OutputFormat.HTML)
        self.assertTrue(doc.startswith("<!DOCTYPE html>"))
        self.assertIn("alice@example.com", doc)
        self.assertIn("Example Stealer Logs", doc)
        self.assertIn("DESKTOP-TEST", doc)
        self.assertIn("AliceOS", doc)
        self.assertIn("https://github.com", doc)
        # Bez zewnętrznych CDN/JS/CSS
        self.assertNotIn("<script", doc.lower().replace("&lt;script&gt;", ""))
        self.assertNotIn("http://fonts.", doc)
        self.assertNotIn("https://cdn", doc)
        # Ochrona przed XSS
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", doc)
        self.assertNotIn("javascript:alert(1)", doc)

    def test_v2_html_respects_polish_language(self) -> None:
        set_lang("pl")
        doc = format_single_email_result(_sample_v2_report(), OutputFormat.HTML)
        self.assertIn('<html lang="pl">', doc)
        self.assertIn("Oś czasu wycieków", doc)
        self.assertIn("Alert ekspozycji na infostealer", doc)

    def test_v1_leaks_and_offline_and_ghunt_html(self) -> None:
        leaks_rep = LeaksReport(
            metadata={"candidates_input": 2, "candidates_unique": 2, "duplicates_removed_before_network": 0, "enabled_providers": ["leakcheck"], "leakcheck_hashed": True},
            assessments=[
                CandidateAssessment(
                    email="jan@example.com",
                    local_part="jan",
                    domain="example.com",
                    pattern="first",
                    pattern_score=10,
                    score=82,
                    confidence="wysokie",
                    breaches=[BreachIncident(key="w", name="ExampleBreach", title="ExampleBreach", date="2020-05", sources=["leakcheck"])],
                    infostealer={"email_hit": False},
                    reasons=["Hit in ExampleBreach"],
                )
            ],
            warnings=["Rate limit note"],
        )
        html_leaks = format_leaks_result(leaks_rep, OutputFormat.HTML)
        self.assertIn("jan@example.com", html_leaks)
        self.assertIn("ExampleBreach", html_leaks)
        self.assertIn("<details", html_leaks)

        gen_res = GenerationResult(
            emails=[EmailResult(email="jan@example.com", local_part="jan", domain="example.com", pattern="first", score=10)],
            total_raw=1,
            total_valid_unique=1,
            truncated=False,
        )
        html_gen = format_result(gen_res, OutputFormat.HTML, depth=DepthLevel.BASIC)
        self.assertIn("jan@example.com", html_gen)
        self.assertIn("Generated Email Permutations", html_gen)

        gh_res = GHuntScanResult(
            results=[{"email": "jan@gmail.com", "status": "EXISTS", "gaia_id": "42", "last_updated": "2025"}],
            scan_info={"stats": {"existing": 1, "not_found": 0, "errors": 0}},
            selected_count=1,
            skipped_count=0,
        )
        html_gh = format_ghunt_result(gh_res, OutputFormat.HTML)
        self.assertIn("jan@gmail.com", html_gh)
        self.assertIn("EXISTS", html_gh)

    def test_save_html_report_handles_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = save_html_report("<html>1</html>", mode="v2", subject="Jan@Firma.PL", html_dir=tmp)
            p2 = save_html_report("<html>2</html>", mode="v2", subject="Jan@Firma.PL", html_dir=tmp)
            self.assertTrue(p1.is_file())
            self.assertTrue(p2.is_file())
            self.assertNotEqual(p1, p2)
            self.assertIn("v2_jan_at_firma.pl_", p1.name)

    def test_cli_auto_saves_html_by_default_and_respects_no_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_buf, err_buf = io.StringIO(), io.StringIO()
            with redirect_stdout(out_buf), redirect_stderr(err_buf):
                rc = cli_main(["-f", "Jan", "-l", "Kowalski", "-d", "gmail.com", "--depth", "basic", "--html-dir", tmp])
            self.assertEqual(rc, 0)
            files = list(Path(tmp).glob("*.html"))
            self.assertEqual(len(files), 1)
            self.assertIn("jan.kowalski@gmail.com", files[0].read_text(encoding="utf-8"))
            self.assertIn("HTML report saved to", err_buf.getvalue())

            # --no-html wyłącza auto-zapis
            tmp2 = tempfile.TemporaryDirectory()
            try:
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    rc2 = cli_main(["-f", "Jan", "-l", "Kowalski", "-d", "gmail.com", "--depth", "basic", "--no-html", "--html-dir", tmp2.name])
                self.assertEqual(rc2, 0)
                self.assertEqual(list(Path(tmp2.name).glob("*.html")), [])
            finally:
                tmp2.cleanup()

            # --format html -o <plik> nie tworzy duplikatu w reports/
            tmp3 = tempfile.TemporaryDirectory()
            try:
                explicit = Path(tmp3.name) / "explicit.html"
                rdir = Path(tmp3.name) / "auto"
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    rc3 = cli_main(["-f", "Jan", "-l", "Kowalski", "-d", "gmail.com", "--depth", "basic", "--format", "html", "-o", str(explicit), "--html-dir", str(rdir)])
                self.assertEqual(rc3, 0)
                self.assertTrue(explicit.is_file())
                self.assertFalse(rdir.exists())
            finally:
                tmp3.cleanup()

    def test_cli_v2_auto_saves_html_report(self) -> None:
        fake_rep = _sample_v2_report()
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch("namesur.single_email.run_single_email_pipeline", return_value=fake_rep):
                out_buf, err_buf = io.StringIO(), io.StringIO()
                with redirect_stdout(out_buf), redirect_stderr(err_buf):
                    rc = cli_main(["--email", "alice@example.com", "--html-dir", tmp])
            self.assertEqual(rc, 0)
            files = list(Path(tmp).glob("v2_*.html"))
            self.assertEqual(len(files), 1)
            html_txt = files[0].read_text(encoding="utf-8")
            self.assertIn("Example Stealer Logs", html_txt)
            self.assertIn("AliceOS", html_txt)
            # stdout nadal czysty JSON
            self.assertTrue(out_buf.getvalue().lstrip().startswith("{"))
            self.assertNotIn("\x1b[", out_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
