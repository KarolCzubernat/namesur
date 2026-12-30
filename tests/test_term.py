"""Testy kolorowego renderowania w terminalu i czystości JSON/CSV/TXT."""

from __future__ import annotations

import io
import os
import unittest
from unittest import mock

from namesur import term
from namesur.leaks.formatters import (
    format_leaks_csv,
    format_leaks_json,
    format_leaks_summary,
    format_leaks_txt,
)
from namesur.leaks.models import BreachIncident, CandidateAssessment, LeaksReport
from namesur.single_email.formatters import (
    format_single_email_csv,
    format_single_email_json,
    format_single_email_summary,
    format_single_email_txt,
)
from namesur.single_email.models import SingleEmailReport


class TestTerminalFormatting(unittest.TestCase):
    def test_supports_color_env_precedence(self) -> None:
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {"NO_COLOR": "1", "FORCE_COLOR": "1", "TERM": "xterm"}, clear=True):
            self.assertFalse(term.supports_color(buf))
        with mock.patch.dict(os.environ, {"FORCE_COLOR": "1", "TERM": "dumb"}, clear=True):
            self.assertTrue(term.supports_color(buf))
        with mock.patch.dict(os.environ, {"TERM": "dumb"}, clear=True):
            self.assertFalse(term.supports_color(buf))
        with mock.patch.dict(os.environ, {"TERM": "xterm-256color"}, clear=True):
            self.assertFalse(term.supports_color(buf))

    def test_box_wraps_long_ansi_lines_with_aligned_borders(self) -> None:
        with mock.patch.dict(os.environ, {"FORCE_COLOR": "1", "TERM": "xterm-256color"}, clear=True):
            long_line = (
                f"   {term.style('⚠ [infostealer]', term.BOLD, term.RED)} "
                "date=2024-01-15T12:00:00.000Z | OS=Windows 10 Home [x64] | "
                "host=DESKTOP-SAMPLE1 | user_OS=SampleUser | IP=203.0.***.** | "
                "user_services=11 | logins=a*******1,u***********@example.com,b***********@example.com"
            )
            rendered = term.box("Email Dossier (v2)", [long_line], width=80)
            lines = rendered.splitlines()
            self.assertGreater(len(lines), 4)
            expected_w = len(term.strip_ansi(lines[0]))
            for line in lines:
                plain = term.strip_ansi(line)
                self.assertEqual(len(plain), expected_w, f"Misaligned line: {plain}")
                self.assertTrue(plain.endswith(("│", "╮", "╯")), f"Unclosed line: {plain}")

    def test_progress_line_contains_bar_and_percent(self) -> None:
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}, clear=True):
            line = term.progress_line(48, "leaks", "Checking sources")
            self.assertIn("48%", line)
            self.assertIn("leaks", line)
            self.assertIn("[", line)
            self.assertNotIn("\x1b[", line)

    def test_single_email_exports_remain_ansi_free_under_force_color(self) -> None:
        report = SingleEmailReport(
            email="jan@example.com",
            canonical_email="jan@example.com",
            provider_family="corporate",
            is_public_domain=False,
            domain_mx={"provider_hint": "Google Workspace"},
            assessment={
                "existence_status": "confirmed_high",
                "exposure_risk": "high",
                "existence_reasons": ["GHunt confirmed Google account."],
                "pastes_count": 0,
                "identity_summary": {"hard_matches": [], "soft_clues": []},
            },
            breach_timeline=[
                {"date": "2025", "title": "Example Stealer Logs", "name": "example_logs", "sources": ["xposedornot"]}
            ],
            infostealer_summary={"email_hit": True, "details": {"stealer_records": [{"date_compromised": "2021-03-20", "operating_system": "Windows 10", "computer_name": "DESKTOP-1", "os_username": "User1", "ip": "1.2.*.*", "total_user_services": 11, "top_logins": ["a***@example.com", "b***@example.com", "c***@example.com"]}]}},
            registrations={"registered_sites": [{"site_name": "GitHub", "category": "Dev"}], "categories": {"Dev": [{"site_name": "GitHub"}]}, "ghunt": {"status": "EXISTS"}},
            discovered_pivots=[{"type": "os_username", "value": "User1", "source": "hudsonrock"}],
            warnings=["Sample warning"],
        )
        with mock.patch.dict(os.environ, {"FORCE_COLOR": "1", "TERM": "xterm-256color"}, clear=True):
            self.assertNotIn("\x1b[", format_single_email_json(report))
            self.assertNotIn("\x1b[", format_single_email_csv(report))
            self.assertNotIn("\x1b[", format_single_email_txt(report))
            summary = format_single_email_summary(report)
            self.assertIn("\x1b[", summary)
            self.assertIn("╭─", summary)
            self.assertIn("╰", summary)
            for line in summary.splitlines():
                plain = term.strip_ansi(line)
                self.assertTrue(plain.endswith(("│", "╮", "╯")), f"Unclosed dossier line: {plain}")

    def test_leaks_exports_remain_ansi_free_under_force_color(self) -> None:
        report = LeaksReport(
            metadata={"candidates_input": 1, "candidates_unique": 1, "duplicates_removed_before_network": 0, "enabled_providers": ["leakcheck"], "leakcheck_hashed": True},
            warnings=["Rate limit warning"],
            assessments=[
                CandidateAssessment(
                    email="jan@example.com",
                    local_part="jan",
                    domain="example.com",
                    pattern="first",
                    pattern_score=10,
                    score=80,
                    confidence="wysokie",
                    breaches=[BreachIncident(key="example", name="Example", title="Example", date="2024", sources=["leakcheck"])],
                    reasons=["Hit in breach"],
                )
            ],
        )
        with mock.patch.dict(os.environ, {"FORCE_COLOR": "1", "TERM": "xterm-256color"}, clear=True):
            self.assertNotIn("\x1b[", format_leaks_json(report))
            self.assertNotIn("\x1b[", format_leaks_csv(report))
            self.assertNotIn("\x1b[", format_leaks_txt(report))
            summary = format_leaks_summary(report)
            self.assertIn("\x1b[", summary)
            self.assertIn("╭─", summary)


if __name__ == "__main__":
    unittest.main()
