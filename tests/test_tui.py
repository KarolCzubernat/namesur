"""Testy jednostkowe dla interaktywnego TUI (`namesur --ui`)."""

from __future__ import annotations

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from namesur.cli import build_parser, main
from namesur.tui import (
    TuiState,
    build_argv_from_state,
    build_menu_items,
    format_command_preview,
    validate_state,
)


class TestTuiLogic(unittest.TestCase):
    def test_all_interactive_items_have_polish_descriptions(self) -> None:
        items = build_menu_items()
        non_sections = [it for it in items if it.kind != "section"]
        self.assertGreater(len(non_sections), 15)
        for item in non_sections:
            self.assertTrue(item.label.strip())
            self.assertTrue(item.description.strip(), f"Brak opisu dla {item.key}")

    def test_validation_rejects_empty_and_bad_values(self) -> None:
        empty = TuiState()
        self.assertIsNotNone(validate_state(empty))

        bad_custom = TuiState(first_names="Jan", preset="custom", custom_domains="")
        self.assertIsNotNone(validate_state(bad_custom))

        bad_limit = TuiState(first_names="Jan", limit="-5")
        self.assertIsNotNone(validate_state(bad_limit))

        bad_delay = TuiState(first_names="Jan", check_ghunt=True, ghunt_delay="abc")
        self.assertIsNotNone(validate_state(bad_delay))

        valid = TuiState(first_names="Jan", last_names="Kowalski")
        self.assertIsNone(validate_state(valid))

    def test_build_argv_full_options_roundtrips_with_argparse(self) -> None:
        state = TuiState(
            first_names="Jan, Janek",
            last_names="Nowak-Kowalski",
            usernames="Wojtek123 w.kowalski99",
            keywords="warszawa python",
            numbers="05 95",
            preset="custom",
            custom_domains="icloud.com wp.pl",
            depth="deep",
            expand_years=False,
            provider_rules=False,
            limit="25",
            check_ghunt=True,
            ghunt_scope="google",
            ghunt_delay="3.5",
            check_leaks=True,
            leaks_hash=False,
            leaks_deep_limit="10",
            check_user_scanner=True,
            us_limit="7",
            us_categories="dev, social",
            us_cross_scan=True,
            check_maigret=True,
            maigret_top_sites="100",
            maigret_save_raw=True,
            output_format="csv",
            output_path="TESTS123/out.csv",
            use_cache=False,
        )
        self.assertIsNone(validate_state(state))
        argv = build_argv_from_state(state)

        # Zweryfikuj, że parser CLI akceptuje wszystkie wygenerowane flagi
        parser = build_parser()
        parsed = parser.parse_args(argv)
        self.assertEqual(parsed.first, ["Jan", "Janek"])
        self.assertEqual(parsed.last, ["Nowak-Kowalski"])
        self.assertEqual(parsed.username, [["Wojtek123"], ["w.kowalski99"]])
        self.assertEqual(parsed.domains, ["icloud.com", "wp.pl"])
        self.assertEqual(parsed.depth, "deep")
        self.assertTrue(parsed.no_expand_years)
        self.assertTrue(parsed.no_provider_rules)
        self.assertEqual(parsed.limit, 25)
        self.assertTrue(parsed.check_ghunt)
        self.assertEqual(parsed.ghunt_scope, "google")
        self.assertEqual(parsed.ghunt_delay, 3.5)
        self.assertTrue(parsed.leaks)
        self.assertTrue(parsed.leaks_no_hash)
        self.assertEqual(parsed.leaks_deep_limit, 10)
        self.assertTrue(parsed.user_scanner)
        self.assertEqual(parsed.user_scanner_limit, 7)
        self.assertEqual(parsed.user_scanner_categories, "dev,social")
        self.assertTrue(parsed.user_scanner_cross_scan)
        self.assertTrue(parsed.maigret)
        self.assertEqual(parsed.maigret_top_sites, 100)
        self.assertTrue(parsed.maigret_save_raw)
        self.assertTrue(parsed.no_cache)
        self.assertEqual(parsed.format, "csv")
        self.assertEqual(parsed.output, "TESTS123/out.csv")

        preview = format_command_preview(state)
        self.assertTrue(preview.startswith("namesur "))
        self.assertIn("--maigret", preview)

    def test_cli_ui_flag_runs_generated_argv_and_handles_cancel(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch("namesur.tui.run_tui", return_value=["-f", "Jan", "-l", "Kowalski", "-d", "wp.pl", "--depth", "basic", "-q"]):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main(["--ui"])
        self.assertEqual(code, 0)
        self.assertIn("jan.kowalski@wp.pl", stdout.getvalue())

        stdout_cancel = io.StringIO()
        stderr_cancel = io.StringIO()
        with patch("namesur.tui.run_tui", return_value=None):
            with redirect_stdout(stdout_cancel), redirect_stderr(stderr_cancel):
                code_cancel = main(["--tui"])
        self.assertEqual(code_cancel, 0)
        self.assertIn("Anulowano", stderr_cancel.getvalue())


if __name__ == "__main__":
    unittest.main()
