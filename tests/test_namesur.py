"""Testy jednostkowe dla generatora permutacji adresów e-mail namesur."""

from __future__ import annotations

import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from namesur.cli import main
from namesur.domains import DOMAIN_PRESETS, resolve_domains
from namesur.formatters import format_result
from namesur.generator import estimate_candidates, generate_emails
from namesur.models import DepthLevel, GenerationInput, OutputFormat
from namesur.normalize import (
    clean_alnum,
    expand_name_tokens,
    expand_numbers,
    normalize_text,
)
from namesur.providers import canonical_local_part, is_valid_local_part


class TestNormalization(unittest.TestCase):
    def test_polish_diacritics_transliteration(self) -> None:
        self.assertEqual(normalize_text("Zażółć gęślą jaźń"), "zazolc gesla jazn")
        self.assertEqual(normalize_text("Łukasz Żółć Ćwik"), "lukasz zolc cwik")
        self.assertEqual(clean_alnum("  Świętochłowski! "), "swietochlowski")

    def test_unicode_nfkd_normalization(self) -> None:
        self.assertEqual(normalize_text("René Müller Peña"), "rene muller pena")
        self.assertEqual(normalize_text("Großmann"), "grossmann")

    def test_compound_name_expansion(self) -> None:
        variants = expand_name_tokens(["Nowak-Kowalski"])
        values = [v.value for v in variants]
        self.assertIn("nowakkowalski", values)
        self.assertIn("nowak", values)
        self.assertIn("kowalski", values)
        self.assertIn("nowak-kowalski", values)
        # Forma łączona ma najwyższy priorytet
        self.assertEqual(variants[0].value, "nowakkowalski")
        self.assertEqual(variants[0].initials, "nk")

    def test_year_expansion_enabled(self) -> None:
        variants = expand_numbers(["05", "94"], expand_years=True, pivot_year=26)
        values = [v.value for v in variants]
        self.assertEqual(values, ["05", "94", "1994", "2005"])

    def test_year_expansion_four_digits(self) -> None:
        variants = expand_numbers(["2005", "1994"], expand_years=True, pivot_year=26)
        values = [v.value for v in variants]
        self.assertIn("2005", values)
        self.assertIn("05", values)
        self.assertIn("1994", values)
        self.assertIn("94", values)

    def test_year_expansion_disabled(self) -> None:
        variants = expand_numbers(["05", "94"], expand_years=False, pivot_year=26)
        values = [v.value for v in variants]
        self.assertEqual(values, ["05", "94"])


class TestDomains(unittest.TestCase):
    def test_presets_and_all_union(self) -> None:
        for expected_pl in (
            "gmail.com",
            "wp.pl",
            "onet.pl",
            "interia.pl",
            "o2.pl",
            "op.pl",
            "icloud.com",
            "vp.pl",
            "tlen.pl",
            "poczta.fm",
            "interia.eu",
            "int.pl",
            "go2.pl",
            "gazeta.pl",
        ):
            self.assertIn(expected_pl, DOMAIN_PRESETS["pl"])
        for expected_global in (
            "gmail.com",
            "outlook.com",
            "hotmail.com",
            "live.com",
            "msn.com",
            "yahoo.com",
            "icloud.com",
            "proton.me",
            "protonmail.com",
            "protonmail.ch",
            "pm.me",
            "tuta.com",
            "tuta.io",
            "tutamail.com",
            "tutanota.com",
            "tutanota.de",
            "keemail.me",
        ):
            self.assertIn(expected_global, DOMAIN_PRESETS["global"])
        all_domains = DOMAIN_PRESETS["all"]
        self.assertEqual(len(all_domains), len(set(all_domains)))
        self.assertTrue(set(DOMAIN_PRESETS["pl"]).issubset(all_domains))
        self.assertTrue(set(DOMAIN_PRESETS["global"]).issubset(all_domains))

    def test_custom_domain_normalization(self) -> None:
        domains = resolve_domains(custom_domains=["@Gmail.COM", "firma.pl, wp.pl", "firma.pl"])
        self.assertEqual(domains, ["gmail.com", "firma.pl", "wp.pl"])

    def test_invalid_domain_raises(self) -> None:
        with self.assertRaises(ValueError):
            resolve_domains(custom_domains=["nieprawidlowa_domena"])


class TestProviders(unittest.TestCase):
    def test_rfc_rules(self) -> None:
        self.assertFalse(is_valid_local_part("jan..kowalski", "example.com"))
        self.assertFalse(is_valid_local_part(".jankowalski", "example.com"))
        self.assertFalse(is_valid_local_part("jankowalski.", "example.com"))
        self.assertFalse(is_valid_local_part("a" * 65, "example.com"))
        self.assertTrue(is_valid_local_part("a" * 64, "example.com"))

    def test_gmail_rules(self) -> None:
        # Za krótki (bez kropek 5 znaków)
        self.assertFalse(is_valid_local_part("a.b.c.d.e", "gmail.com"))
        # 6 znaków bez kropek -> OK
        self.assertTrue(is_valid_local_part("a.b.c.def", "gmail.com"))
        # Podkreślnik i myślnik niedozwolone w Gmailu
        self.assertFalse(is_valid_local_part("jan_kowalski", "gmail.com"))
        self.assertFalse(is_valid_local_part("jan-kowalski", "gmail.com"))
        # Maksymalna długość bez kropek = 30
        self.assertTrue(is_valid_local_part("a" * 30, "gmail.com"))
        self.assertFalse(is_valid_local_part("a" * 31, "gmail.com"))
        # Kropki ignorowane w kluczu kanonicznym
        self.assertEqual(
            canonical_local_part("jan.kowalski", "gmail.com"),
            canonical_local_part("jankowalski", "gmail.com"),
        )

    def test_polish_portals_rules(self) -> None:
        for domain in ("wp.pl", "onet.pl", "interia.pl", "o2.pl"):
            self.assertFalse(is_valid_local_part("jk", domain))
            self.assertTrue(is_valid_local_part("jan_kowalski", domain))
            self.assertTrue(is_valid_local_part("05jankowalski", domain))
            self.assertFalse(is_valid_local_part("jan__kowalski", domain))
            self.assertFalse(is_valid_local_part("jan!kowalski", domain))

    def test_disabled_provider_rules(self) -> None:
        self.assertTrue(is_valid_local_part("jan_kowalski", "gmail.com", validate_providers=False))
        self.assertTrue(is_valid_local_part("jk", "wp.pl", validate_providers=False))
        self.assertNotEqual(
            canonical_local_part("jan.kowalski", "gmail.com", validate_providers=False),
            canonical_local_part("jankowalski", "gmail.com", validate_providers=False),
        )


class TestGenerator(unittest.TestCase):
    def test_basic_mode_patterns(self) -> None:
        data = GenerationInput(
            first_names=("Jan",),
            last_names=("Kowalski",),
            numbers=("05",),
            domains=("wp.pl",),
            depth=DepthLevel.BASIC,
        )
        res = generate_emails(data)
        locals_set = {item.local_part for item in res.emails}
        expected = {
            "jan.kowalski",
            "jankowalski",
            "kowalski.jan",
            "j.kowalski",
            "jkowalski",
            "jan.k",
            "jan_kowalski",
            "jan-kowalski",
        }
        self.assertEqual(locals_set, expected)
        # Najbardziej prawdopodobny wzorzec na pierwszym miejscu
        self.assertEqual(res.emails[0].email, "jan.kowalski@wp.pl")

    def test_standard_mode_numbers_and_year_expansion(self) -> None:
        data = GenerationInput(
            first_names=("Jan",),
            last_names=("Kowalski",),
            numbers=("05",),
            domains=("wp.pl",),
            depth=DepthLevel.STANDARD,
            expand_years=True,
            pivot_year=26,
        )
        res = generate_emails(data)
        locals_set = {item.local_part for item in res.emails}
        self.assertIn("jankowalski05", locals_set)
        self.assertIn("jan.kowalski05", locals_set)
        self.assertIn("jan.kowalski.05", locals_set)
        self.assertIn("j.kowalski05", locals_set)
        self.assertIn("jankowalski2005", locals_set)
        self.assertIn("jan.kowalski2005", locals_set)
        # Brak prefiksów z trybu deep
        self.assertNotIn("05jankowalski", locals_set)

    def test_deep_mode_keywords_prefixes_reversed_initials(self) -> None:
        data = GenerationInput(
            first_names=("Jan",),
            last_names=("Kowalski",),
            keywords=("krakow",),
            numbers=("05",),
            domains=("wp.pl",),
            depth=DepthLevel.DEEP,
            pivot_year=26,
        )
        res = generate_emails(data)
        locals_set = {item.local_part for item in res.emails}
        self.assertIn("05jankowalski", locals_set)
        self.assertIn("kowalski05jan", locals_set)
        self.assertIn("jan.krakow", locals_set)
        self.assertIn("krakow05", locals_set)
        self.assertIn("jk05", locals_set)
        self.assertIn("j.k", locals_set)

    def test_gmail_dot_deduplication(self) -> None:
        data = GenerationInput(
            first_names=("Jan",),
            last_names=("Kowalski",),
            domains=("gmail.com",),
            depth=DepthLevel.BASIC,
        )
        res = generate_emails(data)
        emails = [item.email for item in res.emails]
        dotless = [item.local_part.replace(".", "") for item in res.emails]
        # Każda dotless forma występuje wyłącznie raz
        self.assertEqual(len(dotless), len(set(dotless)))
        # Zachowana jedna forma kanoniczna (najwyżej punktowana: jan.kowalski@gmail.com)
        self.assertIn("jan.kowalski@gmail.com", emails)
        self.assertNotIn("jankowalski@gmail.com", emails)
        # Brak niedozwolonych _ i - na Gmailu
        self.assertFalse(any("_" in e or "-" in e for e in emails))

    def test_compound_surname_in_generator(self) -> None:
        data = GenerationInput(
            first_names=("Jan",),
            last_names=("Nowak-Kowalski",),
            domains=("wp.pl",),
            depth=DepthLevel.BASIC,
        )
        res = generate_emails(data)
        locals_set = {item.local_part for item in res.emails}
        self.assertIn("jan.nowakkowalski", locals_set)
        self.assertIn("jan.nowak", locals_set)
        self.assertIn("jan.kowalski", locals_set)
        self.assertIn("jan.nowak-kowalski", locals_set)

    def test_limit_and_truncation(self) -> None:
        data = GenerationInput(
            first_names=("Jan",),
            last_names=("Kowalski",),
            numbers=("05", "99"),
            domains=("wp.pl", "onet.pl"),
            depth=DepthLevel.STANDARD,
            limit=5,
            pivot_year=26,
        )
        res = generate_emails(data)
        self.assertEqual(len(res.emails), 5)
        self.assertTrue(res.truncated)
        self.assertGreater(res.total_valid_unique, 5)
        # Pierwsze wyniki mają najwyższy score
        scores = [item.score for item in res.emails]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_no_duplicates_and_polish_chars(self) -> None:
        data = GenerationInput(
            first_names=("Łukasz", "Lukasz"),
            last_names=("Świątek",),
            domains=("wp.pl", "gmail.com"),
            depth=DepthLevel.STANDARD,
        )
        res = generate_emails(data)
        emails = [item.email for item in res.emails]
        self.assertEqual(len(emails), len(set(emails)))
        self.assertIn("lukasz.swiatek@wp.pl", emails)

    def test_empty_input_raises(self) -> None:
        with self.assertRaises(ValueError):
            generate_emails(GenerationInput(domains=("wp.pl",)))

    def test_only_keyword_generates_results(self) -> None:
        res = generate_emails(
            GenerationInput(keywords=("cybersec",), numbers=("99",), domains=("wp.pl",))
        )
        self.assertTrue(any(e.local_part == "cybersec" for e in res.emails))

    def test_estimate_candidates_positive(self) -> None:
        data = GenerationInput(
            first_names=("Jan",),
            last_names=("Kowalski",),
            numbers=("05",),
            domains=("wp.pl", "gmail.com"),
            depth=DepthLevel.STANDARD,
        )
        self.assertGreater(estimate_candidates(data), 0)


class TestFormattersAndCLI(unittest.TestCase):
    def _sample_result(self):
        return generate_emails(
            GenerationInput(
                first_names=("Jan",),
                last_names=("Kowalski",),
                domains=("wp.pl",),
                depth=DepthLevel.BASIC,
            )
        )

    def test_format_txt_csv_json(self) -> None:
        res = self._sample_result()

        txt = format_result(res, OutputFormat.TXT)
        self.assertEqual(txt.splitlines()[0], "jan.kowalski@wp.pl")

        csv_out = format_result(res, OutputFormat.CSV)
        rows = list(csv.DictReader(io.StringIO(csv_out)))
        self.assertEqual(rows[0]["email"], "jan.kowalski@wp.pl")
        self.assertEqual(rows[0]["local_part"], "jan.kowalski")
        self.assertEqual(rows[0]["domain"], "wp.pl")
        self.assertEqual(rows[0]["pattern"], "first.last")

        json_out = format_result(res, OutputFormat.JSON, depth=DepthLevel.BASIC)
        payload = json.loads(json_out)
        self.assertEqual(payload["metadata"]["count"], len(res.emails))
        self.assertEqual(payload["metadata"]["depth"], "basic")
        self.assertEqual(payload["results"][0]["email"], "jan.kowalski@wp.pl")

    def test_cli_stdout_and_quiet(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(["-f", "Jan", "-l", "Kowalski", "-d", "wp.pl", "--depth", "basic", "-q"])
        self.assertEqual(code, 0)
        self.assertEqual(stderr.getvalue(), "")
        lines = stdout.getvalue().splitlines()
        self.assertIn("jan.kowalski@wp.pl", lines)

    def test_cli_writes_json_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "wyniki.json"
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                code = main(
                    [
                        "-f",
                        "Jan",
                        "-l",
                        "Kowalski",
                        "-d",
                        "wp.pl",
                        "--depth",
                        "basic",
                        "--format",
                        "json",
                        "-o",
                        str(out_path),
                    ]
                )
            self.assertEqual(code, 0)
            self.assertTrue(out_path.exists())
            data = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertGreater(data["metadata"]["count"], 0)

    def test_cli_interactive_mode(self) -> None:
        answers = iter(
            [
                "1",         # tryb v1 (generator)
                "Jan",       # imiona
                "Kowalski",  # nazwiska
                "",          # username'y (-u)
                "",          # słowa kluczowe
                "05",        # liczby
                "custom",    # preset
                "wp.pl",     # własne domeny
                "basic",     # głębokość
                "t",         # rozwijanie roczników
                "t",         # reguły dostawców
                "10",        # limit
                "txt",       # format
                "",          # stdout
                "n",         # bez GHUNT-Masscan
                "n",         # bez --leaks
                "n",         # bez --user-scanner
                "n",         # bez --identity
                "n",         # bez --need-api-free
            ]
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch("builtins.input", side_effect=lambda _prompt="": next(answers)):
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main([])
        self.assertEqual(code, 0)
        self.assertIn("jan.kowalski@wp.pl", stdout.getvalue())


class TestGHuntIntegration(unittest.TestCase):
    def _load_ghunt_masscan_module(self):
        import importlib.util

        script = Path(__file__).resolve().parent.parent / "ghunt_masscan" / "ghunt-masscan.py"
        spec = importlib.util.spec_from_file_location("ghunt_masscan_mod", script)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_ghunt_masscan_has_no_google_maps_artifacts(self) -> None:
        script = Path(__file__).resolve().parent.parent / "ghunt_masscan" / "ghunt-masscan.py"
        source = script.read_text(encoding="utf-8")
        self.assertNotIn("fetch_maps_cities", source)
        self.assertNotIn("extract_cities_from_html", source)
        self.assertNotIn("--no-maps-scrape", source)
        self.assertNotIn("google.com/maps", source)

    def test_ghunt_masscan_parser_excludes_maps_and_keeps_core_data(self) -> None:
        mod = self._load_ghunt_masscan_module()
        sample_output = (
            "[+] Authenticated !\n"
            "Gaia ID : 12345678901234567890\n"
            "[+] Custom profile picture !\n"
            "=> https://lh3.googleusercontent.com/abc\n"
            "Last profile edit : 2025/01/10 12:34:56\n"
            "Activated Google services :\n"
            "- YouTube\n"
            "- Maps\n"
            "Profile page : https://www.google.com/maps/contrib/99999/reviews\n"
            "Reviews : 15\n"
            "Google Calendar : public\n"
            "[-] Maps profile restricted\n"
            "[-] Some other note\n"
        )
        parsed = mod.parse_ghunt_output("jan.kowalski@gmail.com", sample_output)
        self.assertTrue(parsed["exists"])
        self.assertTrue(parsed["authenticated"])
        self.assertNotIn("maps", parsed)
        self.assertEqual(parsed["services"], ["YouTube"])
        self.assertEqual(parsed["profile"]["gaia_id"], "12345678901234567890")
        self.assertTrue(parsed["calendar_public"])
        self.assertEqual(parsed["raw_flags"], ["Some other note"])

    def test_ghunt_masscan_error_classification(self) -> None:
        mod = self._load_ghunt_masscan_module()
        self.assertEqual(mod.classify_ghunt_error("Please run ghunt login"), "auth")
        self.assertEqual(mod.classify_ghunt_error("HTTP 429 Too Many Requests"), "rate_limit")
        self.assertIsNone(mod.classify_ghunt_error("No account found", returncode=1))
        self.assertEqual(mod.classify_ghunt_error("Unexpected crash", returncode=1), "runtime")

    def test_ghunt_masscan_load_emails_preserves_order(self) -> None:
        mod = self._load_ghunt_masscan_module()
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "mails.txt"
            p.write_text("# comment\nz@gmail.com\na@gmail.com\nz@gmail.com\n\n", encoding="utf-8")
            self.assertEqual(mod.load_emails(str(p)), ["z@gmail.com", "a@gmail.com"])

    def test_filter_emails_for_ghunt(self) -> None:
        from namesur.ghunt_adapter import filter_emails_for_ghunt
        from namesur.models import EmailResult

        emails = [
            EmailResult("jan.kowalski@gmail.com", "jan.kowalski", "gmail.com", "first.last", 100),
            EmailResult("jan.kowalski@icloud.com", "jan.kowalski", "icloud.com", "first.last", 100),
            EmailResult("jan.kowalski@wp.pl", "jan.kowalski", "wp.pl", "first.last", 100),
            EmailResult("jan.kowalski@op.pl", "jan.kowalski", "op.pl", "first.last", 100),
            EmailResult("jan.kowalski@googlemail.com", "jan.kowalski", "googlemail.com", "first.last", 100),
        ]
        # Domyślnie wszystkie domeny trafiają do GHunt (konto Google może używać iCloud/WP/OP/itd.)
        selected_default, skipped_default = filter_emails_for_ghunt(emails)
        self.assertEqual(len(selected_default), 5)
        self.assertEqual(skipped_default, 0)

        selected, skipped = filter_emails_for_ghunt(emails, scope="google")
        self.assertEqual(len(selected), 2)
        self.assertEqual(skipped, 3)

        selected_all, skipped_all = filter_emails_for_ghunt(emails, scope="all")
        self.assertEqual(len(selected_all), 5)
        self.assertEqual(skipped_all, 0)

        with self.assertRaises(ValueError):
            filter_emails_for_ghunt(emails, scope="invalid")

    def test_adapter_missing_ghunt_binary(self) -> None:
        from namesur.ghunt_adapter import GHuntNotInstalledError, GHuntOptions, run_ghunt_scan
        from namesur.models import EmailResult

        emails = [EmailResult("jan.kowalski@gmail.com", "jan.kowalski", "gmail.com", "first.last", 100)]
        with patch("namesur.ghunt_adapter.resolve_ghunt_binary", return_value=None):
            with self.assertRaises(GHuntNotInstalledError):
                run_ghunt_scan(emails, GHuntOptions(delay=0.0), stream_output=False)

    def test_adapter_end_to_end_with_mock_ghunt_cli(self) -> None:
        import os
        import stat
        from namesur.ghunt_adapter import (
            GHuntOptions,
            format_ghunt_result,
            run_ghunt_scan,
        )
        from namesur.models import EmailResult

        with tempfile.TemporaryDirectory() as tmpdir:
            fake_bin = Path(tmpdir) / "ghunt"
            fake_bin.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "email = sys.argv[2] if len(sys.argv) > 2 else ''\n"
                "if 'exists' in email:\n"
                "    print('[+] Authenticated !')\n"
                "    print('Gaia ID : 4242424242')\n"
                "    print('Activated Google services :')\n"
                "    print('- YouTube')\n"
                "    print('- Maps')\n"
                "    print('Profile page : https://www.google.com/maps/contrib/123/reviews')\n"
                "elif 'ratelimit' in email:\n"
                "    print('HTTP 429 Too Many Requests')\n"
                "    sys.exit(1)\n"
                "elif 'noauth' in email:\n"
                "    print('Please run ghunt login')\n"
                "    sys.exit(1)\n"
                "else:\n"
                "    print('No account found')\n",
                encoding="utf-8",
            )
            fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IEXEC)

            old_path = os.environ.get("PATH", "")
            with patch.dict(os.environ, {"PATH": f"{tmpdir}{os.pathsep}{old_path}"}):
                emails = [
                    EmailResult("exists.user@gmail.com", "exists.user", "gmail.com", "first.last", 100),
                    EmailResult("missing.user@gmail.com", "missing.user", "gmail.com", "first.last", 95),
                    EmailResult("missing.user@wp.pl", "missing.user", "wp.pl", "first.last", 95),
                ]
                res = run_ghunt_scan(emails, GHuntOptions(scope="google", delay=0.0), stream_output=False)
                self.assertEqual(res.exit_code, 0)
                self.assertEqual(res.selected_count, 2)
                self.assertEqual(res.skipped_count, 1)
                self.assertEqual(res.results[0]["status"], "EXISTS")
                self.assertEqual(res.results[0]["services"], ["YouTube"])
                self.assertNotIn("maps", res.results[0])
                self.assertEqual(res.results[1]["status"], "NOT_FOUND")

                # Sprawdzenie formaterów TXT, CSV, JSON
                self.assertIn("[EXISTS] exists.user@gmail.com", format_ghunt_result(res, OutputFormat.TXT))
                self.assertIn("exists.user@gmail.com,EXISTS,True,4242424242", format_ghunt_result(res, OutputFormat.CSV))
                parsed_json = json.loads(format_ghunt_result(res, OutputFormat.JSON))
                self.assertTrue(parsed_json["scan_info"]["google_maps_disabled"])

                # Rate limit -> exit_code 3 + aborted
                rl_res = run_ghunt_scan(
                    [EmailResult("ratelimit@gmail.com", "ratelimit", "gmail.com", "first", 90)],
                    GHuntOptions(delay=0.0),
                    stream_output=False,
                )
                self.assertEqual(rl_res.exit_code, 3)
                self.assertTrue(rl_res.aborted)
                self.assertIn("rate limit", rl_res.error_message.lower())

                # Brak sesji -> exit_code 2 + aborted
                auth_res = run_ghunt_scan(
                    [EmailResult("noauth@gmail.com", "noauth", "gmail.com", "first", 90)],
                    GHuntOptions(delay=0.0),
                    stream_output=False,
                )
                self.assertEqual(auth_res.exit_code, 2)
                self.assertTrue(auth_res.aborted)
                self.assertIn("ghunt login", auth_res.error_message.lower())

    def test_cli_check_ghunt_skips_when_no_google_domains(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(
                [
                    "-f",
                    "Jan",
                    "-l",
                    "Kowalski",
                    "-d",
                    "wp.pl",
                    "--depth",
                    "basic",
                    "--check-ghunt",
                    "--ghunt-scope",
                    "google",
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("Brak adresów w domenach Google", stderr.getvalue())

    def test_full_run_defaults_and_explicit_overrides(self) -> None:
        from namesur.cli import _apply_full_run_defaults, build_parser

        parser = build_parser()
        raw_argv = ["-f", "Jan", "-l", "Kowalski", "-u", "jkow99", "--full-run"]
        args = parser.parse_args(raw_argv)
        _apply_full_run_defaults(args, raw_argv)
        self.assertEqual(args.depth, "deep")
        self.assertEqual(args.preset, "all")
        self.assertEqual(args.limit, 50)
        self.assertEqual(args.format, "json")
        self.assertTrue(args.check_ghunt)
        self.assertEqual(args.ghunt_scope, "all")
        self.assertTrue(args.leaks)
        self.assertEqual(args.leaks_deep_limit, 25)
        self.assertTrue(args.user_scanner)
        self.assertEqual(args.user_scanner_limit, 25)
        self.assertTrue(args.user_scanner_cross_scan)
        self.assertTrue(args.maigret)
        self.assertEqual(args.maigret_top_sites, 300)
        self.assertTrue(args.identity)

        # Jawnie podane flagi mają pierwszeństwo nad domyślnymi wartościami --full-run
        override_argv = [
            "-f", "Jan", "-l", "Kowalski",
            "--full-run",
            "-d", "icloud.com", "wp.pl",
            "--depth", "basic",
            "--limit", "10",
            "--format", "csv",
            "--ghunt-scope", "google",
        ]
        args2 = parser.parse_args(override_argv)
        _apply_full_run_defaults(args2, override_argv)
        self.assertIsNone(args2.preset)
        self.assertEqual(args2.domains, ["icloud.com", "wp.pl"])
        self.assertEqual(args2.depth, "basic")
        self.assertEqual(args2.limit, 10)
        self.assertEqual(args2.format, "csv")
        self.assertEqual(args2.ghunt_scope, "google")
        self.assertTrue(args2.check_ghunt)
        self.assertTrue(args2.leaks)
        self.assertTrue(args2.user_scanner)
        self.assertTrue(args2.maigret)


if __name__ == "__main__":
    unittest.main()
