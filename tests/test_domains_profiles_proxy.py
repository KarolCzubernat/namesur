"""Testy jednostkowe dla domen Proton/Tuta/Microsoft, profili skanu, dry-run i proxy."""

from __future__ import annotations

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from namesur.cli import main
from namesur.config import RATE_LIMITS, SCAN_PROFILES, estimate_scan_plan
from namesur.domains import (
    ALL_PUBLIC_EMAIL_DOMAINS,
    DOMAIN_PRESETS,
    MICROSOFT_DOMAINS,
    MICROSOFT_REGIONAL_DOMAINS,
    PL_DOMAINS,
    PL_POPULAR_DOMAINS,
    PL_RARE_DOMAINS,
    POPULAR_DOMAINS,
    PROTON_ALIAS_DOMAINS,
    PROTON_DOMAINS,
    TUTA_DOMAINS,
    UNVERIFIED_REGIONAL_DOMAINS,
    filter_popular_domains,
    is_proton_alias_domain,
    is_rare_domain,
    resolve_domains,
)
from namesur.ghunt_adapter import filter_emails_for_ghunt
from namesur.identity.providers import gravatar_sha256
from namesur.leaks.providers import is_public_email_domain
from namesur.models import EmailResult
from namesur.providers import canonical_local_part
from namesur.proxy import (
    ProxyConfigurationError,
    build_urllib_opener,
    validate_proxy_url,
)


class TestExpandedDomainsAndDedup(unittest.TestCase):
    def test_proton_tuta_microsoft_presets_and_alias_exclusion(self) -> None:
        self.assertEqual(len(PROTON_DOMAINS), 4)
        self.assertEqual(len(TUTA_DOMAINS), 6)
        self.assertEqual(len(DOMAIN_PRESETS["privacy"]), 10)
        self.assertEqual(len(MICROSOFT_DOMAINS), 5)
        self.assertIn("windowslive.com", DOMAIN_PRESETS["all"])
        self.assertIn("outlook.de", MICROSOFT_REGIONAL_DOMAINS)
        self.assertIn("hotmail.co.uk", MICROSOFT_REGIONAL_DOMAINS)
        self.assertIn("live.nl", MICROSOFT_REGIONAL_DOMAINS)
        self.assertIn("hotmail.pl", UNVERIFIED_REGIONAL_DOMAINS)

        # Regionalne nie trafiają do domyślnego global ani all
        self.assertNotIn("outlook.de", DOMAIN_PRESETS["global"])
        self.assertNotIn("outlook.de", DOMAIN_PRESETS["all"])
        self.assertIn("outlook.de", DOMAIN_PRESETS["all_extended"])

        # PROTON_ALIAS_DOMAINS nigdy nie trafiają do domyślnych presetów
        for preset_name in ("proton", "tuta", "privacy", "global", "all", "all_extended"):
            preset_set = set(DOMAIN_PRESETS[preset_name])
            self.assertEqual(preset_set.intersection(PROTON_ALIAS_DOMAINS), set())
        self.assertTrue(is_proton_alias_domain("passmail.net"))
        self.assertTrue(is_proton_alias_domain("simplelogin.com"))

        # Łączenie wielu presetów przecinkiem
        merged = resolve_domains(preset="pl,privacy,microsoft")
        self.assertIn("wp.pl", merged)
        self.assertIn("proton.me", merged)
        self.assertIn("tuta.io", merged)
        self.assertIn("outlook.com", merged)
        self.assertEqual(len(merged), len(set(merged)))

    def test_canonical_dedup_proton_tuta_microsoft_and_gravatar(self) -> None:
        # Proton ignoruje . - _ oraz +tag w obrębie jednej domeny
        self.assertEqual(canonical_local_part("jan.kowalski", "proton.me"), "jankowalski")
        self.assertEqual(canonical_local_part("jan-kowalski", "proton.me"), "jankowalski")
        self.assertEqual(canonical_local_part("jan_kowalski", "proton.me"), "jankowalski")
        self.assertEqual(canonical_local_part("jan.kowalski+news", "protonmail.com"), "jankowalski")
        # Ale Gravatar zachowuje dokładny tekst adresu!
        self.assertNotEqual(
            gravatar_sha256("jan.kowalski@proton.me"),
            gravatar_sha256("jankowalski@proton.me"),
        )

        # Tuta zachowuje . - _ jako znaczące
        self.assertNotEqual(
            canonical_local_part("jan.kowalski", "tuta.io"),
            canonical_local_part("jankowalski", "tuta.io"),
        )
        self.assertNotEqual(
            canonical_local_part("jan_kowalski", "tutamail.com"),
            canonical_local_part("jan-kowalski", "tutamail.com"),
        )

        # Microsoft: kropki są znaczące, usuwa wyłącznie +tag
        self.assertNotEqual(
            canonical_local_part("jan.kowalski", "outlook.com"),
            canonical_local_part("jankowalski", "outlook.com"),
        )
        self.assertEqual(
            canonical_local_part("jan.kowalski+shop", "outlook.com"),
            "jan.kowalski",
        )
        self.assertEqual(
            canonical_local_part("jan.kowalski+tag", "hotmail.de"),
            "jan.kowalski",
        )

    def test_new_domains_excluded_from_domain_lookups_and_ghunt(self) -> None:
        for dom in ("proton.me", "pm.me", "tuta.io", "outlook.com", "hotmail.de", "live.nl", "passmail.net"):
            self.assertIn(dom, ALL_PUBLIC_EMAIL_DOMAINS)
            self.assertTrue(is_public_email_domain(dom))

        emails = [
            EmailResult("jan@gmail.com", "jan", "gmail.com", "first", 90),
            EmailResult("jan@icloud.com", "jan", "icloud.com", "first", 90),
            EmailResult("jan@wp.pl", "jan", "wp.pl", "first", 90),
            EmailResult("jan@proton.me", "jan", "proton.me", "first", 90),
            EmailResult("jan@tuta.io", "jan", "tuta.io", "first", 90),
            EmailResult("jan@outlook.com", "jan", "outlook.com", "first", 90),
            EmailResult("jan@hotmail.de", "jan", "hotmail.de", "first", 90),
            EmailResult("jan@passmail.net", "jan", "passmail.net", "first", 90),
        ]
        selected, skipped = filter_emails_for_ghunt(emails, scope="all")
        selected_domains = {e.domain for e in selected}
        self.assertEqual(selected_domains, {"gmail.com", "icloud.com", "wp.pl"})
        self.assertEqual(skipped, 5)

    def test_popular_only_classification_and_cli_flag(self) -> None:
        self.assertIn("pl_popular", DOMAIN_PRESETS)
        self.assertIn("popular", DOMAIN_PRESETS)
        self.assertEqual(set(PL_POPULAR_DOMAINS) | set(PL_RARE_DOMAINS), set(PL_DOMAINS))
        for dom in ("gmail.com", "wp.pl", "onet.pl", "interia.pl", "o2.pl", "op.pl", "icloud.com", "poczta.onet.pl", "onet.eu", "tlen.pl"):
            self.assertIn(dom, PL_POPULAR_DOMAINS)
            self.assertFalse(is_rare_domain(dom))
        for dom in ("gazeta.pl", "go2.pl", "int.pl", "vp.pl", "amorki.pl", "buziaczek.pl", "neostrada.pl"):
            self.assertIn(dom, PL_RARE_DOMAINS)
            self.assertTrue(is_rare_domain(dom))

        filtered = filter_popular_domains(["gmail.com", "amorki.pl", "gazeta.pl", "wp.pl", "moja-firma.pl"])
        self.assertEqual(filtered, ["gmail.com", "wp.pl", "moja-firma.pl"])

        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(["-u", "janek99", "-p", "all", "--popular-only", "--limit", "100", "--format", "txt"])
        self.assertEqual(code, 0)
        lines = [line.strip() for line in stdout.getvalue().splitlines() if line.strip()]
        self.assertIn("janek99@gmail.com", lines)
        self.assertIn("janek99@wp.pl", lines)
        self.assertIn("janek99@tlen.pl", lines)
        self.assertNotIn("janek99@amorki.pl", lines)
        self.assertNotIn("janek99@buziaczek.pl", lines)
        self.assertNotIn("janek99@gazeta.pl", lines)
        self.assertNotIn("janek99@go2.pl", lines)
        self.assertNotIn("janek99@int.pl", lines)
        self.assertNotIn("janek99@vp.pl", lines)
        self.assertEqual(len(lines), len(POPULAR_DOMAINS))


class TestScanProfilesDryRunAndProxy(unittest.TestCase):
    def test_rate_limits_and_scan_profile_tiers(self) -> None:
        self.assertEqual(RATE_LIMITS["xposedornot"].per_hour, 25)
        self.assertEqual(RATE_LIMITS["xposedornot"].per_day, 100)
        self.assertEqual(RATE_LIMITS["gravatar"].per_hour, 100)
        self.assertEqual(RATE_LIMITS["gitlab"].per_hour, 60)
        self.assertEqual(RATE_LIMITS["github_core"].per_hour, 60)
        self.assertEqual(RATE_LIMITS["github_search"].per_minute, 10)

        self.assertLess(SCAN_PROFILES["low"].local_limit, SCAN_PROFILES["medium"].local_limit)
        self.assertLess(SCAN_PROFILES["medium"].local_limit, SCAN_PROFILES["high"].local_limit)
        self.assertLess(SCAN_PROFILES["high"].local_limit, SCAN_PROFILES["max"].local_limit)

    def test_estimator_warns_when_exceeding_budget(self) -> None:
        plan = estimate_scan_plan(
            SCAN_PROFILES["high"],
            unique_email_count=300,
            domains=["gmail.com", "outlook.de"],
            enable_ghunt=False,
            enable_leaks=True,
            enable_identity=True,
            enable_user_scanner=True,
            enable_maigret=False,
            usernames_count=0,
            leaks_deep_limit=15,
            identity_email_limit=80,
            user_scanner_limit=30,
            maigret_top_sites=0,
            xon_remaining_hour=5,
            xon_remaining_day=20,
            gravatar_remaining_hour=10,
        )
        self.assertGreater(plan["estimated_seconds"], 0)
        self.assertTrue(any("XposedOrNot" in w for w in plan["warnings"]))
        self.assertTrue(any("Gravatar" in w for w in plan["warnings"]))

    def test_cli_dry_run_makes_zero_network_calls(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(
                [
                    "-f", "Jan",
                    "-l", "Kowalski",
                    "--preset", "privacy",
                    "--scan-profile", "low",
                    "--leaks",
                    "--identity",
                    "--dry-run",
                ]
            )
        self.assertEqual(code, 0)
        out = stdout.getvalue()
        self.assertIn("Plan skanu (profil: low)", out)
        self.assertIn("Planowane zapytania:", out)

    def test_proxy_validation_http_and_socks5_missing_msg(self) -> None:
        self.assertEqual(validate_proxy_url("http://127.0.0.1:8080"), "http://127.0.0.1:8080")
        opener = build_urllib_opener("http://127.0.0.1:8080")
        self.assertTrue(callable(opener))

        with self.assertRaises(ProxyConfigurationError):
            validate_proxy_url("ftp://127.0.0.1:21")

        # Symulacja braku opcjonalnego PySocks przy socks5://
        import builtins

        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name in {"socks", "sockshandler"}:
                raise ImportError("No module named 'socks'")
            return real_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=fake_import):
            with self.assertRaises(ProxyConfigurationError) as ctx:
                build_urllib_opener("socks5h://127.0.0.1:1080")
        self.assertIn("PySocks", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
