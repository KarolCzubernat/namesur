"""Testy jednostkowe podsystemu --leaks (bez prawdziwych wywołań sieciowych)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import tempfile
import time
import unittest
import urllib.error
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from namesur.cli import main
from namesur.leaks.cache import LeaksCache
from namesur.leaks.enricher import CatalogIndex
from namesur.leaks.formatters import (
    format_leaks_csv,
    format_leaks_json,
    format_leaks_txt,
)
from namesur.leaks.http_client import HttpResult, RateLimitedHttpClient
from namesur.leaks.models import LeakOptions, ProviderOutcome
from namesur.leaks.pipeline import parse_providers_arg, run_leak_pipeline
from namesur.leaks.providers import (
    HIBPCatalogClient,
    HudsonRockClient,
    LeakCheckClient,
    XposedOrNotClient,
    hash_email_for_leakcheck,
    is_public_email_domain,
    parse_hudsonrock_response,
    parse_leakcheck_response,
    parse_xon_breach_analytics,
    parse_xon_catalog,
    parse_xon_check_email,
)
from namesur.leaks.scoring import score_candidate
from namesur.models import EmailResult


class _FakeHttpResponse:
    def __init__(self, payload: Any, status: int = 200) -> None:
        self.status = status
        self._body = json.dumps(payload).encode("utf-8") if not isinstance(payload, str) else payload.encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        return None


class _MockHttpClient:
    """Prosty mock RateLimitedHttpClient zapisujący wywołania i nagłówki."""

    def __init__(self, routes: dict[str, HttpResult | list[HttpResult]]) -> None:
        self.routes = routes
        self.calls: list[tuple[str, str]] = []

    def get_json(
        self,
        provider: str,
        url: str,
        min_interval: float = 0.0,
        extra_headers: dict[str, str] | None = None,
    ) -> HttpResult:
        self.calls.append((provider, url))
        for pattern, resp in self.routes.items():
            if pattern in url:
                if isinstance(resp, list):
                    return resp.pop(0) if len(resp) > 1 else resp[0]
                return resp
        return HttpResult(status_code=404, error="HTTP 404: Not Found")


class TestLeakCheckProvider(unittest.TestCase):
    def test_sha256_truncation_to_24_hex(self) -> None:
        email = "  Jan.Kowalski@Gmail.COM "
        expected = hashlib.sha256(b"jan.kowalski@gmail.com").hexdigest()[:24]
        digest = hash_email_for_leakcheck(email)
        self.assertEqual(len(digest), 24)
        self.assertEqual(digest, expected)

    def test_parse_hit_and_misses(self) -> None:
        hit_payload = {
            "success": True,
            "found": 3,
            "fields": ["username", "first_name", "address"],
            "sources": [
                {"name": "Evony.com", "date": "2016-07"},
                {"name": "Zynga.com", "date": "2019-09"},
            ],
        }
        status, data, msg = parse_leakcheck_response(hit_payload)
        self.assertEqual(status, "hit")
        self.assertEqual(data["found"], 3)
        self.assertEqual(data["fields"], ["username", "first_name", "address"])
        self.assertEqual(len(data["sources"]), 2)
        self.assertEqual(msg, "")

        # success: false
        status_nf1, data_nf1, _ = parse_leakcheck_response({"success": False, "error": "Not found"})
        self.assertEqual(status_nf1, "not_found")
        self.assertEqual(data_nf1["found"], 0)

        # found: 0
        status_nf2, data_nf2, _ = parse_leakcheck_response({"success": True, "found": 0, "sources": []})
        self.assertEqual(status_nf2, "not_found")
        self.assertEqual(data_nf2["found"], 0)

    def test_leakcheck_uses_hash_by_default_and_plain_with_flag(self) -> None:
        cache = LeaksCache(":memory:")
        try:
            mock_http = _MockHttpClient(
                {"leakcheck.io/api/public": HttpResult(status_code=200, data={"success": False, "error": "Not found"})}
            )
            opts_hash = LeakOptions(use_hash_leakcheck=True, leakcheck_interval=0.0, use_cache=False)
            client_hash = LeakCheckClient(mock_http, cache, opts_hash)  # type: ignore[arg-type]
            client_hash.check_email("jan.kowalski@gmail.com")
            expected_hash = hash_email_for_leakcheck("jan.kowalski@gmail.com")
            self.assertIn(f"check={expected_hash}", mock_http.calls[0][1])

            opts_plain = LeakOptions(use_hash_leakcheck=False, leakcheck_interval=0.0, use_cache=False)
            client_plain = LeakCheckClient(mock_http, cache, opts_plain)  # type: ignore[arg-type]
            client_plain.check_email("jan.kowalski@gmail.com")
            self.assertIn("check=jan.kowalski%40gmail.com", mock_http.calls[1][1])
        finally:
            cache.close()


class TestXposedOrNotProvider(unittest.TestCase):
    def test_http_200_error_not_found_trap(self) -> None:
        status, data, _ = parse_xon_check_email({"Error": "Not found", "email": None})
        self.assertEqual(status, "not_found")
        self.assertEqual(data["breaches"], [])

    def test_nested_breaches_flattening(self) -> None:
        payload = {
            "breaches": [["Adobe", "LinkedIn"], ["Dropbox"]],
            "email": "test@example.com",
            "status": "success",
        }
        status, data, _ = parse_xon_check_email(payload)
        self.assertEqual(status, "hit")
        self.assertEqual(data["breaches"], ["Adobe", "LinkedIn", "Dropbox"])

    def test_mixed_casing_analytics_vs_catalog(self) -> None:
        analytics_payload = {
            "BreachesSummary": {"site": "Adobe;LinkedIn"},
            "ExposedBreaches": {
                "breaches_details": [
                    {
                        "breach": "Adobe",
                        "details": "Adobe breach description",
                        "domain": "adobe.com",
                        "industry": "Technology",
                        "password_risk": "hardtocrack",
                        "xposed_date": "2013",
                        "xposed_records": 152445165,
                    }
                ]
            },
            "BreachMetrics": {
                "risk": [{"risk_label": "Medium", "risk_score": 45}],
                "industry": [[["tech", 1]]],
            },
            "PastesSummary": {"cnt": 0, "domain": "", "tmpstmp": ""},
            "PasteMetrics": None,
        }
        parsed_analytics = parse_xon_breach_analytics(analytics_payload)
        self.assertEqual(parsed_analytics["summary_sites"], ["Adobe", "LinkedIn"])
        self.assertEqual(parsed_analytics["breaches_details"][0]["breach"], "Adobe")
        self.assertEqual(parsed_analytics["breaches_details"][0]["xposed_records"], 152445165)
        self.assertEqual(parsed_analytics["risk"]["risk_label"], "Medium")
        self.assertEqual(parsed_analytics["pastes_count"], 0)

        catalog_payload = {
            "exposedBreaches": [
                {
                    "breachID": "Adobe",
                    "breachedDate": "2013-10-04T00:00:00+00:00",
                    "domain": "adobe.com",
                    "industry": "Technology",
                    "exposedData": ["Email addresses", "Passwords", "Usernames"],
                    "exposedRecords": 152445165,
                    "passwordRisk": "hardtocrack",
                    "verified": True,
                    "breachType": "Global",
                }
            ]
        }
        parsed_catalog = parse_xon_catalog(catalog_payload)
        self.assertEqual(len(parsed_catalog), 1)
        self.assertEqual(parsed_catalog[0]["breachID"], "Adobe")
        self.assertIn("Usernames", parsed_catalog[0]["exposedData"])


class TestHudsonRockProvider(unittest.TestCase):
    def test_defensive_parsing_positive_negative_unknown(self) -> None:
        pos_status, pos_data, _ = parse_hudsonrock_response(
            {
                "message": "This email address is associated with a computer that was infected",
                "stealers": [{"computer_name": "PC-1", "password": "SHOULD_BE_STRIPPED"}],
                "total_user_services": 12,
            }
        )
        self.assertEqual(pos_status, "hit")
        self.assertTrue(pos_data["hit"])
        self.assertFalse(pos_data["schema_unverified"])
        # Upewniamy się, że wrażliwe klucze zostały usunięte
        self.assertNotIn("password", pos_data["raw_summary"]["stealers"][0])

        neg_status, neg_data, _ = parse_hudsonrock_response(
            {
                "message": "This email address is not associated with a computer that was infected by an info-stealer.",
                "stealers": [],
            }
        )
        self.assertEqual(neg_status, "not_found")
        self.assertFalse(neg_data["hit"])
        self.assertFalse(neg_data["schema_unverified"])

        # Nieznany schemat -> schema_unverified=True, bez wyjątku
        unk_status, unk_data, unk_msg = parse_hudsonrock_response({"unexpected_blob": {"alpha": 1}})
        self.assertEqual(unk_status, "not_found")
        self.assertTrue(unk_data["schema_unverified"])
        self.assertIn("schema_unverified", unk_msg)

    def test_skips_public_domains_in_search_by_domain(self) -> None:
        self.assertTrue(is_public_email_domain("gmail.com"))
        self.assertTrue(is_public_email_domain("wp.pl"))
        self.assertTrue(is_public_email_domain("onet.pl"))
        self.assertFalse(is_public_email_domain("acme-corp.pl"))

        cache = LeaksCache(":memory:")
        try:
            mock_http = _MockHttpClient(
                {"search-by-domain": HttpResult(status_code=200, data={"stealers": [], "employees": 2})}
            )
            client = HudsonRockClient(mock_http, cache, LeakOptions(hudsonrock_interval=0.0))  # type: ignore[arg-type]

            skipped = client.search_by_domain("gmail.com")
            self.assertEqual(skipped.status, "disabled")
            self.assertEqual(len(mock_http.calls), 0)

            custom = client.search_by_domain("acme-corp.pl")
            self.assertEqual(custom.status, "hit")
            self.assertEqual(len(mock_http.calls), 1)
        finally:
            cache.close()


class TestHIBPCatalogAndEnrichment(unittest.TestCase):
    def test_user_agent_header_sent_and_catalog_cached(self) -> None:
        captured_headers: list[dict[str, str]] = []

        def fake_opener(req, timeout=15.0):
            captured_headers.append({k.lower(): v for k, v in req.header_items()})
            return _FakeHttpResponse(
                [
                    {
                        "Name": "Adobe",
                        "Title": "Adobe",
                        "Domain": "adobe.com",
                        "BreachDate": "2013-10-04",
                        "PwnCount": 152445165,
                        "DataClasses": ["Email addresses", "Usernames"],
                        "IsVerified": True,
                        "IsSensitive": False,
                        "Description": "<p>Test description</p>",
                    }
                ]
            )

        http = RateLimitedHttpClient(user_agent="namesur-test/1.0", opener=fake_opener, sleep_fn=lambda _s: None)
        cache = LeaksCache(":memory:")
        try:
            client = HIBPCatalogClient(http, cache, LeakOptions(hibp_interval=0.0))
            entries1, status1 = client.fetch_catalog()
            self.assertEqual(status1, "ok")
            self.assertEqual(len(entries1), 1)
            self.assertEqual(captured_headers[0]["user-agent"], "namesur-test/1.0")

            # Drugie pobranie z cache (zero nowych żądań)
            entries2, status2 = client.fetch_catalog()
            self.assertEqual(status2, "cache")
            self.assertEqual(len(entries2), 1)
            self.assertEqual(len(captured_headers), 1)
        finally:
            cache.close()

    def test_deduplicates_incidents_across_sources_and_enriches(self) -> None:
        hibp_cat = [
            {
                "Name": "Adobe",
                "Title": "Adobe Systems",
                "Domain": "adobe.com",
                "BreachDate": "2013-10-04",
                "PwnCount": 152445165,
                "DataClasses": ["Email addresses", "Usernames"],
                "IsVerified": True,
                "IsSensitive": False,
                "Description": "<b>Adobe</b> incident.",
            }
        ]
        xon_cat = [
            {
                "breachID": "Adobe",
                "breachedDate": "2013-10-04",
                "domain": "adobe.com",
                "industry": "Technology",
                "exposedData": ["Email addresses", "Passwords"],
                "exposedRecords": 152445165,
                "passwordRisk": "hardtocrack",
                "verified": True,
            }
        ]
        idx = CatalogIndex(hibp_catalog=hibp_cat, xon_catalog=xon_cat)
        merged = idx.build_and_merge_incidents(
            leakcheck_sources=[{"name": "Adobe.com", "date": "2013-10"}],
            xon_breach_names=["Adobe"],
            xon_details=[],
        )
        self.assertEqual(len(merged), 1)
        inc = merged[0]
        self.assertTrue(inc.catalog_enriched)
        self.assertEqual(inc.industry, "Technology")
        self.assertEqual(inc.description, "Adobe incident.")
        self.assertIn("leakcheck", inc.sources)
        self.assertIn("xposedornot", inc.sources)
        self.assertIn("hibp_catalog", inc.sources)


class TestRateLimiterBudgetAndResilience(unittest.TestCase):
    def test_persistent_xon_budget_hourly_and_daily(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cache.sqlite3"
            now = time.time()

            with LeaksCache(db_path) as cache:
                for _ in range(25):
                    cache.record_request("xposedornot", now=now)

            # Nowa instancja cache odczytuje ten sam budżet z dysku
            with LeaksCache(db_path) as cache2:
                mock_http = _MockHttpClient(
                    {"check-email": HttpResult(status_code=200, data={"Error": "Not found", "email": None})}
                )
                client = XposedOrNotClient(
                    mock_http,  # type: ignore[arg-type]
                    cache2,
                    LeakOptions(xon_hourly_limit=25, xon_daily_limit=100, xposedornot_interval=0.0),
                )
                outcome = client.check_email("jan@gmail.com")
                self.assertEqual(outcome.status, "skipped_quota")
                self.assertEqual(len(mock_http.calls), 0)

                # Sprawdzenie limitu dziennego (symulacja >1h temu)
                for _ in range(75):
                    cache2.record_request("xposedornot", now=now - 7200)
                budget = cache2.get_budget_usage("xposedornot", 25, 100, now=now)
                self.assertEqual(budget["used_last_day"], 100)
                self.assertEqual(budget["remaining_day"], 0)

    def test_503_retry_backoff_and_429_graceful_degradation(self) -> None:
        sleeps: list[float] = []
        attempts = {"count": 0}

        def flaky_opener(req, timeout=15.0):
            attempts["count"] += 1
            if attempts["count"] <= 2:
                raise urllib.error.HTTPError(req.full_url, 503, "Service Unavailable", hdrs=None, fp=io.BytesIO(b""))
            return _FakeHttpResponse({"success": True, "found": 1, "sources": [{"name": "Test", "date": "2020-01"}]})

        http = RateLimitedHttpClient(
            user_agent="test/1.0",
            max_retries=2,
            sleep_fn=sleeps.append,
            opener=flaky_opener,
        )
        res = http.get_json("leakcheck", "https://leakcheck.io/api/public?check=abcd")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(attempts["count"], 3)
        self.assertEqual(sleeps, [1.0, 2.0])

        # HTTP 429 zatrzymuje tylko jednego dostawcę, pozostałe działają dalej
        routes = {
            "leakcheck.io": HttpResult(status_code=429, rate_limited=True, error="429"),
            "api.xposedornot.com/v1/breaches": HttpResult(status_code=200, data={"exposedBreaches": []}),
            "api.xposedornot.com/v1/check-email": HttpResult(
                status_code=200, data={"breaches": [["Adobe"]], "status": "success"}
            ),
            "cavalier.hudsonrock.com": HttpResult(status_code=200, data={"stealers": []}),
            "haveibeenpwned.com/api/v3/breaches": HttpResult(status_code=200, data=[]),
        }
        mock_http = _MockHttpClient(routes)
        with LeaksCache(":memory:") as cache:
            report = run_leak_pipeline(
                [
                    EmailResult("jan.kowalski@gmail.com", "jan.kowalski", "gmail.com", "first.last", 100),
                    EmailResult("anna.nowak@gmail.com", "anna.nowak", "gmail.com", "first.last", 95),
                ],
                LeakOptions(
                    leakcheck_interval=0.0,
                    xposedornot_interval=0.0,
                    hudsonrock_interval=0.0,
                    hibp_interval=0.0,
                ),
                http_client=mock_http,  # type: ignore[arg-type]
                cache=cache,
            )
        self.assertEqual(report.assessments[0].provider_statuses["leakcheck"], "rate_limited")
        self.assertEqual(report.assessments[0].provider_statuses["xposedornot"], "hit")
        self.assertTrue(any("429" in w for w in report.warnings))


class TestScoringPipelineAndCLI(unittest.TestCase):
    def test_canonical_gmail_dedup_before_network(self) -> None:
        mock_http = _MockHttpClient(
            {
                "haveibeenpwned.com": HttpResult(status_code=200, data=[]),
                "api.xposedornot.com/v1/breaches": HttpResult(status_code=200, data={"exposedBreaches": []}),
                "api.xposedornot.com/v1/check-email": HttpResult(
                    status_code=200, data={"Error": "Not found", "email": None}
                ),
                "leakcheck.io": HttpResult(status_code=200, data={"success": False, "error": "Not found"}),
                "cavalier.hudsonrock.com": HttpResult(status_code=200, data={"stealers": []}),
            }
        )
        emails = [
            EmailResult("jan.kowalski@gmail.com", "jan.kowalski", "gmail.com", "first.last", 100),
            EmailResult("jankowalski@gmail.com", "jankowalski", "gmail.com", "firstlast", 96),
        ]
        with LeaksCache(":memory:") as cache:
            report = run_leak_pipeline(
                emails,
                LeakOptions(
                    leakcheck_interval=0.0,
                    xposedornot_interval=0.0,
                    hudsonrock_interval=0.0,
                    hibp_interval=0.0,
                ),
                http_client=mock_http,  # type: ignore[arg-type]
                cache=cache,
            )
        self.assertEqual(report.metadata["duplicates_removed_before_network"], 1)
        self.assertEqual(len(report.assessments), 1)
        leakcheck_calls = [c for c in mock_http.calls if c[0] == "leakcheck"]
        self.assertEqual(len(leakcheck_calls), 1)

    def test_temporal_anomaly_and_collision_flags_with_reasons(self) -> None:
        from namesur.leaks.models import BreachIncident

        email = EmailResult("jan.kowalski@gmail.com", "jan.kowalski", "gmail.com", "first.last", 100)
        outcomes = {
            "leakcheck": ProviderOutcome("leakcheck", "hit"),
            "xposedornot": ProviderOutcome("xposedornot", "not_found"),
            "hudsonrock": ProviderOutcome("hudsonrock", "not_found"),
        }
        breaches = [
            BreachIncident(
                key="oldsite",
                name="OldSite",
                date="2003-05",
                data_classes=["Email addresses", "first_name"],
                sources=["leakcheck"],
            )
        ]
        assessment = score_candidate(
            email=email,
            provider_outcomes=outcomes,
            breaches=breaches,
            exposed_categories=["first_name"],
            infostealer_summary={"email_hit": False, "matched_usernames": [], "domain_hit": False},
            birth_years=(2005,),
            has_user_keyword=False,
        )
        self.assertIn("anomalia_czasowa", assessment.flags)
        self.assertIn("kolizja_nazwiska", assessment.flags)
        self.assertTrue(any("2003" in r and "2005" in r for r in assessment.reasons))
        self.assertTrue(any("kolizja_nazwiska" in r for r in assessment.reasons))

    def test_combined_ghunt_and_leaks_ranking_and_formatters(self) -> None:
        routes = {
            "haveibeenpwned.com": HttpResult(status_code=200, data=[]),
            "api.xposedornot.com/v1/breaches": HttpResult(status_code=200, data={"exposedBreaches": []}),
            "api.xposedornot.com/v1/check-email/jan.kowalski": HttpResult(
                status_code=200, data={"breaches": [["Adobe"]], "status": "success"}
            ),
            "api.xposedornot.com/v1/breach-analytics": HttpResult(
                status_code=200,
                data={
                    "BreachesSummary": {"site": "Adobe"},
                    "ExposedBreaches": {"breaches_details": [{"breach": "Adobe", "xposed_date": "2013"}]},
                    "BreachMetrics": {"risk": [{"risk_label": "High", "risk_score": 70}]},
                },
            ),
            "api.xposedornot.com/v1/check-email": HttpResult(
                status_code=200, data={"Error": "Not found", "email": None}
            ),
            "leakcheck.io": HttpResult(
                status_code=200,
                data={
                    "success": True,
                    "found": 1,
                    "fields": ["first_name", "username"],
                    "sources": [{"name": "Adobe", "date": "2013-10"}],
                },
            ),
            "cavalier.hudsonrock.com": HttpResult(status_code=200, data={"stealers": []}),
        }
        mock_http = _MockHttpClient(routes)
        emails = [
            EmailResult("jan.kowalski@gmail.com", "jan.kowalski", "gmail.com", "first.last", 100),
            EmailResult("j.kowalski@gmail.com", "j.kowalski", "gmail.com", "f.last", 90),
        ]
        ghunt_results = [
            {
                "email": "jan.kowalski@gmail.com",
                "status": "EXISTS",
                "exists": True,
                "profile": {"gaia_id": "111222333", "last_edit": "2025/02/01 10:00:00"},
                "services": ["YouTube"],
                "calendar_public": False,
            },
            {
                "email": "j.kowalski@gmail.com",
                "status": "NOT_FOUND",
                "exists": False,
            },
        ]
        with LeaksCache(":memory:") as cache:
            report = run_leak_pipeline(
                emails,
                LeakOptions(
                    leakcheck_interval=0.0,
                    xposedornot_interval=0.0,
                    hudsonrock_interval=0.0,
                    hibp_interval=0.0,
                    deep_limit=5,
                ),
                ghunt_results=ghunt_results,
                http_client=mock_http,  # type: ignore[arg-type]
                cache=cache,
            )

        self.assertEqual(report.assessments[0].email, "jan.kowalski@gmail.com")
        self.assertGreater(report.assessments[0].score, report.assessments[1].score)
        self.assertEqual(report.assessments[0].confidence, "wysokie")
        self.assertEqual(report.assessments[0].ghunt_summary["status"], "EXISTS")

        # Formatters
        txt = format_leaks_txt(report)
        self.assertIn("jan.kowalski@gmail.com", txt)

        csv_out = format_leaks_csv(report)
        rows = list(csv.DictReader(io.StringIO(csv_out)))
        self.assertEqual(rows[0]["email"], "jan.kowalski@gmail.com")
        self.assertEqual(rows[0]["ghunt_status"], "EXISTS")

        json_payload = json.loads(format_leaks_json(report))
        self.assertIn("disclaimer", json_payload["metadata"])
        self.assertEqual(json_payload["results"][0]["email"], "jan.kowalski@gmail.com")

    def test_parse_providers_validation(self) -> None:
        self.assertEqual(
            parse_providers_arg("leakcheck,hudsonrock"),
            frozenset({"leakcheck", "hudsonrock"}),
        )
        with self.assertRaises(ValueError):
            parse_providers_arg("leakcheck,nieistniejacy")

    def test_cli_leaks_flag_mocked(self) -> None:
        from namesur.leaks.models import CandidateAssessment, LeaksReport

        fake_report = LeaksReport(
            assessments=[
                CandidateAssessment(
                    email="jan.kowalski@gmail.com",
                    local_part="jan.kowalski",
                    domain="gmail.com",
                    pattern="first.last",
                    pattern_score=100,
                    score=72,
                    confidence="wysokie",
                    reasons=["test"],
                )
            ],
            metadata={
                "disclaimer": "Heurystyka",
                "candidates_input": 1,
                "candidates_unique": 1,
                "duplicates_removed_before_network": 0,
                "enabled_providers": ["leakcheck"],
                "leakcheck_hashed": True,
                "catalogs": {},
            },
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch("namesur.leaks.run_leak_pipeline", return_value=fake_report) as mock_run:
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
                        "--leaks",
                        "--leaks-providers",
                        "leakcheck",
                        "--format",
                        "json",
                    ]
                )
        self.assertEqual(code, 0)
        self.assertTrue(mock_run.called)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["results"][0]["score"], 72)


if __name__ == "__main__":
    unittest.main()
