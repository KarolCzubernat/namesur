"""Mockowane testy jednostkowe dla warstwy `--need-api-free` (33 usługi)."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from namesur.cli import main as cli_main
from namesur.doctor import collect_doctor_report
from namesur.free_apis.cache import FreeApiCache
from namesur.free_apis.http_client import FreeApiHttpClient, FreeApiResponse
from namesur.free_apis.keys import KeyStore, format_keys_status, load_api_keys, mask_secret, update_env_file
from namesur.free_apis.pipeline import (
    FreeApiOptions,
    apply_free_apis_to_assessments,
    parse_free_api_providers_arg,
    run_free_api_pipeline,
)
from namesur.free_apis.providers_b2b import PDLClient, RocketReachClient
from namesur.free_apis.providers_core_serp import GitHubPatClient, GravatarKeyClient, StackExchangeClient
from namesur.free_apis.providers_infra import parse_gus_regon_inner_xml
from namesur.free_apis.providers_leaks import (
    BreachDirectoryClient,
    IntelXClient,
    LeakLookupClient,
    RansomwareLiveClient,
)
from namesur.free_apis.registry import API_REGISTRY, API_SERVICES, ALL_FREE_API_IDS
from namesur.leaks.formatters import format_leaks_csv, format_leaks_json
from namesur.leaks.models import BreachIncident, CandidateAssessment, LeaksReport


class _FakeHttp:
    """Prosty mock klienta HTTP rejestrujący wywołania."""

    def __init__(self, routes: list[FreeApiResponse] | None = None, handler=None) -> None:
        self.routes = list(routes or [])
        self.handler = handler
        self.calls: list[tuple[str, str, str, dict[str, str]]] = []

    def request(self, provider, method, url, *, headers=None, body=None, min_interval=0.0, parse_json=True):
        self.calls.append((provider, method, url, dict(headers or {})))
        if self.handler:
            return self.handler(provider, method, url, headers or {}, body)
        if self.routes:
            return self.routes.pop(0)
        return FreeApiResponse(status_code=404, text="", data=None)

    def get_json(self, provider, url, *, headers=None, min_interval=0.0):
        return self.request(provider, "GET", url, headers=headers, min_interval=min_interval)

    def post_json(self, provider, url, payload, *, headers=None, min_interval=0.0):
        return self.request(
            provider,
            "POST",
            url,
            headers=headers,
            body=json.dumps(payload).encode("utf-8"),
            min_interval=min_interval,
        )


class TestRegistryAndKeys(unittest.TestCase):
    def test_registry_has_exact_33_services(self) -> None:
        self.assertEqual(len(API_SERVICES), 33)
        self.assertEqual(len(ALL_FREE_API_IDS), 33)
        by_cat: dict[str, int] = {}
        for spec in API_SERVICES:
            by_cat[spec.category] = by_cat.get(spec.category, 0) + 1
        self.assertEqual(by_cat, {"A": 4, "B": 6, "C": 12, "D": 3, "E": 8})

    def test_env_priority_and_chmod_0600(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            user_env = td / "user.env"
            proj_env = td / "project.env"
            custom_env = td / "custom.env"

            update_env_file(
                user_env,
                {"GITHUB_TOKEN": "user_gh_123456", "TAVILY_API_KEY": "user_tv_123456"},
            )
            update_env_file(
                proj_env,
                {"GITHUB_TOKEN": "proj_gh_123456"},
            )
            update_env_file(
                custom_env,
                {"TAVILY_API_KEY": "custom_tv_123456"},
            )

            if os.name != "nt":
                mode = os.stat(user_env).st_mode & 0o777
                self.assertEqual(mode, 0o600)

            store = load_api_keys(
                keys_file=custom_env,
                env={"GITHUB_TOKEN": "env_gh_123456"},
                project_env=proj_env,
                user_env=user_env,
            )
            self.assertEqual(store.get("GITHUB_TOKEN"), "env_gh_123456")
            self.assertEqual(store.get_source("GITHUB_TOKEN"), "env")
            self.assertEqual(store.get("TAVILY_API_KEY"), "custom_tv_123456")
            self.assertTrue(store.get_source("TAVILY_API_KEY").startswith("keys-file:"))

    def test_mask_secret_and_redact_text(self) -> None:
        secret = "ghp_SUPERSECRETTOKEN9999"
        self.assertEqual(mask_secret(secret), "ghp_...9999")
        self.assertNotIn(secret, mask_secret(secret))

        store = KeyStore(values={"GITHUB_TOKEN": secret}, sources={"GITHUB_TOKEN": "env"})
        self.assertNotIn(secret, format_keys_status(store))
        self.assertEqual(store.redact_text(f"err={secret}"), "err=[REDACTED]")

    def test_parse_providers_arg_validation(self) -> None:
        self.assertEqual(parse_free_api_providers_arg("github,tavily"), frozenset({"github", "tavily"}))
        with self.assertRaises(ValueError):
            parse_free_api_providers_arg("unknown_service")


class TestTrickyParsers(unittest.TestCase):
    def test_github_code_search_filters_noreply(self) -> None:
        fake = _FakeHttp(
            routes=[
                FreeApiResponse(
                    status_code=200,
                    data={
                        "total_count": 2,
                        "items": [
                            {"repository": {"full_name": "u/r"}, "name": "123+alice@users.noreply.github.com", "path": "a", "html_url": ""},
                            {"repository": {"full_name": "u/r"}, "name": "alice@example.org", "path": "b", "html_url": ""},
                        ],
                    },
                )
            ]
        )
        store = KeyStore(values={"GITHUB_TOKEN": "tok_1234567890"})
        res = GitHubPatClient(fake, store, cache=None).search_code_emails("alice")
        self.assertEqual(res["status"], "hit")
        self.assertEqual(res["found_emails"], ["alice@example.org"])

    def test_stackexchange_gzip_decompression(self) -> None:
        payload_bytes = gzip.compress(json.dumps({"items": [{"user_id": 1, "display_name": "Jan"}], "quota_remaining": 9999}).encode("utf-8"))

        class _RespCtx:
            status = 200
            headers = {"Content-Encoding": "gzip"}

            def read(self):
                return payload_bytes

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return None

        http = FreeApiHttpClient(opener=lambda _req, timeout=10: _RespCtx(), sleep_fn=lambda _s: None)
        store = KeyStore(values={"STACKEXCHANGE_API_KEY": "se_key_12345"})
        res = StackExchangeClient(http, store, cache=None).search_users("Jan")
        self.assertEqual(res["status"], "hit")
        self.assertEqual(res["users"][0]["display_name"], "Jan")

    def test_gravatar_dot_sensitive_hash_and_extended_fields(self) -> None:
        fake = _FakeHttp(
            routes=[
                FreeApiResponse(
                    status_code=200,
                    data={
                        "display_name": "Jan K",
                        "registration_date": "2010-05-01T00:00:00Z",
                        "interests": ["python"],
                        "languages": ["pl"],
                        "gallery": [{"url": "https://x"}],
                        "number_verified_accounts": 2,
                    },
                )
            ]
        )
        store = KeyStore(values={"GRAVATAR_API_KEY": "gv_key_12345"})
        res = GravatarKeyClient(fake, store, cache=None).fetch_profile("jan.kowalski@gmail.com")
        expected_sha = hashlib.sha256(b"jan.kowalski@gmail.com").hexdigest()
        self.assertIn(expected_sha, fake.calls[0][2])
        self.assertEqual(res["profile"]["registration_date"], "2010-05-01T00:00:00Z")
        self.assertEqual(res["profile"]["gallery_count"], 1)

    def test_leak_lookup_empty_array_is_hit(self) -> None:
        fake = _FakeHttp(
            routes=[
                FreeApiResponse(
                    status_code=200,
                    data={"error": "false", "message": {"adobe": [], "dropbox": []}},
                )
            ]
        )
        store = KeyStore(values={"LEAK_LOOKUP_API_KEY": "ll_key_12345"})
        res = LeakLookupClient(fake, store, cache=None).search_email("jan@example.com")
        self.assertEqual(res["status"], "hit")
        self.assertEqual(res["breaches"], ["adobe", "dropbox"])

    def test_breachdirectory_strips_passwords_and_hashes(self) -> None:
        fake = _FakeHttp(
            routes=[
                FreeApiResponse(
                    status_code=200,
                    data={
                        "found": 1,
                        "result": [
                            {
                                "email": "jan@example.com",
                                "password": "SUPER_LEAKED_PASSWORD",
                                "sha1": "deadbeef",
                                "hash_password": True,
                                "sources": ["Adobe"],
                            }
                        ],
                    },
                )
            ]
        )
        store = KeyStore(values={"BREACHDIRECTORY_RAPIDAPI_KEY": "bd_key_12345"})
        res = BreachDirectoryClient(fake, store, cache=None).search_email("jan@example.com")
        self.assertEqual(res["status"], "hit")
        dumped = json.dumps(res)
        self.assertNotIn("SUPER_LEAKED_PASSWORD", dumped)
        self.assertNotIn("deadbeef", dumped)

    def test_intelx_two_step_flow(self) -> None:
        fake = _FakeHttp(
            routes=[
                FreeApiResponse(status_code=200, data={"id": "sid-42"}),
                FreeApiResponse(status_code=200, data={"records": [{"name": "paste1", "bucket": "pastes", "date": "2024-01-01"}]}),
                FreeApiResponse(status_code=200, data={}),
            ]
        )
        store = KeyStore(values={"INTELX_API_KEY": "ix_key_12345"})
        res = IntelXClient(fake, store, cache=None).search_term("jan@example.com")
        self.assertEqual(res["status"], "hit")
        self.assertEqual(len(fake.calls), 3)
        self.assertIn("/intelligent/search", fake.calls[0][2])
        self.assertIn("/intelligent/search/result", fake.calls[1][2])
        self.assertIn("/intelligent/search/terminate", fake.calls[2][2])

    def test_pdl_obfuscated_boolean_only(self) -> None:
        fake = _FakeHttp(
            routes=[FreeApiResponse(status_code=200, data={"data": {"work_email": True, "full_name": "Jan K"}})]
        )
        store = KeyStore(values={"PDL_API_KEY": "pdl_key_12345"})
        res = PDLClient(fake, store, cache=None).enrich(email="jan@example.com")
        self.assertTrue(res["email_exists"])
        self.assertTrue(res["obfuscated"])

    def test_public_domain_excluded(self) -> None:
        fake = _FakeHttp()
        store = KeyStore(values={"RANSOMWARE_LIVE_API_KEY": "rw_key_12345"})
        res = RansomwareLiveClient(fake, store, cache=None).check_domain("gmail.com")
        self.assertEqual(res["status"], "skipped_public_domain")
        self.assertEqual(fake.calls, [])

    def test_gus_regon_escaped_xml(self) -> None:
        escaped = "&lt;root&gt;&lt;dane&gt;&lt;Regon&gt;123456789&lt;/Regon&gt;&lt;Nazwa&gt;TEST SP. Z O.O.&lt;/Nazwa&gt;&lt;/dane&gt;&lt;/root&gt;"
        items = parse_gus_regon_inner_xml(escaped)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["Regon"], "123456789")
        self.assertEqual(items[0]["Nazwa"], "TEST SP. Z O.O.")

    def test_rocketreach_uses_api_key_header(self) -> None:
        fake = _FakeHttp(routes=[FreeApiResponse(status_code=200, data={"emails": [{"email": "jan@acme.pl"}]})])
        store = KeyStore(values={"ROCKETREACH_API_KEY": "rr_key_12345"})
        RocketReachClient(fake, store, cache=None).lookup("Jan Kowalski", "acme.pl")
        self.assertIn("Api-Key", fake.calls[0][3])
        self.assertNotIn("X-Api-Key", fake.calls[0][3])


class TestPipelineScoringAndCli(unittest.TestCase):
    def test_skip_one_time_credits_and_caps(self) -> None:
        assessments = [
            CandidateAssessment("jan@acme.pl", "jan", "acme.pl", "first", 40, 40, "niskie"),
            CandidateAssessment("jan.k@acme.pl", "jan.k", "acme.pl", "first.l", 35, 35, "niskie"),
            CandidateAssessment("jank@acme.pl", "jank", "acme.pl", "firstl", 30, 30, "niskie"),
        ]
        store = KeyStore(values={"ROCKETREACH_API_KEY": "rr_12345678", "ABSTRACT_EMAIL_API_KEY": "ab_12345678"})
        fake = _FakeHttp()
        cache = FreeApiCache(":memory:")
        opts = FreeApiOptions(
            scan_profile="low",
            skip_one_time_credits=True,
            first_names=("Jan",),
            last_names=("Kowalski",),
            custom_domains=("acme.pl",),
        )
        rep = run_free_api_pipeline(assessments, store, opts, http_client=fake, cache_override=cache)
        self.assertEqual(rep.service_statuses["rocketreach"], "skipped_one_time")
        self.assertEqual(rep.service_statuses["abstract_email"], "skipped_one_time")
        self.assertEqual(fake.calls, [])
        cache.close()

    def test_scoring_catch_all_and_no_double_counting(self) -> None:
        item = CandidateAssessment(
            email="jan@acme.pl",
            local_part="jan",
            domain="acme.pl",
            pattern="first",
            pattern_score=30,
            score=50,
            confidence="średnie",
            breaches=[BreachIncident(key="adobe", name="Adobe")],
        )
        store = KeyStore(values={"LEAK_LOOKUP_API_KEY": "ll_key_12345", "ZEROBOUNCE_API_KEY": "zb_key_12345", "PDL_API_KEY": "pdl_key_12345"})
        fake = _FakeHttp(
            handler=lambda prov, _m, _u, _h, _b: {
                "leak_lookup": FreeApiResponse(status_code=200, data={"error": "false", "message": {"Adobe": []}}),
                "zerobounce": FreeApiResponse(status_code=200, data={"status": "catch-all"}),
                "pdl": FreeApiResponse(status_code=200, data={"data": {"work_email": True}}),
            }[prov]
        )
        cache = FreeApiCache(":memory:")
        rep = run_free_api_pipeline([item], store, FreeApiOptions(scan_profile="low"), http_client=fake, cache_override=cache)
        apply_free_apis_to_assessments([item], rep)
        self.assertIn("domena_catch_all", item.flags)
        # +4 (już miał wyciek, więc zredukowane) + 0 (catch-all) + 3 (PDL obfuskowany) = +7 -> 57
        self.assertEqual(item.score, 57)
        self.assertEqual(item.free_apis["score_delta"], 7)

        full_report = LeaksReport(assessments=[item], free_api_results=rep.to_dict())
        json_out = format_leaks_json(full_report)
        csv_out = format_leaks_csv(full_report)
        self.assertNotIn("ll_key_12345", json_out)
        self.assertNotIn("zb_key_12345", json_out)
        self.assertIn("free_api_results", json_out)
        self.assertIn("api_free_sources_hit", csv_out)
        self.assertIn("domena_catch_all", csv_out)
        cache.close()

    def test_cli_zero_keys_non_interactive_returns_2(self) -> None:
        with mock.patch("namesur.free_apis.keys.load_api_keys", return_value=KeyStore()):
            buf = io.StringIO()
            with mock.patch("sys.stderr", buf):
                rc = cli_main(["-f", "Jan", "-l", "Kowalski", "--need-api-free", "--non-interactive"])
            self.assertEqual(rc, 2)
            self.assertIn("--configure-keys", buf.getvalue())

    def test_cli_keys_status_and_doctor_line(self) -> None:
        with mock.patch("namesur.free_apis.keys.load_api_keys", return_value=KeyStore()):
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                rc = cli_main(["--keys-status"])
            self.assertEqual(rc, 0)
            self.assertIn("0/33", out.getvalue())

            checks, _ = collect_doctor_report()
            api_row = next(c for c in checks if c["name"] == "Klucze API")
            self.assertIn("0/33", api_row["detail"])


if __name__ == "__main__":
    unittest.main()
