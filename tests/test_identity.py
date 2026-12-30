"""Testy jednostkowe modułu `--identity` (6 bezkluczowych publicznych API, same mocki)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from typing import Any
from unittest.mock import patch

from namesur.cli import main
from namesur.identity.cache import IdentityCache
from namesur.identity.http_client import IdentityHttpResponse
from namesur.identity.models import IdentityOptions
from namesur.identity.pipeline import (
    apply_identity_to_assessments,
    parse_identity_providers_arg,
    run_identity_pipeline,
)
from namesur.identity.providers import (
    GitHubClient,
    GitLabClient,
    GravatarClient,
    KeybaseClient,
    OpenPGPVKSClient,
    UbuntuHKPClient,
    gravatar_sha256,
    parse_github_events_emails,
    parse_gitlab_users,
    parse_gravatar_profile,
    parse_keybase_lookup,
    parse_openpgp_vks_key,
    parse_ubuntu_hkp_mr,
)
from namesur.leaks.formatters import format_leaks_csv, format_leaks_json
from namesur.leaks.models import LeaksReport
from namesur.models import EmailResult
from namesur.user_scanner_adapter import build_baseline_assessments


class _MockIdentityHttp:
    """Mock klienta HTTP zapisujący wywołania, nagłówki Accept i sprawdzający brak /search/code."""

    def __init__(self, routes: dict[str, IdentityHttpResponse]) -> None:
        self.routes = routes
        self.calls: list[tuple[str, str, str]] = []

    def get(
        self,
        bucket: str,
        url: str,
        accept: str = "application/json",
        min_interval: float = 0.0,
        parse_json: bool = True,
    ) -> IdentityHttpResponse:
        self.calls.append((bucket, url, accept))
        for key, resp in self.routes.items():
            if key in url:
                return resp
        return IdentityHttpResponse(status_code=404, error="HTTP 404: Not Found")


class TestGravatarProvider(unittest.TestCase):
    def test_sha256_preserves_gmail_dots(self) -> None:
        h_dot = gravatar_sha256("  Jan.Kowalski@Gmail.COM ")
        h_nodot = gravatar_sha256("jankowalski@gmail.com")
        self.assertEqual(h_dot, hashlib.sha256(b"jan.kowalski@gmail.com").hexdigest())
        self.assertNotEqual(h_dot, h_nodot)

    def test_parse_minimal_keyless_profile_and_status_codes(self) -> None:
        prof = parse_gravatar_profile({"display_name": "Jan Kowalski", "location": "Warszawa"})
        self.assertEqual(prof["display_name"], "Jan Kowalski")
        self.assertEqual(prof["company"], "")
        self.assertEqual(prof["verified_accounts"], [])

        digest = gravatar_sha256("jan@example.com")
        http = _MockIdentityHttp(
            {
                digest: IdentityHttpResponse(
                    status_code=200,
                    data={"hash": digest, "display_name": "Jan", "profile_url": "https://gravatar.com/jan"},
                ),
                gravatar_sha256("rl@example.com"): IdentityHttpResponse(
                    status_code=429, rate_limited=True, error="429"
                ),
            }
        )
        with IdentityCache(":memory:") as cache:
            client = GravatarClient(http, cache, IdentityOptions(gravatar_interval=0.0))  # type: ignore[arg-type]
            r_hit = client.lookup_email("jan@example.com")
            self.assertEqual(r_hit.status, "hit")
            r_miss = client.lookup_email("missing@example.com")
            self.assertEqual(r_miss.status, "not_found")
            r_rl = client.lookup_email("rl@example.com")
            self.assertEqual(r_rl.status, "rate_limited")
            # Kolejne wywołanie zatrzymane przez halted_reason
            r_after = client.lookup_email("another@example.com")
            self.assertEqual(r_after.status, "rate_limited")


class TestOpenPGPAndUbuntuHKP(unittest.TestCase):
    def test_openpgp_vks_armored_and_404(self) -> None:
        armored = (
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
            "mQINBFx...\n"
            "-----END PGP PUBLIC KEY BLOCK-----\n"
        )
        parsed = parse_openpgp_vks_key(armored)
        self.assertTrue(parsed["verified_key_found"])
        self.assertGreater(parsed["key_length"], 10)
        self.assertFalse(parse_openpgp_vks_key("not a pgp key")["verified_key_found"])

        http = _MockIdentityHttp(
            {"by-email/verified%40example.com": IdentityHttpResponse(status_code=200, text=armored)}
        )
        with IdentityCache(":memory:") as cache:
            client = OpenPGPVKSClient(http, cache, IdentityOptions(openpgp_interval=0.0))  # type: ignore[arg-type]
            res = client.lookup_email("verified@example.com")
            self.assertEqual(res.status, "hit")
            self.assertTrue(res.data["verified_key_found"])
            self.assertEqual(client.lookup_email("none@example.com").status, "not_found")

    def test_ubuntu_hkp_mr_flags_multi_uid_and_html_guard(self) -> None:
        mr_text = (
            "info:1:2\n"
            "pub:ABCDEF1234567890:1:4096:1546300800::\n"
            "uid:Jan%20Kowalski%20%3Cjan.kowalski%40example.com%3E:1546300800::\n"
            "uid:Jan%20Kowalski%20%3Cj.kowalski%40firma.pl%3E:1577836800::\n"
            "pub:1111222233334444:1:2048:1136073600::re\n"
            "uid:Old%20Key%20%3Cjan.kowalski%40example.com%3E:1136073600::\n"
        )
        parsed = parse_ubuntu_hkp_mr(mr_text)
        self.assertTrue(parsed["valid_format"])
        self.assertEqual(len(parsed["keys"]), 2)
        self.assertFalse(parsed["keys"][0]["revoked"])
        self.assertEqual(parsed["keys"][0]["created"], "2019-01-01")
        self.assertEqual(parsed["keys"][0]["uids"][1]["email"], "j.kowalski@firma.pl")
        self.assertTrue(parsed["keys"][1]["revoked"])
        self.assertTrue(parsed["keys"][1]["expired"])
        self.assertEqual(parsed["keys"][1]["created"], "2006-01-01")

        # Obrona przed HTML
        html_parsed = parse_ubuntu_hkp_mr("<!DOCTYPE html><html>Error 500</html>")
        self.assertFalse(html_parsed["valid_format"])

        http = _MockIdentityHttp({"keyserver.ubuntu.com": IdentityHttpResponse(status_code=500, error="HTTP 500")})
        with IdentityCache(":memory:") as cache:
            client = UbuntuHKPClient(http, cache, IdentityOptions(ubuntu_hkp_interval=0.0))  # type: ignore[arg-type]
            self.assertEqual(client.lookup_email("jan@example.com").status, "error")


class TestGitLabGitHubKeybase(unittest.TestCase):
    def test_gitlab_empty_minimal_and_hourly_limit(self) -> None:
        self.assertEqual(parse_gitlab_users([]), [])
        users = parse_gitlab_users([{"id": 1, "username": "jkow", "name": "Jan Kowalski"}])
        self.assertEqual(users[0]["public_email"], "")

        with IdentityCache(":memory:") as cache:
            now = time.time()
            for _ in range(60):
                cache.record_request("gitlab", now=now)
            http = _MockIdentityHttp({})
            client = GitLabClient(http, cache, IdentityOptions(gitlab_hourly_limit=60, gitlab_interval=0.0))  # type: ignore[arg-type]
            res = client.lookup_username("jkow")
            self.assertEqual(res.status, "skipped_quota")
            self.assertEqual(len(http.calls), 0)

    def test_github_separate_limits_403_and_noreply_filter(self) -> None:
        # Filtrowanie users.noreply.github.com
        events = [
            {
                "type": "PushEvent",
                "payload": {
                    "commits": [
                        {"author": {"name": "Jan", "email": "12345+jkow@users.noreply.github.com"}},
                        {"author": {"name": "Jan", "email": "jan.kowalski@firma.pl"}},
                    ]
                },
            }
        ]
        ev_emails = parse_github_events_emails(events)
        self.assertEqual(ev_emails, [{"email": "jan.kowalski@firma.pl", "name": "Jan"}])

        # 403 przy X-RateLimit-Remaining: 0 zatrzymuje pulę Core bez dotykania Search
        http = _MockIdentityHttp(
            {
                "api.github.com/users/jkow": IdentityHttpResponse(
                    status_code=403,
                    headers={"x-ratelimit-remaining": "0"},
                    rate_limited=True,
                    error="403 remaining=0",
                ),
                "api.github.com/search/users": IdentityHttpResponse(
                    status_code=200,
                    data={"total_count": 1, "items": [{"login": "jankow", "html_url": "https://github.com/jankow"}]},
                ),
            }
        )
        with IdentityCache(":memory:") as cache:
            client = GitHubClient(
                http,  # type: ignore[arg-type]
                cache,
                IdentityOptions(github_interval=0.0, github_search_interval=0.0),
            )
            self.assertEqual(client.get_user("jkow").status, "rate_limited")
            self.assertEqual(client.search_users("Jan Kowalski").status, "hit")
            # Nigdy nie używamy /search/code
            self.assertFalse(any("/search/code" in c[1] for c in http.calls))

    def test_keybase_them_list_dict_null_and_public_domain_skip(self) -> None:
        # them jako pojedynczy obiekt
        st1, u1, _ = parse_keybase_lookup(
            {
                "status": {"code": 0},
                "them": {
                    "basics": {"username": "jkow", "ctime": 1546300800},
                    "profile": {"full_name": "Jan Kowalski", "location": "Kraków"},
                    "proofs_summary": {"all": [{"proof_type": "github", "nametag": "jkow"}]},
                    "public_keys": {"primary": {"key_fingerprint": "abcdef1234567890"}},
                },
            }
        )
        self.assertEqual(st1, "hit")
        self.assertEqual(u1[0]["pgp_fingerprint"], "ABCDEF1234567890")

        # them jako lista z wpisem null
        st2, u2, _ = parse_keybase_lookup(
            {"status": {"code": 0}, "them": [None, {"basics": {"username": "anna"}}]}
        )
        self.assertEqual(st2, "hit")
        self.assertEqual(len(u2), 1)

        # status.code != 0 -> error
        st3, _, _ = parse_keybase_lookup({"status": {"code": 205, "desc": "bad"}})
        self.assertEqual(st3, "error")

        # Pomijanie domen publicznych w domain=
        http = _MockIdentityHttp({})
        with IdentityCache(":memory:") as cache:
            client = KeybaseClient(http, cache, IdentityOptions(keybase_interval=0.0))  # type: ignore[arg-type]
            self.assertEqual(client.lookup_domain("gmail.com").status, "disabled")
            self.assertEqual(client.lookup_domain("icloud.com").status, "disabled")
            self.assertEqual(client.lookup_domain("wp.pl").status, "disabled")
            self.assertEqual(len(http.calls), 0)


class TestIdentityPipelineAndScoring(unittest.TestCase):
    def test_no_double_counting_temporal_anomaly_and_pivots(self) -> None:
        digest = gravatar_sha256("jkow99@firma.pl")
        routes = {
            f"api.gravatar.com/v3/profiles/{digest}": IdentityHttpResponse(
                status_code=200,
                data={
                    "hash": digest,
                    "display_name": "Jan Kowalski",
                    "location": "Warszawa",
                    "verified_accounts": [{"service_type": "github", "url": "https://github.com/jkow99"}],
                },
            ),
            "keys.openpgp.org/vks/v1/by-email/": IdentityHttpResponse(
                status_code=200,
                text="-----BEGIN PGP PUBLIC KEY BLOCK-----\nABC\n-----END PGP PUBLIC KEY BLOCK-----",
            ),
            "keyserver.ubuntu.com": IdentityHttpResponse(
                status_code=200,
                text=(
                    "info:1:1\n"
                    "pub:ABCDEF1234567890:1:4096:1136073600::\n"  # 2006 r. (przy roczniku 2005 -> < min_birth+10)
                    "uid:Jan%20Kowalski%20%3Cjkow99%40firma.pl%3E:1136073600::\n"
                    "uid:Jan%20Kowalski%20%3Calt%40inna.pl%3E:1136073600::\n"
                ),
            ),
            "api.github.com/users/jkow99": IdentityHttpResponse(
                status_code=200,
                data={
                    "login": "jkow99",
                    "name": "Jan Kowalski",
                    "location": "Warszawa",
                    "email": "jkow99@firma.pl",
                    "html_url": "https://github.com/jkow99",
                    "created_at": "2018-01-01T00:00:00Z",
                },
            ),
            "keybase.io": IdentityHttpResponse(
                status_code=200,
                data={
                    "status": {"code": 0},
                    "them": [
                        {
                            "basics": {"username": "jkow99", "ctime": 1546300800},
                            "profile": {"full_name": "Jan Kowalski", "location": "Warszawa"},
                            "proofs_summary": {"all": [{"proof_type": "github", "nametag": "jkow99"}]},
                            "public_keys": {"primary": {"key_fingerprint": "ABCDEF1234567890"}},
                        }
                    ],
                },
            ),
        }
        http = _MockIdentityHttp(routes)
        email = EmailResult(
            "jkow99@firma.pl",
            "jkow99",
            "firma.pl",
            "username_direct",
            92,
            pattern_type="username_direct",
            source_username="jkow99",
        )
        assessments = build_baseline_assessments([email])
        opts = IdentityOptions(
            first_names=("Jan",),
            last_names=("Kowalski",),
            usernames=("jkow99",),
            keywords=("warszawa",),
            birth_years=(2005,),
            custom_domains=("firma.pl",),
            gravatar_interval=0.0,
            openpgp_interval=0.0,
            ubuntu_hkp_interval=0.0,
            gitlab_interval=0.0,
            github_interval=0.0,
            github_search_interval=0.0,
            keybase_interval=0.0,
        )
        with IdentityCache(":memory:") as cache:
            id_report = run_identity_pipeline(assessments, opts, http_client=http, cache=cache)  # type: ignore[arg-type]
        apply_identity_to_assessments(assessments, id_report, opts)

        a = assessments[0]
        self.assertEqual(a.provider_statuses["gravatar"], "hit")
        self.assertEqual(a.provider_statuses["openpgp"], "hit")
        self.assertEqual(a.provider_statuses["ubuntu_hkp"], "hit")
        self.assertEqual(a.provider_statuses["github"], "hit")
        self.assertEqual(a.provider_statuses["keybase"], "hit")
        self.assertIn("anomalia_czasowa", a.flags)
        self.assertTrue(any("Krzyżowe potwierdzenie" in r for r in a.reasons))
        self.assertTrue(any("Korelacja PGP" in r for r in a.reasons))
        pivot_emails = {p["value"] for p in id_report.discovered_pivots if p["type"] == "email"}
        self.assertIn("alt@inna.pl", pivot_emails)

        # Formatters
        report = LeaksReport(assessments=assessments, identity_summary=id_report.to_summary_dict())
        json_data = json.loads(format_leaks_json(report))
        self.assertIn("identity_summary", json_data)
        self.assertEqual(json_data["results"][0]["identity"]["openpgp_vks"]["status"], "hit")

        rows = list(csv.DictReader(io.StringIO(format_leaks_csv(report))))
        self.assertEqual(rows[0]["id_gravatar"], "hit")
        self.assertEqual(rows[0]["id_openpgp_vks"], "hit")
        self.assertEqual(rows[0]["id_github"], "public_email")

    def test_parse_providers_validation_and_cli_identity_flag(self) -> None:
        self.assertEqual(parse_identity_providers_arg("gravatar,keybase"), frozenset({"gravatar", "keybase"}))
        with self.assertRaises(ValueError):
            parse_identity_providers_arg("gravatar,nieznany")

        stdout = io.StringIO()
        stderr = io.StringIO()
        from namesur.identity.models import IdentityReport

        fake_report = IdentityReport(selected_count=1, provider_statuses={"gravatar": "not_found"})
        with patch("namesur.identity.pipeline.run_identity_pipeline", return_value=fake_report) as mock_run:
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main(["-f", "Jan", "-l", "Kowalski", "-d", "gmail.com", "--depth", "basic", "--identity", "--format", "json"])
        self.assertEqual(code, 0)
        self.assertTrue(mock_run.called)
        payload = json.loads(stdout.getvalue())
        self.assertIn("identity_summary", payload)


if __name__ == "__main__":
    unittest.main()
