"""Mockowane testy jednostkowe dla trybu v2 (`--email`) oraz integracji z Web UI."""

from __future__ import annotations

import http.client
import io
import json
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from namesur.cli import main as cli_main
from namesur.free_apis.cache import FreeApiCache
from namesur.free_apis.http_client import FreeApiResponse
from namesur.free_apis.keys import KeyStore
from namesur.leaks.models import BreachIncident, CandidateAssessment, LeaksReport
from namesur.models import OutputFormat
from namesur.single_email import (
    SingleEmailOptions,
    SingleEmailReport,
    analyze_email_address,
    build_single_email_plan,
    derive_username_from_email,
    extract_rich_artifacts,
    format_single_email_result,
    lookup_domain_mx,
    run_single_email_pipeline,
    strip_sensitive_recursive,
    validate_single_email,
)
from namesur.web_gui.jobs import ScanManager
from namesur.web_gui.server import create_web_server


class _FakeHttp:
    def __init__(self, handler=None) -> None:
        self.handler = handler
        self.calls: list[tuple[str, str, str]] = []

    def request(self, provider, method, url, *, headers=None, body=None, min_interval=0.0, parse_json=True):
        self.calls.append((provider, method, url))
        if self.handler:
            return self.handler(provider, method, url, headers or {}, body)
        return FreeApiResponse(status_code=404, data=None)

    def get_json(self, provider, url, *, headers=None, min_interval=0.0):
        return self.request(provider, "GET", url, headers=headers, min_interval=min_interval)

    def post_json(self, provider, url, payload, *, headers=None, min_interval=0.0):
        return self.request(
            provider, "POST", url, headers=headers, body=json.dumps(payload).encode("utf-8"), min_interval=min_interval
        )


class _FakeMxResp:
    def __init__(self, payload: dict) -> None:
        self._raw = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return None


class TestSingleEmailValidationAndAnalysis(unittest.TestCase):
    def test_validate_and_analyze_provider_families(self) -> None:
        email, local, domain = validate_single_email("Jan.Kowalski@Gmail.COM")
        self.assertEqual(local, "Jan.Kowalski")
        self.assertEqual(domain, "gmail.com")

        info = analyze_email_address("Jan.Kowalski@gmail.com")
        self.assertEqual(info["provider_family"], "google")
        self.assertEqual(info["canonical_email"], "jankowalski@gmail.com")
        self.assertEqual(info["dotless_variant"], "jankowalski@gmail.com")
        self.assertTrue(info["is_public_domain"])

        p_info = analyze_email_address("jan.kowalski@proton.me")
        self.assertEqual(p_info["canonical_email"], "jankowalski@proton.me")

        ms_info = analyze_email_address("jan.kowalski+shop@outlook.com")
        self.assertEqual(ms_info["canonical_email"], "jan.kowalski@outlook.com")

        alias_info = analyze_email_address("x9z2k@passmail.net")
        self.assertTrue(alias_info["is_proton_alias"])
        self.assertIsNone(derive_username_from_email("x9z2k", is_proton_alias=True))

        for bad in ("not-an-email", "a@b", "jan..k@wp.pl", "jan k@wp.pl"):
            with self.assertRaises(ValueError):
                validate_single_email(bad)

    def test_derive_username_skips_generic_and_short(self) -> None:
        for generic in ("info", "admin", "kontakt", "biuro", "jan", "adam", "ab"):
            self.assertIsNone(derive_username_from_email(generic))
        self.assertEqual(derive_username_from_email("SampleHandle"), "samplehandle")

    def test_strip_sensitive_and_extract_rich_artifacts(self) -> None:
        from namesur.identity.models import IdentityProviderResult

        ipr = IdentityProviderResult(provider="gravatar", status="hit", data={"display_name": "sample_profile", "password": "BAD"})
        ipr_clean = strip_sensitive_recursive(ipr)
        self.assertIsInstance(ipr_clean, dict)
        self.assertEqual(ipr_clean["status"], "hit")
        self.assertNotIn("BAD", json.dumps(ipr_clean))

        dirty = {
            "name": "Adobe",
            "password": "LEAKED_PASSWORD",
            "sha1": "deadbeef",
            "cookies": "session=xyz",
            "data_classes": ["Passwords", "Email addresses"],
        }
        clean = strip_sensitive_recursive(dirty)
        dumped = json.dumps(clean)
        self.assertNotIn("LEAKED_PASSWORD", dumped)
        self.assertNotIn("deadbeef", dumped)
        self.assertNotIn("session=xyz", dumped)
        # Nazwy kategorii pól zostają zachowane!
        self.assertEqual(clean["data_classes"], ["Passwords", "Email addresses"])

        arts = extract_rich_artifacts(
            "Contact alt@example.org or https://github.com/alice or 123+alice@users.noreply.github.com",
            exclude_email="main@example.com",
        )
        self.assertEqual(arts["emails"], ["alt@example.org"])
        self.assertIn("https://github.com/alice", arts["social_urls"])

    def test_mx_google_workspace_detection(self) -> None:
        mx = lookup_domain_mx(
            "firma.pl",
            opener=lambda _u, timeout=5: _FakeMxResp(
                {"Status": 0, "Answer": [{"type": 15, "data": "10 aspmx.l.google.com."}]}
            ),
        )
        self.assertTrue(mx["has_mx"])
        self.assertTrue(mx["is_google_workspace"])

        dead = lookup_domain_mx("martwa.invalid", opener=lambda _u, timeout=5: _FakeMxResp({"Status": 3}))
        self.assertFalse(dead["has_mx"])
        self.assertTrue(dead["dead_domain"])


class TestSingleEmailPipelineAndCli(unittest.TestCase):
    def test_cli_rejects_mixing_email_with_first_last(self) -> None:
        err = io.StringIO()
        with redirect_stderr(err):
            code = cli_main(["--email", "jan@example.com", "-f", "Jan"])
        self.assertEqual(code, 2)
        self.assertIn("v2", err.getvalue())

    def test_cli_dry_run_skips_generator_and_warns_onetime(self) -> None:
        out = io.StringIO()
        with mock.patch("namesur.generator.generate_emails", side_effect=AssertionError("generator must not run!")):
            with redirect_stdout(out):
                code = cli_main(["--email", "unique99@gmail.com", "--dry-run"])
        self.assertEqual(code, 0)
        plan = json.loads(out.getvalue())
        self.assertEqual(plan["mode"], "single_email")
        self.assertEqual(plan["derived_username"], "unique99")
        self.assertIn("ghunt-masscan (bez Google Maps)", plan["planned_sources"])

    def test_pipeline_dedups_breaches_unlocks_gws_ghunt_and_skips_public_domain_apis(self) -> None:
        ghunt_called = []

        def _fake_leaks(emails, opts):
            ca = CandidateAssessment(
                email=emails[0].email,
                local_part=emails[0].local_part,
                domain=emails[0].domain,
                pattern="single_email",
                pattern_score=100,
                score=80,
                confidence="wysokie",
                provider_statuses={"leakcheck": "hit", "xposedornot": "hit", "hudsonrock": "not_found"},
                breaches=[
                    BreachIncident(
                        key="adobe",
                        name="Adobe",
                        title="Adobe",
                        date="2013-10",
                        data_classes=["Email addresses", "Passwords"],
                        sources=["leakcheck", "xposedornot"],
                    )
                ],
                infostealer={"email_hit": False, "email_status": "not_found"},
            )
            return LeaksReport(assessments=[ca])

        def _fake_ghunt(emails, opts, stream_output=False):
            ghunt_called.append(emails[0].email)
            return mock.Mock(results=[{"email": emails[0].email, "status": "EXISTS", "exists": True}], error_message="")

        fake_http = _FakeHttp(
            handler=lambda prov, _m, _u, _h, _b: {
                "leak_lookup": FreeApiResponse(status_code=200, data={"error": "false", "message": {"Adobe": []}}),
                "breachdirectory": FreeApiResponse(
                    status_code=200,
                    data={"found": 1, "result": [{"password": "SECRET_RAW_PASSWORD", "sources": ["Adobe"]}]},
                ),
            }.get(prov, FreeApiResponse(status_code=404))
        )
        cache = FreeApiCache(":memory:")
        keys = KeyStore(values={"LEAK_LOOKUP_API_KEY": "ll_12345678", "BREACHDIRECTORY_RAPIDAPI_KEY": "bd_12345678", "ROCKETREACH_API_KEY": "rr_12345678"})

        opts = SingleEmailOptions(
            email="alice.dev@firma.pl",
            enable_free_apis=True,
            enable_user_scanner=False,
            enable_identity=False,
            enable_maigret=False,
            skip_one_time_credits=True,
        )
        rep = run_single_email_pipeline(
            opts,
            mx_opener=lambda _u, timeout=5: _FakeMxResp({"Status": 0, "Answer": [{"type": 15, "data": "10 aspmx.l.google.com."}]}),
            free_http_client=fake_http,
            free_cache_override=cache,
            key_store_override=keys,
            leaks_runner=_fake_leaks,
            ghunt_runner=_fake_ghunt,
        )
        cache.close()

        # Google Workspace wykryte po MX -> GHunt uruchomiony!
        self.assertEqual(ghunt_called, ["alice.dev@firma.pl"])
        # Jednorazowy RocketReach pominięty
        self.assertEqual(rep.provider_statuses["rocketreach"], "skipped_one_time")
        # Adobe zdeduplikowane z 4 źródeł w 1 wpis osi czasu!
        self.assertEqual(len(rep.breach_timeline), 1)
        self.assertEqual(set(rep.breach_timeline[0]["sources"]), {"leakcheck", "xposedornot", "leak_lookup", "breachdirectory"})
        self.assertEqual(rep.assessment["existence_status"], "potwierdzone_wysoko")
        # Zero wycieku surowego hasła ani kluczy API w JSON!
        out_json = format_single_email_result(rep, OutputFormat.JSON)
        self.assertNotIn("SECRET_RAW_PASSWORD", out_json)
        self.assertNotIn("ll_12345678", out_json)
        self.assertIn('"mode": "single_email"', out_json)

        out_csv = format_single_email_result(rep, OutputFormat.CSV)
        self.assertIn("breach", out_csv)
        out_txt = format_single_email_result(rep, OutputFormat.TXT)
        self.assertIn("alice.dev@firma.pl", out_txt)

    def test_public_domain_skips_domain_apis(self) -> None:
        keys = KeyStore(values={"RANSOMWARE_LIVE_API_KEY": "rw_12345", "WHOISFREAKS_API_KEY": "wf_12345", "HUNTER_API_KEY": "hu_12345"})
        fake_http = _FakeHttp()
        cache = FreeApiCache(":memory:")
        rep = run_single_email_pipeline(
            SingleEmailOptions(
                email="alice.dev@gmail.com",
                enable_mx_lookup=False,
                enable_leaks=False,
                enable_user_scanner=False,
                enable_ghunt=False,
                enable_identity=False,
                enable_maigret=False,
                enable_free_apis=True,
            ),
            free_http_client=fake_http,
            free_cache_override=cache,
            key_store_override=keys,
        )
        cache.close()
        self.assertEqual(rep.provider_statuses["ransomware_live"], "skipped_public_domain")
        self.assertEqual(rep.provider_statuses["whoisfreaks"], "skipped_public_domain")
        self.assertEqual(rep.provider_statuses["hunter"], "skipped_public_domain")
        self.assertEqual(fake_http.calls, [])

    def test_hudsonrock_stealer_regex_and_summary_sites(self) -> None:
        from namesur.leaks.providers import parse_hudsonrock_response
        from namesur.single_email.formatters import format_single_email_summary

        status, data, _ = parse_hudsonrock_response(
            {
                "message": "This email address is associated with a computer that was infected by an info-stealer",
                "total_corporate_services": 0,
                "total_user_services": 11,
                "stealers": [
                    {
                        "date_compromised": "2024-01-15T12:00:00.000Z",
                        "computer_name": "DESKTOP-TEST",
                        "operating_system": "Windows 10 Home [x64]",
                        "malware_path": " C:\\Users\\SampleUser\\Documents\\sample123.exe",
                        "ip": "203.0.***.**",
                        "antiviruses": [],
                        "total_corporate_services": 0,
                        "total_user_services": 11,
                        "top_passwords": ["SECRET_PW_DO_NOT_KEEP"],
                        "top_logins": ["u***@example.com"],
                    }
                ],
            }
        )
        self.assertEqual(status, "hit")
        self.assertEqual(data["extracted_os_users"], ["SampleUser"])
        self.assertEqual(data["stealer_records"][0]["os_username"], "SampleUser")
        self.assertEqual(data["stealer_records"][0]["malware_executable"], "sample123.exe")
        self.assertTrue(data["stealer_records"][0]["has_top_passwords"])
        self.assertNotIn("SECRET_PW_DO_NOT_KEEP", json.dumps(data))

        rep = SingleEmailReport(
            email="jan@example.com",
            canonical_email="jan@example.com",
            provider_family="google",
            infostealer_summary={"email_hit": True, "details": data},
            registrations={
                "registered_sites": [{"site_name": "Github", "category": "Dev"}],
                "categories": {"Dev": [{"site_name": "Github"}]},
                "ghunt": {"status": "EXISTS"},
            },
            assessment={"existence_status": "potwierdzone_wysoko", "exposure_risk": "wysokie"},
        )
        summary = format_single_email_summary(rep)
        self.assertIn("[Dev] Github", summary)
        self.assertIn("user_OS=SampleUser", summary)
        self.assertNotIn("SECRET_PW_DO_NOT_KEEP", summary)


class TestWebGuiSingleEmailMode(unittest.TestCase):
    def test_web_gui_v2_plan_scan_and_exports(self) -> None:
        def _mock_single_runner(opts: SingleEmailOptions, cancel_event=None, on_event=None):
            if on_event:
                on_event("Zakończono", 100, "info", "Gotowe")
            return SingleEmailReport(
                email=opts.email,
                canonical_email=opts.email,
                local_part=opts.email.split("@")[0],
                domain=opts.email.split("@")[1],
                provider_family="corporate",
                assessment={"existence_status": "potwierdzone_wysoko", "exposure_risk": "brak_trafień"},
            )

        with tempfile.TemporaryDirectory() as tmp:
            mgr = ScanManager(sessions_dir=Path(tmp) / "sessions", single_runner=_mock_single_runner)
            srv = create_web_server(port=0, manager=mgr)
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
            t.start()
            try:
                def _req(method, path, body=None, hdrs=None):
                    c = http.client.HTTPConnection("127.0.0.1", srv.bound_port, timeout=5)
                    try:
                        h = dict(hdrs or {})
                        data = json.dumps(body).encode("utf-8") if body is not None else None
                        if data is not None:
                            h.setdefault("Content-Type", "application/json")
                        c.request(method, path, body=data, headers=h)
                        r = c.getresponse()
                        return r.status, r.read()
                    finally:
                        c.close()

                hdrs = {"X-CSRF-Token": srv.csrf_token}
                st_p, raw_p = _req("POST", "/api/plan", {"mode": "single_email", "email": "jan@firma.pl"}, hdrs)
                self.assertEqual(st_p, 200)
                self.assertEqual(json.loads(raw_p)["mode"], "single_email")

                st_s, raw_s = _req("POST", "/api/scans", {"mode": "single_email", "email": "jan@firma.pl"}, hdrs)
                self.assertEqual(st_s, 202)
                sid = json.loads(raw_s)["scan_id"]

                deadline = time.time() + 3.0
                while time.time() < deadline:
                    _, raw_info = _req("GET", f"/api/scans/{sid}")
                    info = json.loads(raw_info)
                    if info["status"] in {"completed", "error", "cancelled"}:
                        break
                    time.sleep(0.03)
                self.assertEqual(info["status"], "completed")
                self.assertEqual(info["mode"], "single_email")

                for fmt in ("json", "csv", "txt"):
                    st_e, raw_e = _req("GET", f"/api/scans/{sid}/export?format={fmt}")
                    self.assertEqual(st_e, 200)
                    self.assertGreater(len(raw_e), 0)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
