"""Mockowane testy jednostkowe dla adaptera DeHashed API v2 (`--dehashed`)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from namesur.cli import main as cli_main
from namesur.dehashed_adapter import (
    DEHASHED_API_URL,
    DeHashedClient,
    format_dehashed_summary,
    load_dehashed_key,
    run_dehashed_emails,
    sanitize_dehashed_entry,
)
from namesur.free_apis.cache import FreeApiCache
from namesur.free_apis.http_client import FreeApiResponse
from namesur.free_apis.keys import update_env_file


class _FakeHttp:
    def __init__(self, responses: list[FreeApiResponse]) -> None:
        self.responses = list(responses)
        self.calls: list[tuple[str, str, dict, dict]] = []

    def post_json(self, provider, url, payload, *, headers=None, min_interval=0.0):
        self.calls.append((provider, url, dict(payload), dict(headers or {})))
        if self.responses:
            return self.responses.pop(0)
        return FreeApiResponse(status_code=404, data=None)


class TestDeHashedAdapter(unittest.TestCase):
    def test_sanitize_strips_passwords_and_hashes_keeps_metadata(self) -> None:
        raw = {
            "id": "42",
            "email": "jan@example.com",
            "username": "janek99",
            "password": "SUPER_SECRET_PASSWORD",
            "hashed_password": "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
            "name": "Jan Kowalski",
            "phone": "+48123456789",
            "address": "Warszawa",
            "ip_address": "1.2.3.4",
            "vin": "1HGCM82633A004352",
            "database_name": "ExampleBreach",
            "obtained_from": "ExampleBreach",
        }
        clean = sanitize_dehashed_entry(raw)
        dumped = json.dumps(clean)
        self.assertNotIn("SUPER_SECRET_PASSWORD", dumped)
        self.assertNotIn("5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8", dumped)
        self.assertTrue(clean["has_password"])
        self.assertTrue(clean["has_hashed_password"])
        self.assertEqual(clean["username"], "janek99")
        self.assertEqual(clean["ip_address"], "1.2.3.4")
        self.assertEqual(clean["database_name"], "ExampleBreach")
        self.assertEqual(clean["phone"], "+48123456789")

    def test_client_uses_v2_endpoint_header_and_email_only_query(self) -> None:
        fake = _FakeHttp(
            [
                FreeApiResponse(
                    status_code=200,
                    data={
                        "balance": 99,
                        "took": 0.05,
                        "total": 2,
                        "entries": [
                            {"id": "1", "email": "jan@example.com", "password": "pw1", "database_name": "SiteA"},
                            {"id": "2", "email": "jan@example.com", "hashed_password": "h2", "database_name": "SiteB"},
                        ],
                    },
                )
            ]
        )
        cache = FreeApiCache(":memory:")
        client = DeHashedClient("dh_SECRET_KEY_123456", http=fake, cache=cache, use_cache=True)
        res = client.search_email("Jan@Example.com", size=100)
        cache.close()

        self.assertEqual(fake.calls[0][1], DEHASHED_API_URL)
        self.assertEqual(fake.calls[0][2]["query"], 'email:"jan@example.com"')
        self.assertFalse(fake.calls[0][2]["wildcard"])
        self.assertEqual(fake.calls[0][3]["Dehashed-Api-Key"], "dh_SECRET_KEY_123456")
        self.assertEqual(res.status, "hit")
        self.assertEqual(res.balance, 99)
        self.assertEqual(res.databases, ["SiteA", "SiteB"])
        self.assertNotIn("pw1", json.dumps(res.to_dict()))
        self.assertNotIn("dh_SECRET_KEY_123456", json.dumps(res.to_dict()))

    def test_load_dehashed_key_priority_and_missing_key_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            u_env = td / "user.env"
            p_env = td / "proj.env"
            update_env_file(u_env, {"DEHASHED_API_KEY": "user_key_1111"})
            update_env_file(p_env, {"DEHASHED_API_KEY": "proj_key_2222"})
            val, src = load_dehashed_key(env={}, project_env=p_env, user_env=u_env)
            self.assertEqual(val, "proj_key_2222")
            self.assertEqual(src, ".env")

        rep = run_dehashed_emails(["jan@example.com"], key_override="")
        self.assertEqual(rep.status, "missing_key")
        self.assertIn("DEHASHED_API_KEY", format_dehashed_summary(rep))

    def test_cli_dehashed_missing_key_returns_2_without_traceback(self) -> None:
        with mock.patch("namesur.dehashed_adapter.load_dehashed_key", return_value=(None, "-")):
            err = io.StringIO()
            with redirect_stderr(err):
                code = cli_main(
                    [
                        "--email",
                        "jan@example.com",
                        "--no-leaks",
                        "--no-identity",
                        "--no-user-scanner",
                        "--no-ghunt",
                        "--no-maigret",
                        "--dehashed",
                    ]
                )
            self.assertEqual(code, 2)
            self.assertIn("DEHASHED_API_KEY", err.getvalue())


if __name__ == "__main__":
    unittest.main()
