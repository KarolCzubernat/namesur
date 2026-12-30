"""Testy jednostkowe dla lokalnego interfejsu webowego (`--web-gui`)."""

from __future__ import annotations

import http.client
import json
import re
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from namesur.free_apis.keys import KeyStore
from namesur.generator import generate_emails
from namesur.leaks.models import CandidateAssessment, LeaksReport
from namesur.models import GenerationInput
from namesur.web_gui.jobs import ScanManager
from namesur.web_gui.server import create_web_server


def _slow_mock_runner(gen_input: GenerationInput, options, cancel_event: threading.Event, emit):
    emit("Generowanie", 15, "info", "Start mocka")
    res = generate_emails(gen_input)
    aborted = False
    for step in range(40):
        if cancel_event.is_set():
            aborted = True
            break
        time.sleep(0.02)
        if step == 5:
            emit("Wycieki", 50, "info", "Połowa przebiegu")
    assessments = [
        CandidateAssessment(
            email=e.email,
            local_part=e.local_part,
            domain=e.domain,
            pattern=e.pattern,
            pattern_score=e.score,
            score=min(100, e.score + 10),
            confidence="średnie",
            reasons=["Mock signal"],
        )
        for e in res.emails
    ]
    report = LeaksReport(
        assessments=assessments,
        metadata={"candidates_input": res.total_raw, "candidates_unique": len(assessments)},
        aborted=aborted,
    )
    return res, report, aborted


def _fast_mock_runner(gen_input: GenerationInput, options, cancel_event: threading.Event, emit):
    res = generate_emails(gen_input)
    assessments = [
        CandidateAssessment(
            email=e.email,
            local_part=e.local_part,
            domain=e.domain,
            pattern=e.pattern,
            pattern_score=e.score,
            score=e.score,
            confidence="brak_sygnałów",
            reasons=["Wzorzec lokalny"],
        )
        for e in res.emails
    ]
    return res, LeaksReport(assessments=assessments, metadata={"candidates_input": res.total_raw, "candidates_unique": len(assessments)}), False


class TestWebGuiServer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.sessions_dir = Path(self._tmp.name) / "sessions"
        self.manager = ScanManager(sessions_dir=self.sessions_dir, runner=_fast_mock_runner)
        self.server = create_web_server(port=0, manager=self.manager)
        self.port = self.server.bound_port
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.manager.cancel_active()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)
        self._tmp.cleanup()

    def _req(self, method: str, path: str, *, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            hdrs = dict(headers or {})
            payload = None
            if body is not None:
                payload = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, dict(resp.getheaders()), raw
        finally:
            conn.close()

    def test_binds_loopback_and_serves_index_without_login(self) -> None:
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        status, headers, raw = self._req("GET", "/")
        self.assertEqual(status, 200)
        html = raw.decode("utf-8")
        self.assertIn("namesur", html)
        self.assertIn('name="csrf-token"', html)
        self.assertNotIn("__CSRF_TOKEN__", html)
        self.assertNotIn("type=\"password\" id=\"login", html.lower())
        csp = headers.get("Content-Security-Policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")

    def test_blocks_bad_host_csrf_and_origin(self) -> None:
        status, _, _ = self._req("GET", "/api/meta", headers={"Host": "evil.example:80"})
        self.assertEqual(status, 403)

        status, _, _ = self._req("POST", "/api/plan", body={"first_names": "Jan"})
        self.assertEqual(status, 403)

        status, _, _ = self._req(
            "POST",
            "/api/plan",
            body={"first_names": "Jan"},
            headers={"X-CSRF-Token": "wrong-token"},
        )
        self.assertEqual(status, 403)

        status, _, _ = self._req(
            "POST",
            "/api/plan",
            body={"first_names": "Jan"},
            headers={"X-CSRF-Token": self.server.csrf_token, "Origin": "https://evil.example"},
        )
        self.assertEqual(status, 403)

    def test_blocks_path_traversal_on_static(self) -> None:
        status, _, _ = self._req("GET", "/static/%2e%2e/server.py")
        self.assertEqual(status, 403)
        status, _, _ = self._req("GET", "/static/../../pyproject.toml")
        self.assertEqual(status, 403)

    def test_keys_endpoint_masks_and_never_leaks_secret(self) -> None:
        secret = "ghp_SUPERSECRETWEBTEST1234"
        fake_user_env = Path(self._tmp.name) / "api_keys.env"
        with mock.patch("namesur.web_gui.server.DEFAULT_USER_KEYS_FILE", fake_user_env):
            with mock.patch(
                "namesur.web_gui.server.load_api_keys",
                side_effect=lambda: KeyStore(
                    values={"GITHUB_TOKEN": secret} if fake_user_env.is_file() else {},
                    sources={"GITHUB_TOKEN": "user-config"} if fake_user_env.is_file() else {},
                ),
            ):
                status, _, raw = self._req(
                    "PUT",
                    "/api/keys/github",
                    body={"values": {"GITHUB_TOKEN": secret}, "target": "user"},
                    headers={"X-CSRF-Token": self.server.csrf_token},
                )
                self.assertEqual(status, 200)
                body_str = raw.decode("utf-8")
                self.assertNotIn(secret, body_str)
                self.assertIn("ghp_...1234", body_str)

                st_get, _, raw_get = self._req("GET", "/api/keys")
                self.assertEqual(st_get, 200)
                self.assertNotIn(secret, raw_get.decode("utf-8"))

                st_del, _, raw_del = self._req(
                    "DELETE",
                    "/api/keys/github?target=user",
                    headers={"X-CSRF-Token": self.server.csrf_token},
                )
                self.assertEqual(st_del, 200)
                self.assertNotIn(secret, raw_del.decode("utf-8"))

    def test_plan_dry_run_and_scan_lifecycle_export(self) -> None:
        headers = {"X-CSRF-Token": self.server.csrf_token}
        st_plan, _, raw_plan = self._req(
            "POST",
            "/api/plan",
            body={"first_names": "Jan", "last_names": "Kowalski", "presets": ["pl"], "scan_profile": "low"},
            headers=headers,
        )
        self.assertEqual(st_plan, 200)
        plan = json.loads(raw_plan.decode("utf-8"))
        self.assertGreater(plan["unique_emails"], 0)
        self.assertEqual(plan["profile"], "low")

        st_start, _, raw_start = self._req(
            "POST",
            "/api/scans",
            body={"first_names": "Jan", "last_names": "Kowalski", "presets": ["pl"], "scan_profile": "low"},
            headers=headers,
        )
        self.assertEqual(st_start, 202)
        scan_id = json.loads(raw_start.decode("utf-8"))["scan_id"]

        # Poczekaj na zakończenie
        deadline = time.time() + 3.0
        while time.time() < deadline:
            st_s, _, raw_s = self._req("GET", f"/api/scans/{scan_id}")
            self.assertEqual(st_s, 200)
            info = json.loads(raw_s.decode("utf-8"))
            if info["status"] in {"completed", "cancelled", "error"}:
                break
            time.sleep(0.03)
        self.assertEqual(info["status"], "completed")

        for fmt in ("json", "csv", "txt"):
            st_exp, hdrs_exp, raw_exp = self._req("GET", f"/api/scans/{scan_id}/export?format={fmt}")
            self.assertEqual(st_exp, 200)
            self.assertIn("attachment;", hdrs_exp.get("Content-Disposition", ""))
            self.assertIn(f".{fmt}", hdrs_exp.get("Content-Disposition", ""))
            self.assertGreater(len(raw_exp), 0)

    def test_concurrent_scan_returns_409_and_cancel_works(self) -> None:
        slow_mgr = ScanManager(sessions_dir=self.sessions_dir, runner=_slow_mock_runner)
        slow_srv = create_web_server(port=0, manager=slow_mgr)
        t = threading.Thread(target=slow_srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        t.start()
        try:
            def _sreq(method, path, body=None, hdrs=None):
                c = http.client.HTTPConnection("127.0.0.1", slow_srv.bound_port, timeout=5)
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

            hdrs = {"X-CSRF-Token": slow_srv.csrf_token}
            st1, raw1 = _sreq("POST", "/api/scans", {"first_names": "Jan", "last_names": "Nowak"}, hdrs)
            self.assertEqual(st1, 202)
            sid = json.loads(raw1.decode("utf-8"))["scan_id"]

            st2, _ = _sreq("POST", "/api/scans", {"first_names": "Anna", "last_names": "Nowak"}, hdrs)
            self.assertEqual(st2, 409)

            st_cancel, _ = _sreq("POST", f"/api/scans/{sid}/cancel", {}, hdrs)
            self.assertEqual(st_cancel, 200)

            deadline = time.time() + 3.0
            while time.time() < deadline:
                _, raw_state = _sreq("GET", f"/api/scans/{sid}")
                state = json.loads(raw_state.decode("utf-8"))
                if state["status"] in {"cancelled", "completed", "error"}:
                    break
                time.sleep(0.03)
            self.assertEqual(state["status"], "cancelled")
        finally:
            slow_srv.shutdown()
            slow_srv.server_close()
            t.join(timeout=2.0)

    def test_frontend_js_has_no_innerhtml_assignment(self) -> None:
        js_path = Path(__file__).resolve().parent.parent / "namesur" / "web_gui" / "static" / "app.js"
        content = js_path.read_text(encoding="utf-8")
        # Usuń komentarze przed sprawdzeniem
        stripped = re.sub(r"/\*.*?\*/", "", content, flags=re.S)
        stripped = re.sub(r"//.*", "", stripped)
        self.assertNotIn("innerHTML", stripped)
        self.assertNotIn("outerHTML", stripped)
        self.assertNotIn("document.write", stripped)


if __name__ == "__main__":
    unittest.main()
