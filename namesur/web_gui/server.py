"""Lokalny serwer HTTP/SSE (`127.0.0.1`) dla Web UI — 100% biblioteka standardowa."""

from __future__ import annotations

import hmac
import json
import mimetypes
import os
import queue
import secrets
import socket
import sys
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from namesur import __version__
from namesur.config import RATE_LIMITS, SCAN_PROFILES
from namesur.doctor import collect_doctor_report
from namesur.domains import DOMAIN_PRESETS
from namesur.free_apis.keys import (
    DEFAULT_USER_KEYS_FILE,
    _project_env_path,
    load_api_keys,
    mask_secret,
    update_env_file,
    verify_configured_keys,
)
from namesur.free_apis.registry import API_REGISTRY, API_SERVICES, CATEGORY_LABELS
from namesur.leaks.models import ALL_LEAK_PROVIDERS
from namesur.models import RATE_LIMIT_NOTICE_SHORT
from namesur.proxy import ProxyConfigurationError, get_effective_proxy, validate_proxy_url
from namesur.web_gui.jobs import (
    ScanConflictError,
    ScanManager,
    ScanNotFoundError,
    build_plan_from_payload,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
MAX_BODY_BYTES = 1 * 1024 * 1024  # 1 MiB

_CSP_HEADER = (
    "default-src 'self'; "
    "img-src 'self' data:; "
    "style-src 'self'; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "base-uri 'none'; "
    "frame-ancestors 'none'"
)


def _find_free_port(preferred: int) -> int:
    for candidate in range(preferred, min(65536, preferred + 50)):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind(("127.0.0.1", candidate))
                return candidate
            except OSError:
                continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _resolve_target_keys_file(target: str | None) -> Path:
    if target == "project":
        return _project_env_path()
    return DEFAULT_USER_KEYS_FILE


def _serialize_keys_state() -> dict[str, Any]:
    store = load_api_keys()
    services: list[dict[str, Any]] = []
    for spec in API_SERVICES:
        ok = store.has_service(spec)
        fields_info = []
        overridden_by_env = False
        for var in spec.env_vars:
            val = store.get(var)
            src = store.get_source(var) if val else ""
            if src == "env":
                overridden_by_env = True
            fields_info.append(
                {
                    "env_var": var,
                    "configured": bool(val),
                    "masked": mask_secret(val) if val else "",
                    "source": src,
                }
            )
        services.append(
            {
                "id": spec.id,
                "name": spec.name,
                "category": spec.category,
                "category_label": CATEGORY_LABELS.get(spec.category, spec.category),
                "configured": ok,
                "overridden_by_env": overridden_by_env,
                "fields": fields_info,
                "quota_type": spec.quota_type,
                "quota_label": spec.quota_label,
                "summary": spec.summary,
                "tos_note": spec.tos_note,
                "signup_url": spec.signup_url,
                "plan_status": spec.plan_status,
                "verify_note": spec.verify_note,
                "quick_start_top5": spec.quick_start_top5,
            }
        )
    return {
        "configured_count": len(store.configured_services()),
        "total_count": len(API_SERVICES),
        "categories": CATEGORY_LABELS,
        "targets": {
            "user": str(DEFAULT_USER_KEYS_FILE),
            "project": str(_project_env_path()),
        },
        "services": services,
    }


def _build_meta() -> dict[str, Any]:
    store = load_api_keys()
    return {
        "version": __version__,
        "rate_limit_notice": RATE_LIMIT_NOTICE_SHORT,
        "presets": {k: len(v) for k, v in DOMAIN_PRESETS.items()},
        "scan_profiles": {
            k: {
                "name": spec.name,
                "description": spec.description,
                "default_depth": spec.default_depth,
                "local_limit": spec.local_limit,
                "leaks_email_limit": spec.leaks_email_limit,
                "xon_check_limit": spec.xon_check_limit,
                "xon_deep_limit": spec.xon_deep_limit,
                "identity_email_limit": spec.identity_email_limit,
                "user_scanner_limit": spec.user_scanner_limit,
                "user_scanner_cross_scan": spec.user_scanner_cross_scan,
                "maigret_top_sites": spec.maigret_top_sites,
            }
            for k, spec in SCAN_PROFILES.items()
        },
        "leak_providers": list(ALL_LEAK_PROVIDERS),
        "identity_providers": ["gravatar", "openpgp", "ubuntu_hkp", "gitlab", "github", "keybase"],
        "rate_limits": {
            k: {
                "per_hour": v.per_hour,
                "per_day": v.per_day,
                "per_minute": v.per_minute,
                "per_second": v.per_second,
                "verified_at": v.verified_at,
                "source_note": v.source_note,
            }
            for k, v in RATE_LIMITS.items()
        },
        "keys_configured_count": len(store.configured_services()),
        "keys_total_count": len(API_SERVICES),
    }


class NamesurWebServer(ThreadingHTTPServer):
    """Serwer HTTP z przypisanym tokenem CSRF oraz współdzielonym `ScanManager`."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        *,
        manager: ScanManager | None = None,
        csrf_token: str | None = None,
        static_dir: Path | None = None,
    ) -> None:
        self.csrf_token = csrf_token or secrets.token_urlsafe(32)
        self.manager = manager or ScanManager()
        self.static_dir = (static_dir or STATIC_DIR).resolve()
        super().__init__(server_address, handler_cls)

    @property
    def bound_port(self) -> int:
        return int(self.server_address[1])

    def allowed_hosts(self) -> frozenset[str]:
        port = self.bound_port
        return frozenset({f"127.0.0.1:{port}", f"localhost:{port}"})

    def allowed_origins(self) -> frozenset[str]:
        port = self.bound_port
        return frozenset({f"http://127.0.0.1:{port}", f"http://localhost:{port}"})


class NamesurRequestHandler(BaseHTTPRequestHandler):
    """Obsługuje statyczny frontend, REST API oraz strumień SSE."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Wyciszamy domyślne logi HTTP na stderr (nie zaśmiecamy terminala)
        return

    @property
    def app(self) -> NamesurWebServer:
        return self.server  # type: ignore[return-value]

    def _set_security_headers(self, *, content_type: str, cache_control: str = "no-store") -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Security-Policy", _CSP_HEADER)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", cache_control)

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self._set_security_headers(content_type="application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, status: int, message: str) -> None:
        self._send_json(status, {"error": message})

    def _check_host(self) -> bool:
        host = (self.headers.get("Host") or "").strip().lower()
        if host not in self.app.allowed_hosts():
            self._send_error_json(HTTPStatus.FORBIDDEN, "Nieprawidłowy nagłówek Host (dostęp tylko przez localhost).")
            return False
        return True

    def _check_mutation_security(self) -> bool:
        origin = (self.headers.get("Origin") or "").strip().lower()
        if origin and origin not in self.app.allowed_origins():
            self._send_error_json(HTTPStatus.FORBIDDEN, "Nieprawidłowy nagłówek Origin.")
            return False
        token = (self.headers.get("X-CSRF-Token") or "").strip()
        if not token or not hmac.compare_digest(token, self.app.csrf_token):
            self._send_error_json(HTTPStatus.FORBIDDEN, "Brak lub nieprawidłowy token CSRF.")
            return False
        return True

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length") or "0"
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Nieprawidłowy nagłówek Content-Length.") from exc
        if length > MAX_BODY_BYTES:
            raise ValueError("Treść żądania przekracza dozwolony rozmiar (1 MiB).")
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Nieprawidłowy format JSON w treści żądania.") from exc
        if not isinstance(parsed, dict):
            raise ValueError("Oczekiwano obiektu JSON.")
        return parsed

    def _serve_index(self) -> None:
        index_path = self.app.static_dir / "index.html"
        if not index_path.is_file():
            self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, "Brak pliku static/index.html.")
            return
        html = index_path.read_text(encoding="utf-8")
        # Automatyczne osadzenie tokenu CSRF (zero panelu logowania!)
        rendered = html.replace("__CSRF_TOKEN__", self.app.csrf_token)
        body = rendered.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self._set_security_headers(content_type="text/html; charset=utf-8", cache_control="no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _serve_static(self, rel_path: str) -> None:
        decoded = urllib.parse.unquote(rel_path)
        if "\x00" in decoded or decoded.startswith("/"):
            self._send_error_json(HTTPStatus.FORBIDDEN, "Niedozwolona ścieżka pliku.")
            return
        target = (self.app.static_dir / decoded).resolve()
        try:
            target.relative_to(self.app.static_dir)
        except ValueError:
            self._send_error_json(HTTPStatus.FORBIDDEN, "Niedozwolona ścieżka pliku (path traversal).")
            return
        if not target.is_file():
            self._send_error_json(HTTPStatus.NOT_FOUND, "Nie znaleziono pliku statycznego.")
            return
        mime, _ = mimetypes.guess_type(str(target))
        content_type = mime or "application/octet-stream"
        if content_type.startswith("text/") or content_type in {"application/javascript", "application/json"}:
            content_type += "; charset=utf-8"
        if target.suffix == ".js":
            content_type = "application/javascript; charset=utf-8"
        elif target.suffix == ".css":
            content_type = "text/css; charset=utf-8"
        body = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self._set_security_headers(content_type=content_type, cache_control="no-cache")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _serve_sse(self, scan_id: str) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

        def _write_event(payload: dict[str, Any]) -> bool:
            chunk = f"data: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")
            try:
                self.wfile.write(chunk)
                self.wfile.flush()
                return True
            except (BrokenPipeError, ConnectionResetError, OSError):
                return False

        # Najpierw bieżąca migawka stanu skanu
        try:
            current = self.app.manager.get_scan(scan_id)
        except ScanNotFoundError:
            _write_event({"type": "error", "message": "Nie znaleziono skanu."})
            return

        if not _write_event(
            {
                "type": "snapshot",
                "scan_id": scan_id,
                "status": current["status"],
                "stage": current["stage"],
                "progress": current["progress"],
                "counters": current.get("counters") or {},
                "logs": (current.get("logs") or [])[-80:],
            }
        ):
            return

        if current["status"] in {"completed", "cancelled", "error"}:
            _write_event(
                {
                    "type": "done",
                    "scan_id": scan_id,
                    "status": current["status"],
                    "stage": current["stage"],
                    "progress": current["progress"],
                    "counters": current.get("counters") or {},
                }
            )
            return

        sub = self.app.manager.subscribe(scan_id)
        try:
            while True:
                try:
                    event = sub.get(timeout=1.5)
                except queue.Empty:
                    try:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        break
                    continue
                if not _write_event(event):
                    break
                if event.get("type") == "done":
                    break
        finally:
            self.app.manager.unsubscribe(scan_id, sub)

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_host():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path in {"/", "/index.html"}:
            self._serve_index()
            return
        if path.startswith("/static/"):
            self._serve_static(path[len("/static/") :])
            return
        if path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.end_headers()
            return
        if path == "/api/meta":
            self._send_json(HTTPStatus.OK, _build_meta())
            return
        if path == "/api/doctor":
            checks, exit_code = collect_doctor_report()
            self._send_json(HTTPStatus.OK, {"checks": checks, "exit_code": exit_code})
            return
        if path == "/api/keys":
            self._send_json(HTTPStatus.OK, _serialize_keys_state())
            return
        if path == "/api/scans":
            self._send_json(HTTPStatus.OK, {"scans": self.app.manager.list_scans()})
            return
        if path == "/api/events":
            scan_id = (qs.get("scan_id") or [""])[0].strip()
            if not scan_id:
                self._send_error_json(HTTPStatus.BAD_REQUEST, "Brak parametru scan_id.")
                return
            self._serve_sse(scan_id)
            return

        if path.startswith("/api/scans/"):
            rest = path[len("/api/scans/") :].strip("/")
            parts = rest.split("/")
            scan_id = urllib.parse.unquote(parts[0])
            if len(parts) == 1:
                try:
                    data = self.app.manager.get_scan(scan_id)
                except ScanNotFoundError:
                    self._send_error_json(HTTPStatus.NOT_FOUND, "Nie znaleziono skanu.")
                    return
                self._send_json(HTTPStatus.OK, data)
                return
            if len(parts) == 2 and parts[1] == "export":
                fmt = (qs.get("format") or ["json"])[0].strip().lower()
                try:
                    content, mime, filename = self.app.manager.export_scan(scan_id, fmt)
                except ScanNotFoundError:
                    self._send_error_json(HTTPStatus.NOT_FOUND, "Nie znaleziono skanu.")
                    return
                except ValueError as exc:
                    self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                body = content.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self._set_security_headers(content_type=mime)
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

        self._send_error_json(HTTPStatus.NOT_FOUND, "Nie znaleziono zasobu.")

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_host() or not self._check_mutation_security():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        try:
            payload = self._read_json_body()
        except ValueError as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
            return

        if path == "/api/plan":
            try:
                plan = build_plan_from_payload(payload)
            except (ValueError, ProxyConfigurationError) as exc:
                self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
                return
            self._send_json(HTTPStatus.OK, plan)
            return

        if path == "/api/scans":
            try:
                job = self.app.manager.start_scan(payload)
            except ScanConflictError as exc:
                self._send_error_json(HTTPStatus.CONFLICT, str(exc))
                return
            except (ValueError, ProxyConfigurationError) as exc:
                self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
                return
            self._send_json(HTTPStatus.ACCEPTED, {"scan_id": job.scan_id, "status": job.status})
            return

        if path.startswith("/api/scans/") and path.endswith("/cancel"):
            sid = urllib.parse.unquote(path[len("/api/scans/") : -len("/cancel")].strip("/"))
            try:
                job = self.app.manager.cancel_scan(sid)
            except ScanNotFoundError:
                self._send_error_json(HTTPStatus.NOT_FOUND, "Nie znaleziono skanu.")
                return
            self._send_json(HTTPStatus.OK, {"scan_id": job.scan_id, "status": job.status, "stage": job.stage})
            return

        if path == "/api/keys/verify":
            store = load_api_keys()
            if not store.configured_services():
                self._send_json(HTTPStatus.OK, {"results": [], "message": "Brak skonfigurowanych kluczy do sprawdzenia."})
                return
            proxy_raw = str(payload.get("proxy") or "").strip()
            try:
                proxy_url = validate_proxy_url(proxy_raw) if proxy_raw else get_effective_proxy(None)
            except ProxyConfigurationError as exc:
                self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
                return
            results = verify_configured_keys(store, proxy_url=proxy_url)
            self._send_json(HTTPStatus.OK, {"results": results})
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, "Nie znaleziono endpointu.")

    def do_PUT(self) -> None:  # noqa: N802
        if not self._check_host() or not self._check_mutation_security():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if not path.startswith("/api/keys/"):
            self._send_error_json(HTTPStatus.NOT_FOUND, "Nie znaleziono endpointu.")
            return

        provider_id = urllib.parse.unquote(path[len("/api/keys/") :].strip("/")).lower()
        spec = API_REGISTRY.get(provider_id)
        if spec is None:
            self._send_error_json(HTTPStatus.NOT_FOUND, f"Nieznany dostawca API: {provider_id}.")
            return

        try:
            payload = self._read_json_body()
        except ValueError as exc:
            self._send_error_json(HTTPStatus.BAD_REQUEST, str(exc))
            return

        values_raw = payload.get("values")
        if not isinstance(values_raw, dict):
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Brak słownika 'values' w treści żądania.")
            return

        updates: dict[str, str | None] = {}
        for var in spec.env_vars:
            if var in values_raw:
                cleaned = str(values_raw[var] or "").strip()
                if cleaned:
                    updates[var] = cleaned
        if not updates:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Podaj przynajmniej jedną niepustą wartość klucza.")
            return

        target_path = _resolve_target_keys_file(str(payload.get("target") or "user"))
        try:
            update_env_file(target_path, updates)
        except OSError as exc:
            self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, f"Błąd zapisu pliku kluczy: {exc}")
            return

        # Nigdy nie zwracamy zapisanych sekretów — wyłącznie odświeżony stan zamaskowany!
        state = _serialize_keys_state()
        state["saved_to"] = str(target_path)
        self._send_json(HTTPStatus.OK, state)

    def do_DELETE(self) -> None:  # noqa: N802
        if not self._check_host() or not self._check_mutation_security():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if not path.startswith("/api/keys/"):
            self._send_error_json(HTTPStatus.NOT_FOUND, "Nie znaleziono endpointu.")
            return

        provider_id = urllib.parse.unquote(path[len("/api/keys/") :].strip("/")).lower()
        spec = API_REGISTRY.get(provider_id)
        if spec is None:
            self._send_error_json(HTTPStatus.NOT_FOUND, f"Nieznany dostawca API: {provider_id}.")
            return

        target_kind = (qs.get("target") or ["both"])[0].strip().lower()
        targets: list[Path] = []
        if target_kind in {"user", "both"}:
            targets.append(DEFAULT_USER_KEYS_FILE)
        if target_kind in {"project", "both"}:
            targets.append(_project_env_path())

        removals: dict[str, str | None] = {var: None for var in spec.env_vars}
        for target_path in targets:
            if target_path.is_file():
                try:
                    update_env_file(target_path, removals)
                except OSError as exc:
                    self._send_error_json(HTTPStatus.INTERNAL_SERVER_ERROR, f"Błąd aktualizacji pliku kluczy: {exc}")
                    return

        self._send_json(HTTPStatus.OK, _serialize_keys_state())


def create_web_server(
    port: int = 8765,
    *,
    manager: ScanManager | None = None,
    static_dir: Path | None = None,
) -> NamesurWebServer:
    """Tworzy serwer `127.0.0.1` na zadanym (lub najbliższym wolnym) porcie."""
    chosen_port = port if port == 0 else _find_free_port(port)
    return NamesurWebServer(
        ("127.0.0.1", chosen_port),
        NamesurRequestHandler,
        manager=manager,
        static_dir=static_dir,
    )


def start_web_gui(
    port: int = 8765,
    *,
    open_browser: bool = True,
) -> int:
    """Uruchamia lokalny Web UI i obsługuje bezpieczne zamykanie przez Ctrl+C."""
    server = create_web_server(port=port)
    url = f"http://127.0.0.1:{server.bound_port}/"
    print(f"namesur Web UI uruchomiony lokalnie: {url}", file=sys.stderr)
    print("Bez logowania | dostęp wyłącznie z 127.0.0.1 | Ctrl+C aby zatrzymać.", file=sys.stderr)

    if open_browser and not os.environ.get("NAMESUR_NO_BROWSER"):
        try:
            webbrowser.open(url)
        except Exception:
            pass

    try:
        server.serve_forever(poll_interval=0.4)
    except KeyboardInterrupt:
        print("\nZatrzymywanie serwera Web UI i aktywnych zadań...", file=sys.stderr)
        server.manager.cancel_active()
    finally:
        server.server_close()
    return 0
