"""Opcjonalny adapter CLI integrujący namesur z lokalnym narzędziem `maigret`.

Moduł korzysta wyłącznie z biblioteki standardowej Pythona 3.10+ i jest ładowany
dopiero wtedy, gdy użytkownik poda flagę `--maigret` (lub wybierze ją w kreatorze).

Kluczowe założenia (zweryfikowane na lokalnej wersji maigret 0.6.5):
- Wywołanie: `maigret <username> --top-sites N --timeout T -J simple -fo <dir>
  --no-autoupdate --no-progressbar --no-color --no-recursion`
- `stdin=subprocess.DEVNULL` zabezpiecza przed zawieszeniem na interaktywnych pytaniach.
- Schemat JSON (`report_<username>_simple.json`): słownik `dict[site_name, dict]`
  zawierający wyłącznie konta o statusie `Claimed` z blokiem `status.ids` (metadane
  z socid-extractor: imię, lokalizacja, bio, linki itp.).
- `maigret` sprawdza *nick*, a nie *skrzynkę e-mail*, dlatego jego wkład do oceny
  ma twardy, niski sufit (domyślnie max 8 pkt w skali 0–100).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from namesur.leaks.models import CandidateAssessment, LeaksReport
from namesur.normalize import (
    expand_keyword_tokens,
    expand_name_tokens,
    expand_usernames,
    is_common_username,
    normalize_text,
)

DEFAULT_MAIGRET_CACHE_PATH = (
    Path.home() / ".cache" / "namesur_osint" / "maigret_cache.sqlite3"
)

_MACOS_FALLBACK_PATHS: tuple[str, ...] = (
    "/opt/homebrew/bin/maigret",
    "/usr/local/bin/maigret",
    str(Path.home() / ".local" / "bin" / "maigret"),
)

_VERSION_RE = re.compile(r"(\d+(?:\.\d+)+)")
_SENSITIVE_KEY_MARKERS = ("password", "passwd", "secret", "cookie", "token")
_NAME_META_KEYS = ("fullname", "full_name", "name", "display_name", "real_name")
_LOCATION_META_KEYS = ("location", "city", "country", "place", "address", "geo")
_BIO_META_KEYS = ("bio", "about", "description", "summary", "tagline")
_LINK_META_KEYS = ("links", "website", "url", "blog", "homepage", "social")
_HANDLE_META_KEYS = ("username", "alt_username", "twitter", "github", "telegram", "instagram", "vk", "steam")


@dataclass(frozen=True)
class MaigretScoringWeights:
    """Konfigurowalne wagi punktowe dla pomocniczych poszlak z `maigret`."""

    max_score_cap: int = 8      # twardy niski sufit (0–100)
    active_nick_base: int = 2   # słaba poszlaka za aktywny nick (0 dla pospolitego)
    clue_first_name: int = 2
    clue_last_name: int = 3
    clue_keyword: int = 2
    clue_year: int = 2
    clue_link: int = 1
    clue_common_token: int = 1


DEFAULT_MAIGRET_WEIGHTS = MaigretScoringWeights()


@dataclass(frozen=True)
class MaigretOptions:
    """Konfiguracja uruchomienia lokalnego narzędzia `maigret`."""

    binary_path: str | None = None
    top_sites: int = 150
    request_timeout: int = 12
    process_timeout: int = 180
    save_raw: bool = False
    raw_output_dir: Path | None = None
    use_cache: bool = True
    cache_path: Path | None = None
    cache_ttl_seconds: int = 86_400  # 24 h
    proxy_url: str | None = None     # pojedyncze opcjonalne proxy (-p)
    # Kontekst użytkownika do wyszukiwania poszlak w metadanych profili
    first_names: tuple[str, ...] = ()
    last_names: tuple[str, ...] = ()
    keywords: tuple[str, ...] = ()
    birth_years: tuple[int, ...] = ()


@dataclass
class MaigretProfile:
    """Pojedynczy profil zwrócony przez `maigret`."""

    site_name: str
    url: str = ""
    status: str = "Claimed"
    tags: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "site_name": self.site_name,
            "url": self.url,
            "status": self.status,
            "tags": list(self.tags),
            "metadata": dict(self.metadata),
        }


@dataclass
class MaigretUsernameResult:
    """Zagregowany wynik skanu `maigret` dla jednej nazwy użytkownika."""

    username: str
    status: str = "ok"  # ok | unavailable | error | timeout | skipped_no_username | aborted
    found_count: int = 0
    is_common: bool = False
    profiles: list[MaigretProfile] = field(default_factory=list)
    clues: list[dict[str, str]] = field(default_factory=list)
    discovered_pivots: list[dict[str, Any]] = field(default_factory=list)
    raw_report_path: str | None = None
    from_cache: bool = False
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "found_count": self.found_count,
            "is_common": self.is_common,
            "profiles": [p.to_dict() for p in self.profiles],
            "clues": list(self.clues),
            "discovered_pivots": list(self.discovered_pivots),
            "raw_report_path": self.raw_report_path,
            "from_cache": self.from_cache,
            "error": self.error,
        }


@dataclass
class MaigretReport:
    """Wynik zbiorczy etapu `--maigret` dla wszystkich podanych username'ów."""

    status: str = "ok"  # ok | unavailable | skipped_no_username | error | timeout | aborted
    binary_path: str | None = None
    version: str = "unknown"
    results: dict[str, MaigretUsernameResult] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    aborted: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "version": self.version,
            "warnings": list(self.warnings),
            "usernames": {u: res.to_dict() for u, res in self.results.items()},
        }


# ─────────────────────────────────────────────────────────────
#  Lokalny cache SQLite dla maigret
# ─────────────────────────────────────────────────────────────

class MaigretCache:
    """Cache SQLite z kluczem (normalized_username, version, top_sites)."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_MAIGRET_CACHE_PATH
        self.in_memory_fallback = False
        self._conn = self._open_connection()
        self._init_schema()

    def _open_connection(self) -> sqlite3.Connection:
        if str(self.db_path) == ":memory:":
            return sqlite3.connect(":memory:")
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            return sqlite3.connect(str(self.db_path))
        except (OSError, sqlite3.Error):
            self.in_memory_fallback = True
            return sqlite3.connect(":memory:")

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS maigret_cache (
                    username TEXT NOT NULL,
                    version TEXT NOT NULL,
                    top_sites INTEGER NOT NULL,
                    payload TEXT NOT NULL,
                    fetched_at REAL NOT NULL,
                    PRIMARY KEY (username, version, top_sites)
                )
                """
            )

    def get(
        self,
        username: str,
        version: str,
        top_sites: int,
        ttl_seconds: int,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        ts = time.time() if now is None else now
        row = self._conn.execute(
            """
            SELECT payload, fetched_at FROM maigret_cache
            WHERE username = ? AND version = ? AND top_sites = ?
            """,
            (username, version, top_sites),
        ).fetchone()
        if not row:
            return None
        payload_str, fetched_at = row
        if ttl_seconds > 0 and (ts - float(fetched_at)) > ttl_seconds:
            return None
        try:
            parsed = json.loads(payload_str)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None

    def set(
        self,
        username: str,
        version: str,
        top_sites: int,
        payload: dict[str, Any],
        now: float | None = None,
    ) -> None:
        ts = time.time() if now is None else now
        with self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO maigret_cache
                    (username, version, top_sites, payload, fetched_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (username, version, top_sites, json.dumps(payload, ensure_ascii=False), ts),
            )

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> MaigretCache:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()


# ─────────────────────────────────────────────────────────────
#  Wykrywanie binarki, wersji i budowanie polecenia CLI
# ─────────────────────────────────────────────────────────────

def resolve_maigret_binary(custom_path: str | None = None) -> tuple[str | None, str]:
    """Znajduje `maigret`: flaga CLI -> `.tools/venvs/maigret` -> `sys.executable.parent` -> `PATH` -> macOS."""
    if custom_path:
        expanded = str(Path(custom_path).expanduser())
        if Path(expanded).is_file():
            return expanded, ""
        found_custom = shutil.which(custom_path)
        if found_custom:
            return found_custom, ""
        return (
            None,
            f"Nie znaleziono 'maigret' pod podaną ścieżką: {custom_path}. "
            "Sprawdź ścieżkę lub pomiń --maigret-path.",
        )

    project_root = Path(__file__).resolve().parent.parent
    exe_names = ("maigret.exe", "maigret") if os.name == "nt" else ("maigret",)
    sub_dir = "Scripts" if os.name == "nt" else "bin"
    for directory in (
        project_root / ".tools" / "venvs" / "maigret" / sub_dir,
        Path(sys.executable).parent,
    ):
        for name in exe_names:
            candidate = directory / name
            if candidate.is_file():
                return str(candidate), ""

    found = shutil.which("maigret")
    if found:
        return found, ""

    for fallback in _MACOS_FALLBACK_PATHS:
        if Path(fallback).is_file():
            return fallback, ""

    return (
        None,
        "Nie znaleziono polecenia 'maigret' w .tools/venvs/maigret, .venv, PATH ani typowych lokalizacjach macOS. "
        "Uruchom ./install.sh albo wskaż ścieżkę przez --maigret-path.",
    )


def get_maigret_version(binary_path: str, timeout: int = 10) -> str:
    """Odczytuje wersję lokalnie zainstalowanego `maigret`."""
    try:
        proc = subprocess.run(
            [binary_path, "--version"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
        match = _VERSION_RE.search(combined)
        return match.group(1) if match else "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def build_maigret_command(
    binary_path: str,
    username: str,
    output_dir: Path,
    options: MaigretOptions,
) -> list[str]:
    """Buduje polecenie dla lokalnego `maigret 0.6.5` (bez rekursji i bez pytań)."""
    cmd: list[str] = [
        binary_path,
        username,
        "--timeout",
        str(max(1, options.request_timeout)),
        "-J",
        "simple",
        "-fo",
        str(output_dir),
        "--no-autoupdate",
        "--no-progressbar",
        "--no-color",
        "--no-recursion",
    ]
    if options.top_sites and options.top_sites > 0:
        cmd.extend(["--top-sites", str(options.top_sites)])
    if options.proxy_url:
        cmd.extend(["-p", options.proxy_url.strip()])
    return cmd


# ─────────────────────────────────────────────────────────────
#  Parsowanie JSON `maigret 0.6.5` (-J simple) i ekstrakcja poszlak
# ─────────────────────────────────────────────────────────────

def _sanitize_metadata(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    cleaned: dict[str, Any] = {}
    for key, value in raw.items():
        k = str(key).strip()
        k_lower = k.lower()
        if any(marker in k_lower for marker in _SENSITIVE_KEY_MARKERS):
            continue
        if value is None or (isinstance(value, str) and not value.strip()):
            continue
        if isinstance(value, (str, int, float, bool)):
            cleaned[k] = value
        elif isinstance(value, list):
            items = [str(v).strip() for v in value if isinstance(v, (str, int)) and str(v).strip()]
            if items:
                cleaned[k] = items[:20]
    return cleaned


def _flatten_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, (int, float)):
        return [str(value)]
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            out.extend(_flatten_strings(item))
        return out
    return []


def _extract_clues_and_pivots(
    username: str,
    profiles: list[MaigretProfile],
    options: MaigretOptions,
) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    """Porównuje publiczne metadane profili z kontekstem użytkownika."""
    first_tokens = [t.value for t in expand_name_tokens(options.first_names) if len(t.value) >= 3]
    last_tokens = [t.value for t in expand_name_tokens(options.last_names) if len(t.value) >= 3]
    kw_tokens = [t.value for t in expand_keyword_tokens(options.keywords) if len(t.value) >= 3]
    year_tokens = [str(y) for y in options.birth_years]

    clues: list[dict[str, str]] = []
    seen_clues: set[tuple[str, str]] = set()
    pivots: list[dict[str, Any]] = []
    seen_pivots: set[tuple[str, str]] = set()

    def _add_clue(clue_type: str, detail: str, site: str) -> None:
        key = (clue_type, detail.lower())
        if key not in seen_clues:
            seen_clues.add(key)
            clues.append({"type": clue_type, "detail": detail, "site": site})

    def _add_pivot(kind: str, value: str, site: str) -> None:
        cleaned = value.strip()
        if not cleaned or cleaned.lower() == username.lower():
            return
        key = (kind, cleaned.lower())
        if key not in seen_pivots:
            seen_pivots.add(key)
            pivots.append({"type": kind, "value": cleaned, "site": site})

    for prof in profiles:
        meta = prof.metadata
        if not meta:
            continue

        all_text_parts: list[str] = []
        name_text_parts: list[str] = []
        loc_text_parts: list[str] = []

        for key, val in meta.items():
            k_lower = key.lower()
            vals = _flatten_strings(val)
            all_text_parts.extend(vals)

            if any(marker in k_lower for marker in _NAME_META_KEYS):
                name_text_parts.extend(vals)
            if any(marker in k_lower for marker in _LOCATION_META_KEYS):
                loc_text_parts.extend(vals)
            if any(marker in k_lower for marker in _LINK_META_KEYS):
                for link in vals:
                    if link.startswith(("http://", "https://")) and link != prof.url:
                        _add_pivot("link", link, prof.site_name)
                        _add_clue("link_do_innego_profilu", link, prof.site_name)
            if any(marker in k_lower for marker in _HANDLE_META_KEYS):
                for handle in vals:
                    if handle.lower() != username.lower() and 3 <= len(handle) <= 40:
                        _add_pivot("username", handle, prof.site_name)

        norm_all = normalize_text(" ".join(all_text_parts))
        norm_name = normalize_text(" ".join(name_text_parts))
        norm_loc = normalize_text(" ".join(loc_text_parts))

        for tok in first_tokens:
            if tok in norm_name or tok in norm_all:
                _add_clue("zgodność_imienia", tok, prof.site_name)
        for tok in last_tokens:
            if tok in norm_name or tok in norm_all:
                _add_clue("zgodność_nazwiska", tok, prof.site_name)
        for tok in kw_tokens:
            if tok in norm_loc:
                _add_clue("zgodność_miasta", tok, prof.site_name)
            elif tok in norm_all:
                _add_clue("wspólny_token", tok, prof.site_name)
        for yr in year_tokens:
            if yr in norm_all:
                _add_clue("zgodność_rocznika", yr, prof.site_name)

    return clues, pivots


def parse_maigret_json(
    username: str,
    payload: Any,
    options: MaigretOptions | None = None,
) -> MaigretUsernameResult:
    """Parsuje raport JSON `maigret -J simple` (dict[site_name, entry])."""
    opts = options or MaigretOptions()
    profiles: list[MaigretProfile] = []

    if isinstance(payload, dict):
        for site_name, entry in payload.items():
            if not isinstance(entry, dict):
                continue
            status_block = entry.get("status") if isinstance(entry.get("status"), dict) else {}
            status_label = str(status_block.get("status") or "Claimed")
            if status_label.lower() not in {"claimed", "found", "taken", "exists"}:
                continue
            url = str(status_block.get("url") or entry.get("url_user") or "").strip()
            tags_raw = status_block.get("tags") or []
            tags = [str(t).strip() for t in tags_raw if str(t).strip()] if isinstance(tags_raw, list) else []
            metadata = _sanitize_metadata(status_block.get("ids"))
            profiles.append(
                MaigretProfile(
                    site_name=str(status_block.get("site_name") or site_name),
                    url=url,
                    status=status_label,
                    tags=tags,
                    metadata=metadata,
                )
            )

    clues, pivots = _extract_clues_and_pivots(username, profiles, opts)
    return MaigretUsernameResult(
        username=username,
        status="ok",
        found_count=len(profiles),
        is_common=is_common_username(username),
        profiles=profiles,
        clues=clues,
        discovered_pivots=pivots,
    )


def _find_username_report_file(output_dir: Path, username: str) -> Path | None:
    safe_name = username.replace("/", "_")
    expected = output_dir / f"report_{safe_name}_simple.json"
    if expected.is_file():
        return expected
    for candidate in sorted(output_dir.glob("*.json")):
        if safe_name.lower() in candidate.name.lower():
            return candidate
    return None


def _result_from_dict(username: str, data: dict[str, Any], from_cache: bool = False) -> MaigretUsernameResult:
    profiles = [
        MaigretProfile(
            site_name=str(p.get("site_name") or ""),
            url=str(p.get("url") or ""),
            status=str(p.get("status") or "Claimed"),
            tags=list(p.get("tags") or []),
            metadata=dict(p.get("metadata") or {}),
        )
        for p in (data.get("profiles") or [])
        if isinstance(p, dict)
    ]
    return MaigretUsernameResult(
        username=username,
        status=str(data.get("status") or "ok"),
        found_count=int(data.get("found_count") or len(profiles)),
        is_common=bool(data.get("is_common", is_common_username(username))),
        profiles=profiles,
        clues=list(data.get("clues") or []),
        discovered_pivots=list(data.get("discovered_pivots") or []),
        raw_report_path=data.get("raw_report_path"),
        from_cache=from_cache,
        error=str(data.get("error") or ""),
    )


# ─────────────────────────────────────────────────────────────
#  Uruchamianie skanu wsadowego (per unikalny username)
# ─────────────────────────────────────────────────────────────

def run_maigret_scan(
    usernames: list[str] | tuple[str, ...],
    options: MaigretOptions,
    cache: MaigretCache | None = None,
) -> MaigretReport:
    """Uruchamia lokalnego `maigret` dla podanych nazw użytkowników."""
    normalized_usernames = expand_usernames(usernames)
    if not normalized_usernames:
        return MaigretReport(
            status="skipped_no_username",
            warnings=[
                "Flaga --maigret wymaga podania przynajmniej jednego username'a (-u / --username). "
                "Pominięto etap Maigret."
            ],
        )

    binary, err_msg = resolve_maigret_binary(options.binary_path)
    if binary is None:
        return MaigretReport(
            status="unavailable",
            results={
                u: MaigretUsernameResult(
                    username=u,
                    status="unavailable",
                    is_common=is_common_username(u),
                    error=err_msg,
                )
                for u in normalized_usernames
            },
            warnings=[err_msg],
        )

    version = get_maigret_version(binary)
    own_cache = cache is None
    active_cache = cache or MaigretCache(db_path=options.cache_path)
    warnings: list[str] = []
    if active_cache.in_memory_fallback:
        warnings.append("Brak dostępu do zapisu cache maigret — użyto cache w pamięci.")

    results: dict[str, MaigretUsernameResult] = {}
    aborted = False
    overall_status = "ok"

    try:
        for username in normalized_usernames:
            if options.use_cache:
                cached = active_cache.get(
                    username,
                    version,
                    options.top_sites,
                    options.cache_ttl_seconds,
                )
                if cached is not None:
                    results[username] = _result_from_dict(username, cached, from_cache=True)
                    continue

            with tempfile.TemporaryDirectory(prefix="namesur_maigret_") as tmpdir:
                tmp_path = Path(tmpdir)
                cmd = build_maigret_command(binary, username, tmp_path, options)

                try:
                    proc = subprocess.run(
                        cmd,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=options.process_timeout,
                    )
                    report_file = _find_username_report_file(tmp_path, username)
                    if report_file is None:
                        detail = f"kod wyjścia {proc.returncode}"
                        if proc.returncode != 0:
                            tail = (proc.stderr or proc.stdout or "").strip().splitlines()
                            if tail:
                                detail = tail[-1]
                        warnings.append(
                            f"maigret ({username}): brak pliku raportu JSON ({detail})."
                        )
                        results[username] = MaigretUsernameResult(
                            username=username,
                            status="error",
                            is_common=is_common_username(username),
                            error=f"Brak raportu JSON ({detail}).",
                        )
                        overall_status = "error" if overall_status == "ok" else overall_status
                        continue

                    raw_text = report_file.read_text(encoding="utf-8", errors="replace").strip()
                    payload = json.loads(raw_text) if raw_text else {}
                    parsed = parse_maigret_json(username, payload, options=options)

                    if options.save_raw:
                        target_dir = options.raw_output_dir or Path.cwd()
                        target_dir.mkdir(parents=True, exist_ok=True)
                        dest = target_dir / f"maigret_{username.replace('/', '_')}_simple.json"
                        dest.write_text(raw_text, encoding="utf-8")
                        parsed.raw_report_path = str(dest)

                    results[username] = parsed
                    active_cache.set(
                        username,
                        version,
                        options.top_sites,
                        parsed.to_dict(),
                    )

                except subprocess.TimeoutExpired:
                    msg = f"maigret ({username}): przekroczono timeout procesu ({options.process_timeout}s)."
                    warnings.append(msg)
                    results[username] = MaigretUsernameResult(
                        username=username,
                        status="timeout",
                        is_common=is_common_username(username),
                        error=msg,
                    )
                    overall_status = "timeout" if overall_status == "ok" else overall_status
                except KeyboardInterrupt:
                    aborted = True
                    overall_status = "aborted"
                    warnings.append("Przerwano etap maigret przez użytkownika (Ctrl+C).")
                    results[username] = MaigretUsernameResult(
                        username=username,
                        status="aborted",
                        is_common=is_common_username(username),
                        error="Przerwano przez użytkownika.",
                    )
                    break
                except (OSError, json.JSONDecodeError) as exc:
                    msg = f"maigret ({username}): błąd wykonania lub parsowania ({exc})."
                    warnings.append(msg)
                    results[username] = MaigretUsernameResult(
                        username=username,
                        status="error",
                        is_common=is_common_username(username),
                        error=msg,
                    )
                    overall_status = "error" if overall_status == "ok" else overall_status

        return MaigretReport(
            status=overall_status,
            binary_path=binary,
            version=version,
            results=results,
            warnings=warnings,
            aborted=aborted,
        )
    finally:
        if own_cache:
            active_cache.close()


# ─────────────────────────────────────────────────────────────
#  Ograniczony wpływ na scoring (twardy sufit 8 pkt!)
# ─────────────────────────────────────────────────────────────

def compute_maigret_points(
    maigret_res: MaigretUsernameResult,
    weights: MaigretScoringWeights = DEFAULT_MAIGRET_WEIGHTS,
) -> int:
    """Oblicza niewielki, ograniczony sufitem bonus za poszlaki z `maigret`."""
    if maigret_res.status != "ok" or maigret_res.found_count <= 0:
        return 0

    pts = 0 if maigret_res.is_common else weights.active_nick_base
    seen_types: set[str] = set()
    for clue in maigret_res.clues:
        ctype = clue.get("type", "")
        if ctype in seen_types:
            continue
        seen_types.add(ctype)
        if ctype == "zgodność_imienia":
            pts += weights.clue_first_name
        elif ctype == "zgodność_nazwiska":
            pts += weights.clue_last_name
        elif ctype in {"zgodność_miasta", "wspólny_token"}:
            pts += weights.clue_keyword
        elif ctype == "zgodność_rocznika":
            pts += weights.clue_year
        elif ctype == "link_do_innego_profilu":
            pts += weights.clue_link

    return min(weights.max_score_cap, max(0, pts))


def apply_maigret_to_assessments(
    assessments: list[CandidateAssessment],
    maigret_report: MaigretReport,
    weights: MaigretScoringWeights = DEFAULT_MAIGRET_WEIGHTS,
) -> list[CandidateAssessment]:
    """Dopisuje niewielką poszlakę z `maigret` do kandydatów `username_direct`."""
    if maigret_report.status == "skipped_no_username" or not maigret_report.results:
        return assessments

    for assessment in assessments:
        uname = assessment.source_username
        if not uname:
            continue
        mres = maigret_report.results.get(uname)
        if mres is None:
            continue

        if mres.status != "ok":
            assessment.maigret_hint = {
                "linked_username": uname,
                "status": mres.status,
                "found_count": 0,
                "matched_clues": [],
                "score_delta": 0,
            }
            assessment.reasons.append(
                f"maigret ({uname}): niedostępny lub błąd ({mres.status}) — brak wpływu na ocenę"
            )
            continue

        delta = compute_maigret_points(mres, weights=weights)
        clue_labels = list(dict.fromkeys(c.get("type", "") for c in mres.clues if c.get("type")))

        if mres.found_count == 0:
            assessment.reasons.append(
                f"maigret ({uname}): 0 znalezionych profili — nie obniża oceny e-maila"
            )
        elif clue_labels:
            assessment.reasons.append(
                f"maigret ({uname}): {mres.found_count} profili; poszlaki: {', '.join(clue_labels[:4])} "
                f"(+{delta} pkt; sufit {weights.max_score_cap})"
            )
        elif mres.is_common:
            assessment.reasons.append(
                f"maigret ({uname}): {mres.found_count} profili, ale pospolity nick — "
                "0 pkt bez korelacji tożsamości"
            )
        else:
            assessment.reasons.append(
                f"maigret ({uname}): aktywny nick ({mres.found_count} profili) — "
                f"słaba poszlaka bez korelacji tożsamości (+{delta} pkt; sufit {weights.max_score_cap})"
            )

        # Przejrzysta notatka przy rozbieżności z user-scanner
        us = assessment.user_scanner or {}
        if (
            us.get("status") == "ok"
            and mres.found_count > 0
            and int(us.get("registered_count") or 0) == 0
            and float(us.get("coverage") or 0.0) >= 0.7
        ):
            assessment.reasons.append(
                "Uwaga: rozbieżność między maigret (nick aktywny) a user-scanner (0 rejestracji na e-mail)"
            )

        # Synergia z sygnałami e-mailowymi (bez podwójnego naliczania punktów)
        email_confirmed = any(
            assessment.provider_statuses.get(p) == "hit"
            for p in ("ghunt", "leakcheck", "xposedornot", "hudsonrock", "user_scanner")
        )
        if mres.found_count > 0 and email_confirmed and clue_labels:
            assessment.reasons.append(
                "Spójność: poszlaki nicku w maigret współwystępują z potwierdzeniem e-maila"
            )

        assessment.score = max(0, min(100, assessment.score + delta))
        assessment.maigret_hint = {
            "linked_username": uname,
            "status": mres.status,
            "found_count": mres.found_count,
            "matched_clues": clue_labels,
            "score_delta": delta,
        }

    assessments.sort(key=lambda a: (-a.score, a.email))
    return assessments


def merge_maigret_into_report(report: LeaksReport, maigret_report: MaigretReport) -> None:
    """Dołącza sekcję `maigret` do wspólnego raportu JSON."""
    report.metadata["maigret"] = {
        "status": maigret_report.status,
        "version": maigret_report.version,
        "usernames_count": len(maigret_report.results),
        "aborted": maigret_report.aborted,
    }
    for warning in maigret_report.warnings:
        if warning not in report.warnings:
            report.warnings.append(warning)
    if maigret_report.aborted:
        report.aborted = True


def format_maigret_summary(maigret_report: MaigretReport, max_profiles: int = 12) -> str:
    """Zwięzła sekcja terminala dla Maigret (EN domyślnie, `--pl` PL)."""
    from namesur.i18n import tr

    lines = [
        f"=== {tr('Username Clues', 'Dodatkowe poszlaki')} (Maigret {maigret_report.version}, status: {maigret_report.status}) ==="
    ]
    for warning in maigret_report.warnings:
        lines.append(f"{tr('Note', 'Uwaga')}: {warning}")

    for uname, res in maigret_report.results.items():
        if res.status != "ok":
            lines.append(f"  - {uname}: [{res.status}] {res.error}")
            continue
        cache_tag = " [cache]" if res.from_cache else ""
        common_tag = f" [{tr('common_username', 'pospolity_username')}]" if res.is_common else ""
        lines.append(
            f"  - {uname}: {tr('found', 'znaleziono')} {res.found_count} {tr('profiles', 'profili')}{common_tag}{cache_tag}"
        )
        if res.profiles:
            sample = ", ".join(p.site_name for p in res.profiles[:max_profiles])
            more = f" (+{res.found_count - max_profiles} {tr('more in JSON', 'więcej w JSON')})" if res.found_count > max_profiles else ""
            lines.append(f"    {tr('Sites', 'Serwisy')}: {sample}{more}")
        if res.clues:
            clue_str = "; ".join(f"{c['type']}={c['detail']} ({c['site']})" for c in res.clues[:8])
            lines.append(f"    {tr('Clues', 'Poszlaki')}: {clue_str}")
        if res.discovered_pivots:
            piv_str = ", ".join(f"{p['type']}:{p['value']}" for p in res.discovered_pivots[:6])
            lines.append(f"    {tr('Suggested pivots', 'Sugerowane pivoty')}: {piv_str}")
        if res.raw_report_path:
            lines.append(f"    {tr('Raw report', 'Surowy raport')}: {res.raw_report_path}")

    return "\n".join(lines)
