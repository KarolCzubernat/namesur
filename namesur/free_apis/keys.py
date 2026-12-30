"""Bezpieczne zarządzanie kluczami API (`.env`, env, `~/.config/...`, opcjonalny keyring)."""

from __future__ import annotations

import getpass
import os
import sys
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from namesur.free_apis.registry import API_REGISTRY, API_SERVICES, CATEGORY_LABELS, ApiServiceSpec

DEFAULT_USER_KEYS_FILE: Path = (
    Path(os.environ["APPDATA"]) / "namesur_osint" / "api_keys.env"
    if os.name == "nt" and os.environ.get("APPDATA")
    else Path.home() / ".config" / "namesur_osint" / "api_keys.env"
)


def _project_env_path() -> Path:
    return Path(__file__).resolve().parent.parent.parent / ".env"


def mask_secret(value: str) -> str:
    """Maskuje wartość sekretu (nigdy nie zwraca pełnego klucza)."""
    cleaned = value.strip()
    if not cleaned:
        return ""
    if len(cleaned) <= 8:
        return "*" * len(cleaned)
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def parse_env_file(path: Path) -> dict[str, str]:
    """Czysto-stdlibowy parser plików `.env` (komentarze, cudzysłowy, `export `)."""
    if not path.is_file():
        return {}
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
            val = val[1:-1]
        if key:
            values[key] = val
    return values


def _chmod_0600(path: Path) -> None:
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def update_env_file(path: Path, updates: dict[str, str | None]) -> None:
    """Aktualizuje wartości w pliku `.env`, zachowując komentarze i ustawiając `0600`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    existing_lines: list[str] = (
        path.read_text(encoding="utf-8", errors="replace").splitlines()
        if path.is_file()
        else ["# Klucze API dla namesur --need-api-free (NIE COMMITOWAĆ!)", ""]
    )
    remaining = dict(updates)
    new_lines: list[str] = []

    for line in existing_lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            raw_key = stripped.removeprefix("export ").split("=", 1)[0].strip()
            if raw_key in remaining:
                new_val = remaining.pop(raw_key)
                if new_val is not None and new_val != "":
                    safe_val = f'"{new_val}"' if (" " in new_val or "#" in new_val) else new_val
                    new_lines.append(f"{raw_key}={safe_val}")
                continue
        new_lines.append(line)

    for key, new_val in remaining.items():
        if new_val is not None and new_val != "":
            safe_val = f'"{new_val}"' if (" " in new_val or "#" in new_val) else new_val
            new_lines.append(f"{key}={safe_val}")

    path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    _chmod_0600(path)


def _try_keyring_get(env_var: str) -> str | None:
    try:
        import keyring  # type: ignore[import-not-found]

        val = keyring.get_password("namesur_osint", env_var)
        return val.strip() if val else None
    except Exception:
        return None


@dataclass
class KeyStore:
    """Przechowuje wczytane klucze API wraz ze źródłem pochodzenia."""

    values: dict[str, str] = field(default_factory=dict)
    sources: dict[str, str] = field(default_factory=dict)

    def get(self, env_var: str) -> str | None:
        val = self.values.get(env_var)
        return val if val else None

    def get_source(self, env_var: str) -> str:
        return self.sources.get(env_var, "-")

    def has_service(self, spec: ApiServiceSpec) -> bool:
        return all(bool(self.values.get(v)) for v in spec.env_vars)

    def configured_services(self) -> list[ApiServiceSpec]:
        return [spec for spec in API_SERVICES if self.has_service(spec)]

    def missing_services(self) -> list[ApiServiceSpec]:
        return [spec for spec in API_SERVICES if not self.has_service(spec)]

    def redact_text(self, text: str) -> str:
        """Usuwa ewentualne przypadkowe wystąpienia sekretów z tekstu/logu."""
        redacted = text
        for val in self.values.values():
            if val and len(val) >= 6 and val in redacted:
                redacted = redacted.replace(val, "[REDACTED]")
        return redacted


def load_api_keys(
    keys_file: Path | str | None = None,
    *,
    env: dict[str, str] | None = None,
    project_env: Path | None = None,
    user_env: Path | None = None,
    use_keyring: bool = False,
) -> KeyStore:
    """Wczytuje klucze z priorytetem: `--keys-file` > `env` > `.env` > `~/.config/...`."""
    store = KeyStore()
    active_env = os.environ if env is None else env
    p_env = project_env if project_env is not None else _project_env_path()
    u_env = user_env if user_env is not None else DEFAULT_USER_KEYS_FILE

    all_vars = {var for spec in API_SERVICES for var in spec.env_vars}

    # Najniższy priorytet -> najwyższy (nadpisywanie tylko jeśli jeszcze nie ustawione)
    layers: list[tuple[str, dict[str, str]]] = []
    if keys_file:
        kf = Path(keys_file).expanduser()
        layers.append((f"keys-file:{kf}", parse_env_file(kf)))
    layers.append(("env", {k: v for k, v in active_env.items() if k in all_vars and v}))
    layers.append((".env", parse_env_file(p_env)))
    layers.append(("user-config", parse_env_file(u_env)))

    for source_label, mapping in layers:
        for var in all_vars:
            if var in store.values:
                continue
            raw = mapping.get(var, "").strip()
            if raw:
                store.values[var] = raw
                store.sources[var] = source_label

    if use_keyring:
        for var in all_vars:
            if var in store.values:
                continue
            kr_val = _try_keyring_get(var)
            if kr_val:
                store.values[var] = kr_val
                store.sources[var] = "keyring"

    return store


def format_keys_status(store: KeyStore) -> str:
    """Formatuje czytelną tabelę statusu wszystkich 33 usług (EN domyślnie, `--pl` PL)."""
    from namesur.i18n import tr

    configured_count = len(store.configured_services())
    lines = [
        f"=== {tr('API Keys Status (--need-api-free)', 'Status kluczy API (--need-api-free)')}: {configured_count}/{len(API_SERVICES)} {tr('configured', 'skonfigurowanych')} ===",
        f"{'ID':<17} {tr('Cat', 'Kat'):<3} {tr('State', 'Stan'):<14} {tr('Source', 'Źródło'):<12} {tr('Quota type', 'Typ limitu'):<17} {tr('Env var / Signup', 'Zmienna / Rejestracja')}",
        "-" * 105,
    ]
    missing_lbl = tr("MISSING", "BRAK")
    for spec in API_SERVICES:
        ok = store.has_service(spec)
        if ok:
            masked = mask_secret(store.values[spec.env_vars[0]])
            state = f"OK ({masked})" if len(masked) <= 10 else "OK"
            src = store.get_source(spec.env_vars[0])[:12]
        else:
            state = missing_lbl
            src = "-"
        env_info = "+".join(spec.env_vars)
        lines.append(
            f"{spec.id:<17} {spec.category:<3} {state:<14} {src:<12} {spec.quota_type:<17} {env_info} -> {spec.signup_url}"
        )
    # Płatny opt-in: DeHashed API v2 (`--dehashed`, osobno od 33 darmowych usług!)
    from namesur.dehashed_adapter import DEHASHED_ENV_VAR, DEHASHED_SIGNUP_URL, load_dehashed_key

    dh_val, dh_src = load_dehashed_key()
    if dh_val:
        dh_masked = mask_secret(dh_val)
        dh_state = f"OK ({dh_masked})" if len(dh_masked) <= 10 else "OK"
    else:
        dh_state = missing_lbl
    lines.append("-" * 105)
    lines.append(
        f"{'dehashed':<17} {'OPT':<3} {dh_state:<14} {dh_src[:12]:<12} {'paid_opt_in':<17} {DEHASHED_ENV_VAR} -> {DEHASHED_SIGNUP_URL}"
    )
    lines.append(
        "\n" + tr(
            "To add or remove keys interactively: namesur --configure-keys",
            "Aby dodać lub usunąć klucze interaktywnie: namesur --configure-keys",
        )
    )
    return "\n".join(lines)


def _prompt_and_save_service(spec: ApiServiceSpec, target_path: Path, store: KeyStore) -> None:
    print(f"\n── {spec.name} ({spec.id}) ──")
    print(f"Opis:        {spec.summary}")
    print(f"Typ limitu:  {spec.quota_type} ({spec.quota_label})")
    if spec.tos_note:
        print(f"Uwagi/ToS:   {spec.tos_note}")
    print(f"Rejestracja: {spec.signup_url}")

    open_br = input("Otworzyć stronę rejestracji w przeglądarce? [t/N]: ").strip().lower()
    if open_br in {"t", "tak", "y", "yes"}:
        try:
            webbrowser.open(spec.signup_url)
        except Exception:
            pass

    updates: dict[str, str | None] = {}
    for var in spec.env_vars:
        current = store.get(var)
        hint = f" (obecny: {mask_secret(current)})" if current else ""
        val = getpass.getpass(
            f"Podaj {var}{hint} [Enter=pomiń, '-'=usuń]: "
        ).strip()
        if not val:
            continue
        if val == "-":
            updates[var] = None
            store.values.pop(var, None)
            store.sources.pop(var, None)
        else:
            updates[var] = val
            store.values[var] = val
            store.sources[var] = f"file:{target_path.name}"

    if updates:
        update_env_file(target_path, updates)
        print(f"[+] Zapisano zmiany w {target_path} (uprawnienia 0600).")


def run_configure_keys_wizard(target_file: Path | str | None = None) -> int:
    """Interaktywny kreator dodawania/edycji/usuwania kluczy API (grupowany)."""
    if not sys.stdin.isatty():
        print("Błąd: kreator --configure-keys wymaga interaktywnego terminala (TTY).", file=sys.stderr)
        return 2

    target_path = Path(target_file).expanduser() if target_file else DEFAULT_USER_KEYS_FILE
    if not target_file:
        print("Gdzie zapisywać klucze API?")
        print(f"  [1] Plik użytkownika: {DEFAULT_USER_KEYS_FILE} (domyślnie, poza repo)")
        print(f"  [2] Lokalny .env w projekcie: {_project_env_path()}")
        choice = input("Wybór [1/2]: ").strip()
        if choice == "2":
            target_path = _project_env_path()

    store = load_api_keys(keys_file=target_file)

    while True:
        print("\n=== namesur --configure-keys ===")
        print(f"Skonfigurowane: {len(store.configured_services())}/{len(API_SERVICES)} | Plik: {target_path}")
        print("  [0] Szybki start: Top 5 (GitHub, Gravatar, StackExchange, Hunter, Tavily)")
        for cat_key in ("A", "B", "C", "D", "E"):
            print(f"  [{cat_key}] {CATEGORY_LABELS[cat_key]}")
        print("  [X] DeHashed API v2 (płatny, --dehashed, tylko e-mail)")
        print("  [S] Pokaż status kluczy")
        print("  [Q] Zakończ")

        sel = input("Wybierz kategorię, numer lub ID usługi: ").strip()
        sel_upper = sel.upper()
        if sel_upper in {"Q", "QUIT", "EXIT", ""}:
            return 0
        if sel_upper == "X" or sel.lower() == "dehashed":
            from namesur.dehashed_adapter import DEHASHED_ENV_VAR, DEHASHED_SIGNUP_URL, load_dehashed_key

            cur_val, _ = load_dehashed_key(keys_file=target_file)
            print(f"\n── DeHashed API v2 (dehashed — płatny, --dehashed) ──")
            print(f"Rejestracja: {DEHASHED_SIGNUP_URL}")
            print("Uwaga: wyszukiwanie wyłącznie po adresie e-mail; hasła i hashe są usuwane w parserze.")
            hint = f" (obecny: {mask_secret(cur_val)})" if cur_val else ""
            val = getpass.getpass(f"Podaj {DEHASHED_ENV_VAR}{hint} [Enter=pomiń, '-'=usuń]: ").strip()
            if val == "-":
                update_env_file(target_path, {DEHASHED_ENV_VAR: None})
                print(f"[+] Usunięto {DEHASHED_ENV_VAR} z {target_path}.")
            elif val:
                update_env_file(target_path, {DEHASHED_ENV_VAR: val})
                print(f"[+] Zapisano {DEHASHED_ENV_VAR} w {target_path} (uprawnienia 0600).")
            continue
        if sel_upper == "S":
            print(format_keys_status(store))
            continue
        if sel == "0":
            for spec in API_SERVICES:
                if spec.quick_start_top5:
                    _prompt_and_save_service(spec, target_path, store)
            continue
        if sel_upper in CATEGORY_LABELS:
            cat_specs = [s for s in API_SERVICES if s.category == sel_upper]
            for idx, s in enumerate(cat_specs, 1):
                mark = "OK" if store.has_service(s) else "BRAK"
                print(f"  {idx:2d}. [{mark:4s}] {s.id:<17} — {s.name} ({s.quota_type})")
            pick = input("Wybierz numer usługi (Enter = wszystkie, Q = wstecz): ").strip()
            if pick.upper() == "Q":
                continue
            if not pick:
                for s in cat_specs:
                    _prompt_and_save_service(s, target_path, store)
            elif pick.isdigit() and 1 <= int(pick) <= len(cat_specs):
                _prompt_and_save_service(cat_specs[int(pick) - 1], target_path, store)
            continue

        spec = API_REGISTRY.get(sel.lower())
        if spec:
            _prompt_and_save_service(spec, target_path, store)
        else:
            print("Nie rozpoznano wyboru.")


def verify_configured_keys(
    store: KeyStore,
    proxy_url: str | None = None,
    timeout: float = 10.0,
) -> list[dict[str, str]]:
    """Lekki test poprawności skonfigurowanych kluczy (wyłącznie darmowe endpointy)."""
    from namesur.free_apis.http_client import FreeApiHttpClient
    from namesur.proxy import build_urllib_opener

    http = FreeApiHttpClient(
        timeout=timeout,
        opener=build_urllib_opener(proxy_url),
        secret_redactor=store.redact_text,
    )
    results: list[dict[str, str]] = []

    checks: dict[str, tuple[str, str, dict[str, str]]] = {}
    if store.get("GITHUB_TOKEN"):
        checks["github"] = (
            "GET",
            "https://api.github.com/user",
            {"Authorization": f"Bearer {store.get('GITHUB_TOKEN')}", "Accept": "application/vnd.github+json"},
        )
    if store.get("GITLAB_TOKEN"):
        checks["gitlab"] = (
            "GET",
            "https://gitlab.com/api/v4/user",
            {"PRIVATE-TOKEN": str(store.get("GITLAB_TOKEN"))},
        )
    if store.get("HUNTER_API_KEY"):
        checks["hunter"] = (
            "GET",
            f"https://api.hunter.io/v2/account?api_key={store.get('HUNTER_API_KEY')}",
            {},
        )
    if store.get("TOMBA_API_KEY") and store.get("TOMBA_API_SECRET"):
        checks["tomba"] = (
            "GET",
            "https://api.tomba.io/v1/me",
            {"X-Tomba-Key": str(store.get("TOMBA_API_KEY")), "X-Tomba-Secret": str(store.get("TOMBA_API_SECRET"))},
        )
    if store.get("ZEROBOUNCE_API_KEY"):
        checks["zerobounce"] = (
            "GET",
            f"https://api.zerobounce.net/v2/getcredits?api_key={store.get('ZEROBOUNCE_API_KEY')}",
            {},
        )
    if store.get("BOUNCER_API_KEY"):
        checks["bouncer"] = (
            "GET",
            "https://api.usebouncer.com/v1.1/credits",
            {"x-api-key": str(store.get("BOUNCER_API_KEY"))},
        )
    if store.get("SERPAPI_API_KEY"):
        checks["serpapi"] = (
            "GET",
            f"https://serpapi.com/account.json?api_key={store.get('SERPAPI_API_KEY')}",
            {},
        )
    if store.get("SECURITYTRAILS_API_KEY"):
        checks["securitytrails"] = (
            "GET",
            "https://api.securitytrails.com/v1/ping",
            {"APIKEY": str(store.get("SECURITYTRAILS_API_KEY"))},
        )
    if store.get("SHODAN_API_KEY"):
        checks["shodan"] = (
            "GET",
            f"https://api.shodan.io/api-info?key={store.get('SHODAN_API_KEY')}",
            {},
        )
    if store.get("URLSCAN_API_KEY"):
        checks["urlscan"] = (
            "GET",
            "https://urlscan.io/user/quotas/",
            {"API-Key": str(store.get("URLSCAN_API_KEY"))},
        )

    for spec in store.configured_services():
        if spec.id not in checks:
            results.append(
                {
                    "id": spec.id,
                    "status": "brak_bezpłatnego_endpointu_testowego",
                    "detail": spec.verify_note or "brak endpointu status/account",
                }
            )
            continue
        method, url, headers = checks[spec.id]
        resp = http.request(spec.id, method, url, headers=headers, min_interval=0.2)
        if resp.status_code == 200:
            results.append({"id": spec.id, "status": "OK", "detail": "klucz zaakceptowany (HTTP 200)"})
        elif resp.status_code in (401, 403):
            results.append({"id": spec.id, "status": "AUTH_ERROR", "detail": f"HTTP {resp.status_code}"})
        else:
            results.append({"id": spec.id, "status": "ERROR", "detail": resp.error or f"HTTP {resp.status_code}"})

    return results
