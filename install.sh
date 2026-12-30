#!/usr/bin/env bash
set -euo pipefail

# Instalator jednokomendowy dla namesur-osint (macOS / Linux)
# - Nigdy nie używa sudo ani --break-system-packages.
# - Instaluje rdzeń do lokalnego `.venv` (zero zewnętrznych zależności).
# - Izoluje user-scanner, maigret i ghunt w osobnych venvach w `.tools/venvs/*`
#   (wykryto realne konflikty wersji httpx 0.27 vs 0.28, rich 13 vs 15, curl-cffi 0.15 vs 0.16).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${ROOT_DIR}/.venv"
TOOLS_DIR="${ROOT_DIR}/.tools"
VENVS_DIR="${TOOLS_DIR}/venvs"
GHUNT_REPO_DIR="${TOOLS_DIR}/GHUNT-Masscan"
GHUNT_REPO_URL="https://github.com/KarolCzubernat/GHUNT-Masscan.git"

DO_FULL=1
DO_DEV=0
DO_RUN_TESTS=0
DO_GHUNT=1
DO_MAIGRET=1
DO_USER_SCANNER=1
DO_PROXY_DEPS=1
DO_UPDATE=0
DO_DRY_RUN=0

print_help() {
  cat <<'EOF'
Użycie: ./install.sh [OPCJE]

Jednokomendowy instalator namesur-osint dla macOS i Linux.
Domyślnie instaluje wszystko (rdzeń + user-scanner + maigret + GHUNT-Masscan + PySocks)
w lokalnym `.venv` oraz izolowanych `.tools/venvs/*` (bez sudo).

Opcje:
  --full                Pełna instalacja (domyślna)
  --core                Tylko `.venv` i rdzeń zero-dependency (bez narzędzi zewnętrznych)
  --dev                 Dodatkowo zainstaluj pytest (`pip install -e '.[dev]'`)
  --run-tests           Po instalacji uruchom testy jednostkowe
  --skip-ghunt          Pomiń GHUNT-Masscan i ghunt
  --skip-maigret        Pomiń maigret
  --skip-user-scanner   Pomiń user-scanner
  --no-proxy-deps       Pomiń opcjonalny pakiet PySocks (SOCKS5)
  --update              Zaktualizuj pakiety oraz wykonaj `git pull` dla GHUNT-Masscan
  --dry-run             Pokaż plan instalacji bez wprowadzania zmian
  -h, --help            Wyświetl tę pomoc
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --full) DO_FULL=1 ;;
    --core)
      DO_FULL=0
      DO_GHUNT=0
      DO_MAIGRET=0
      DO_USER_SCANNER=0
      DO_PROXY_DEPS=0
      ;;
    --dev) DO_DEV=1 ;;
    --run-tests) DO_RUN_TESTS=1; DO_DEV=1 ;;
    --skip-ghunt) DO_GHUNT=0 ;;
    --skip-maigret) DO_MAIGRET=0 ;;
    --skip-user-scanner) DO_USER_SCANNER=0 ;;
    --no-proxy-deps) DO_PROXY_DEPS=0 ;;
    --update) DO_UPDATE=1 ;;
    --dry-run) DO_DRY_RUN=1 ;;
    -h|--help) print_help; exit 0 ;;
    *)
      echo "[!] Nieznana opcja: $1 (użyj --help)" >&2
      exit 2
      ;;
  esac
  shift
done

info() { printf '\033[1;34m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
err()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; }

run_cmd() {
  if [[ "$DO_DRY_RUN" -eq 1 ]]; then
    echo "    [dry-run] $*"
  else
    "$@"
  fi
}

find_python() {
  local candidates=(
    "python3.12"
    "python3.11"
    "python3.13"
    "python3.10"
    "/opt/homebrew/bin/python3.12"
    "/opt/homebrew/bin/python3.11"
    "/opt/homebrew/bin/python3.13"
    "/opt/homebrew/bin/python3.10"
    "/usr/local/bin/python3.12"
    "/usr/local/bin/python3.11"
    "python3"
    "/opt/homebrew/bin/python3"
    "/usr/local/bin/python3"
  )
  for bin in "${candidates[@]}"; do
    if command -v "$bin" >/dev/null 2>&1; then
      if "$bin" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1; then
        command -v "$bin"
        return 0
      fi
    fi
  done
  return 1
}

PYTHON_BIN="$(find_python || true)"
if [[ -z "$PYTHON_BIN" ]]; then
  err "Wymagany jest Python 3.10 lub nowszy. / Python 3.10+ is required."
  err "  macOS:         brew install python@3.12"
  err "  Ubuntu/Debian: sudo apt install python3 python3-venv"
  exit 1
fi
PY_VERSION="$("$PYTHON_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')"
PY_MINOR="$("$PYTHON_BIN" -c 'import sys; print(sys.version_info.minor)')"
info "Wykryto Python: ${PY_VERSION} (${PYTHON_BIN})"
if [[ "$PY_MINOR" -ge 14 ]]; then
  warn "Uwaga: Python 3.${PY_MINOR} jest bardzo nowy — zewnętrzne narzędzia (ghunt/maigret/user-scanner) mogą wymagać kompilatora C."
  warn "Jeśli któreś nie zainstaluje się poprawnie, zainstaluj Python 3.12 (np. brew install python@3.12) i uruchom ./install.sh ponownie."
fi

if ! "$PYTHON_BIN" -c 'import venv' >/dev/null 2>&1; then
  err "Brak modułu Python 'venv'. Na Ubuntu/Debian zainstaluj: sudo apt install python3-venv"
  exit 1
fi

if [[ "$DO_GHUNT" -eq 1 ]] && ! command -v git >/dev/null 2>&1; then
  err "Brak polecenia 'git' (wymagane do sklonowania GHUNT-Masscan). Użyj --skip-ghunt lub zainstaluj git."
  exit 1
fi

if [[ "$DO_DRY_RUN" -eq 1 ]]; then
  info "=== Tryb DRY-RUN (żadne pliki nie zostaną zmienione) ==="
  echo "  Rdzeń (.venv): ${VENV_DIR}"
  echo "  user-scanner (.tools/venvs/user-scanner): $([[ "$DO_USER_SCANNER" -eq 1 ]] && echo 'TAK' || echo 'POMINIĘTO')"
  echo "  maigret (.tools/venvs/maigret): $([[ "$DO_MAIGRET" -eq 1 ]] && echo 'TAK' || echo 'POMINIĘTO')"
  echo "  GHUNT-Masscan (.tools/GHUNT-Masscan + .tools/venvs/ghunt-masscan): $([[ "$DO_GHUNT" -eq 1 ]] && echo 'TAK' || echo 'POMINIĘTO')"
  echo "  PySocks (SOCKS5 w .venv): $([[ "$DO_PROXY_DEPS" -eq 1 ]] && echo 'TAK' || echo 'POMINIĘTO')"
  echo "  dev (pytest w .venv): $([[ "$DO_DEV" -eq 1 ]] && echo 'TAK' || echo 'POMINIĘTO')"
  echo "  update: $([[ "$DO_UPDATE" -eq 1 ]] && echo 'TAK' || echo 'NIE')"
fi

# 1. Główne środowisko .venv dla rdzenia zero-dependency
info "Konfigurowanie głównego środowiska: ${VENV_DIR}"
if [[ ! -d "$VENV_DIR" ]]; then
  run_cmd "$PYTHON_BIN" -m venv "$VENV_DIR"
fi
VENV_PY="${VENV_DIR}/bin/python"
VENV_PIP="${VENV_DIR}/bin/pip"

run_cmd "$VENV_PY" -m pip install --upgrade pip setuptools wheel

EXTRAS=""
if [[ "$DO_PROXY_DEPS" -eq 1 && "$DO_DEV" -eq 1 ]]; then
  EXTRAS="[proxy,dev]"
elif [[ "$DO_PROXY_DEPS" -eq 1 ]]; then
  EXTRAS="[proxy]"
elif [[ "$DO_DEV" -eq 1 ]]; then
  EXTRAS="[dev]"
fi

if [[ "$DO_UPDATE" -eq 1 ]]; then
  run_cmd "$VENV_PIP" install --upgrade -e "${ROOT_DIR}${EXTRAS}"
else
  run_cmd "$VENV_PIP" install -e "${ROOT_DIR}${EXTRAS}"
fi
run_cmd "$VENV_PIP" check

FAILED_TOOLS=()

install_isolated_tool() {
  local tool_name="$1"
  local pkg_name="$2"
  local tool_venv="${VENVS_DIR}/${tool_name}"
  info "Instalacja izolowanego narzędzia '${tool_name}' -> ${tool_venv}"
  run_cmd mkdir -p "$VENVS_DIR"
  if [[ ! -d "$tool_venv" ]]; then
    if ! run_cmd "$PYTHON_BIN" -m venv "$tool_venv"; then
      warn "Nie udało się utworzyć venv dla '${tool_name}' — pomijam i kontynuuję."
      FAILED_TOOLS+=("$tool_name")
      return 0
    fi
  fi
  run_cmd "${tool_venv}/bin/python" -m pip install --upgrade pip >/dev/null 2>&1 || true
  if [[ "$DO_UPDATE" -eq 1 ]]; then
    if ! run_cmd "${tool_venv}/bin/pip" install --upgrade "$pkg_name"; then
      warn "Nie udało się zaktualizować '${tool_name}' — pomijam i kontynuuję pozostałe narzędzia."
      FAILED_TOOLS+=("$tool_name")
      return 0
    fi
  else
    if ! run_cmd "${tool_venv}/bin/pip" install "$pkg_name"; then
      warn "Nie udało się zainstalować '${tool_name}' — pomijam i kontynuuję pozostałe narzędzia."
      FAILED_TOOLS+=("$tool_name")
      return 0
    fi
  fi
  if [[ "$DO_DRY_RUN" -eq 0 ]]; then
    if ! "${tool_venv}/bin/pip" check; then
      warn "Ostrzeżenie 'pip check' dla '${tool_name}' (upstream metadata) — narzędzie może nadal działać."
    fi
  else
    run_cmd "${tool_venv}/bin/pip" check
  fi
  ok "Gotowe: ${tool_name}"
}

# 2. Izolowane narzędzia CLI (unikamy konfliktów httpx/rich/curl-cffi)
if [[ "$DO_USER_SCANNER" -eq 1 ]]; then
  install_isolated_tool "user-scanner" "user-scanner"
fi

if [[ "$DO_MAIGRET" -eq 1 ]]; then
  install_isolated_tool "maigret" "maigret"
fi

# 3. GHUNT-Masscan (klonowanie + izolowane venv + wyłączenie Google Maps)
if [[ "$DO_GHUNT" -eq 1 ]]; then
  info "Konfigurowanie GHUNT-Masscan -> ${GHUNT_REPO_DIR}"
  run_cmd mkdir -p "$TOOLS_DIR"
  GHUNT_CLONE_OK=1
  if [[ -d "${GHUNT_REPO_DIR}/.git" ]]; then
    if [[ "$DO_UPDATE" -eq 1 ]]; then
      run_cmd git -C "$GHUNT_REPO_DIR" pull --ff-only || {
        warn "Nie udało się wykonać 'git pull' dla GHUNT-Masscan — zachowuję lokalną kopię."
      }
    else
      info "Repozytorium GHUNT-Masscan już istnieje — zachowuję lokalny stan."
    fi
  else
    if ! run_cmd git clone "$GHUNT_REPO_URL" "$GHUNT_REPO_DIR"; then
      warn "Nie udało się sklonować GHUNT-Masscan — pomijam i kontynuuję."
      FAILED_TOOLS+=("GHUNT-Masscan")
      GHUNT_CLONE_OK=0
    fi
  fi
  if [[ "$GHUNT_CLONE_OK" -eq 1 ]]; then
    install_isolated_tool "ghunt-masscan" "ghunt"
    info "Stosowanie idempotentnego wyłączenia modułu Google Maps w GHUNT-Masscan..."
    run_cmd "$PYTHON_BIN" "${ROOT_DIR}/scripts/patch_ghunt_masscan.py" "$GHUNT_REPO_DIR" || {
      warn "Ostrzeżenie podczas patchowania Google Maps w GHUNT-Masscan."
    }
  fi
fi

# 4. Opcjonalne testy
if [[ "$DO_RUN_TESTS" -eq 1 ]]; then
  info "Uruchamianie testów jednostkowych..."
  run_cmd "$VENV_PY" -m unittest discover -s "${ROOT_DIR}/tests"
fi

# 5. Diagnostyka --doctor i podsumowanie
echo ""
if [[ "$DO_DRY_RUN" -eq 1 ]]; then
  ok "Zakończono symulację (--dry-run). Aby zainstalować naprawdę, uruchom: ./install.sh"
  exit 0
fi

"${VENV_DIR}/bin/namesur" --doctor || true

echo ""
if [[ "${#FAILED_TOOLS[@]}" -gt 0 ]]; then
  warn "Rdzeń namesur działa, ale następujące opcjonalne narzędzia nie zainstalowały się: ${FAILED_TOOLS[*]}"
  warn "Sprawdź powyższe błędy lub zainstaluj Python 3.12 (np. brew install python@3.12) i uruchom ponownie: ./install.sh"
else
  ok "Instalacja zakończona! / Installation complete!"
fi
echo ""
echo "  1) Interfejs webowy (najprostszy):   .venv/bin/namesur --web-gui"
echo "  2) Interfejs terminalowy (TUI):      .venv/bin/namesur --ui"
echo "  3) Sprawdź jeden e-mail (v2):        .venv/bin/namesur --email alice@example.com"
echo "  4) Bezpieczny test bez sieci:        .venv/bin/namesur -f Jan -l Kowalski --preset privacy --dry-run"
echo "  (Opcjonalnie aktywuj venv:           source .venv/bin/activate)"
if [[ "$DO_GHUNT" -eq 1 ]]; then
  echo "  Jedyny krok ręczny dla GHunt:        .tools/venvs/ghunt-masscan/bin/ghunt login"
fi
