# namesur — Email OSINT Generator, Ranker & Single-Email Auditor

> **Polski:** [README.md](README.md) | **Full Technical Reference (EN, human + AI agent):** [DOCS.en.md](DOCS.en.md) | **Dokumentacja techniczna (PL):** [DOCS.pl.md](DOCS.pl.md)

A **zero-dependency core** Python 3.10+ OSINT tool with two complementary modes:
- **v1 (Discovery & Ranking):** generates and ranks likely email candidates from partial clues (name, surname, nicknames, numbers, keywords, custom domains).
- **v2 (`--email`, Single-Email Dossier):** audits one known email across leaks, infostealers, registrations, Google account lookup, public identity APIs, dorking, domain context, and username pivots — **metadata only (never passwords, hashes, cookies, or raw logs)**.

## Installation

```bash
git clone <REPO_URL>
cd namesur_osint
./install.sh          # macOS/Linux (Windows PowerShell: .\install.ps1)
```
Core stays strictly stdlib (`pip install -e .`). Optional CLI tools (`user-scanner`, `maigret`, `GHUNT-Masscan` with Google Maps disabled) are installed into isolated venvs inside `.tools/venvs/` to avoid version conflicts.

## Quick Start

```bash
# Diagnostics (offline)
python3 -m namesur --doctor

# Local Web UI (127.0.0.1, no login, pure HTML/CSS/JS)
python3 -m namesur --web-gui

# Interactive terminal UI (curses)
python3 -m namesur --ui

# Mode v1: discover & rank emails (popular domains only, no API keys)
python3 -m namesur -f Jan -l Kowalski -u jkow99 --full-run --popular-only -o TESTS123/v1.json

# Mode v2: full keyless dossier for one known email
python3 -m namesur --email jan.kowalski@gmail.com -o TESTS123/v2.json

# Optional free-tier API keys (33 services)
python3 -m namesur --keys-status
python3 -m namesur --configure-keys
python3 -m namesur --email jan@company.com --need-api-free --skip-one-time-credits -o TESTS123/v2_api.json
```

## Integrations
- **GHUNT-Masscan** (Google Maps permanently disabled; supports `@gmail.com`, external portals like `icloud.com`/`wp.pl`, and Google Workspace MX domains)
- **`--leaks`** (keyless): LeakCheck Public (`SHA-256[:24]` default), XposedOrNot (`25/h`, `100/d` rolling SQLite budget), Hudson Rock Cavalier v2, HIBP Catalog
- **`--user-scanner`** (`email-only`, `--hudson`/`--leakcheck` disabled to avoid duplication)
- **`--maigret`** (soft username clues, strictly separated from hard email evidence)
- **`--identity`** (6 keyless APIs): Gravatar v3 (dot-sensitive SHA-256), `keys.openpgp.org`, Ubuntu HKP, GitLab v4, GitHub REST, Keybase 1.0
- **`--need-api-free`** (33 optional free-key APIs across GitHub/GitLab/Gravatar/StackExchange, leaks, B2B/SMTP, SERP dorking, WHOIS/DNS/infra, and Polish CEIDG/GUS REGON)
- **`--dehashed`** (paid opt-in, email-only DeHashed API v2 `POST /v2/search` via `DEHASHED_API_KEY`; passwords/hashes stripped)

See **[DOCS.en.md](DOCS.en.md)** for all CLI flags, domain presets, scan profiles, exit codes, JSON schemas, and AI-agent recipes.

## Tests & Legal Notice

```bash
python3 -m unittest discover -s tests
```
Use **only** for authorized audits, self-checks, or controlled OSINT research. Repeated runs from a single IP can trigger HTTP 429 rate limiting — use local cache, sensible limits, or a trusted VPN / single `--proxy`.
