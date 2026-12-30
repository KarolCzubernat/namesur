# namesur — Technical Reference (EN, for humans & AI agents)

> **Version:** `1.0.0` | **Python:** `3.10+` (core: 100% stdlib, `dependencies = []`) | **PL:** [DOCS.pl.md](DOCS.pl.md) | **Overview:** [README.en.md](README.en.md)

Complete, deterministic CLI contract, domain presets, scan profiles, exit codes, JSON schemas, and safety rules — designed to be read by humans and parsed directly by local AI agents.

## 1. Mode Selection (Decision Matrix)

| Goal | Mode | Command |
|---|---|---|
| Email unknown (you have name / surname / nickname / keywords) | **v1 (generator + ranker)** | `python3 -m namesur -f Jan -l Kowalski -u nick99 --full-run --popular-only -o report.json` |
| Email known (exposure / registrations / identity dossier) | **v2 (single-email audit)** | `python3 -m namesur --email jan@domain.com -o dossier.json` |
| Estimate calls & budgets with zero leak/profile requests | **Dry-run** | append `--dry-run` to v1 or v2 |
| Offline dependency diagnostics | **Doctor** | `python3 -m namesur --doctor` |
| Local Web UI without login (`127.0.0.1`) | **Web UI** | `python3 -m namesur --web-gui` |
| Interactive terminal UI (`curses`) | **TUI** | `python3 -m namesur --ui` |
| Manage 33 optional free API keys | **Keys** | `python3 -m namesur --keys-status` / `--configure-keys` / `--verify-keys` |

**Mutual exclusion:** never combine `--email` (v2) with `-f/--first` or `-l/--last` (v1) — CLI exits with code `2`.

## 2. Exit Codes

| Code | Meaning |
|---:|---|
| `0` | Success |
| `1` | File write error or `GHUNT-Masscan` integration error |
| `2` | Invalid arguments/proxy, v1+v2 mixing, or `--need-api-free --non-interactive` with `0` configured keys |
| `127` | Missing `ghunt` / `ghunt-masscan.py` binary (when running `--check-ghunt` alone) |
| `130` | Interrupted by user (`Ctrl+C`) |

## 3. Hard Safety & Data Rules

- **Metadata only (no passwords):** cleartext passwords, password hashes, cookies, session tokens, and raw infostealer logs are recursively stripped before storage or output.
- **No secret leakage:** API keys loaded from `.env` / `~/.config/namesur_osint/api_keys.env` (`chmod 0600`) are always masked in `--keys-status` and redacted from errors/reports.
- **Never confuse errors with "clean":** every provider emits an explicit status (`hit`, `not_found`, `error`, `rate_limited`, `skipped_quota`, `missing_key`, `plan_restricted`, `skipped_public_domain`, `skipped_one_time`, `disabled`).
- **Rate limiting:** first run from an IP performs best. Repeated runs trigger HTTP 429 (`XposedOrNot`, `Hudson Rock`, `GitLab`). Use cache, reasonable limits, or change IP (VPN / single `--proxy`).
- **Provider-specific rules:**
  - `gmail.com`: dots and `+tag` ignored canonically, **except Gravatar** (SHA-256 is dot-sensitive!).
  - `proton.me`, `protonmail.com`, `protonmail.ch`, `pm.me`: `.`, `-`, `_`, `+tag` ignored (except Gravatar).
  - `tuta.*` and `microsoft` (`outlook.com`, `hotmail.com`, `live.com`, …): dots are significant (`microsoft` strips `+tag` only).
  - Public domains (`ALL_PUBLIC_EMAIL_DOMAINS`): domain-level queries (`Hudson Rock domain`, `Keybase domain`, `Ransomware.live`, `WHOIS`, `SecurityTrails`, `Shodan`, `VT`, `URLScan`, `Hunter`/`Snov`/`Tomba`/`Apollo`/`Lusha`/`RocketReach`) are **automatically skipped**.

## 4. Complete CLI Flags Reference (76 options / 89 aliases)

### 4.1 Input & Generator (v1)
| Flag | Type / Choices | Default | Description |
|---|---|---|---|
| `-f`, `--first` | `str+` | `[]` | First names / diminutives / nicknames |
| `-l`, `--last` | `str+` | `[]` | Surnames (supports hyphenated compounds) |
| `-k`, `--keywords` | `str+` | `[]` | Keywords (city, company, hobby; in v2: optional PL NIP/REGON for CEIDG/GUS) |
| `-n`, `--numbers` | `str+` | `[]` | Numbers / years (e.g. `05 94 2005`) |
| `-u`, `--username` | `str+` (repeatable) | `[]` | Direct `<nick>@<domain>` (`pattern_type=username_direct`) |
| `-d`, `--domains` | `str+` | `[]` | Custom / corporate domains |
| `-p`, `--preset` | `str` (comma-sep) | `pl` (if no `-d`) | Domain preset (section 5) |
| `--popular-only` | flag | `False` | Keep only 16 mainstream domains + custom corporate domains from `-d` |
| `--scan-profile` | `low\|medium\|high\|max` | `medium` | Budget & cap profile (section 6) |
| `--dry-run` | flag | `False` | Print plan & budget estimate (zero leak/profile network calls) |
| `--proxy` | `URL` | `None` | Single proxy `http://`, `https://`, `socks5://`, `socks5h://` (no rotation) |
| `--depth` | `basic\|standard\|deep` | `standard` | Permutation depth |
| `--no-expand-years` | flag | `False` | Disable `05 -> 2005`, `94 -> 1994` expansion |
| `--no-provider-rules` | flag | `False` | Disable provider rules (Gmail dot dedup, length bounds, etc.) |
| `--limit` | `int` | `5000` | Max output addresses (`0` = unlimited) |
| `--format` | `txt\|csv\|json\|html` | `txt` (`json` in v2 / `--full-run`) | Output format |
| `--no-html` | flag | `False` | Disable automatic single-file HTML report saving to `reports/` |
| `--html-dir` | `dir` | `reports` | Directory for auto-saved HTML reports |

### 4.2 Output, UI & Modes
| Flag | Type / Choices | Default | Description |
|---|---|---|---|
| `-o`, `--output` | `path` | `stdout` | Output file path |
| `--doctor` | flag | `False` | Offline local environment diagnostics |
| `--web-gui` | flag | `False` | Local Web UI on `127.0.0.1` (no login) |
| `--web-port` | `int` | `8765` | Preferred Web UI port (auto-increments if busy) |
| `--no-open-browser` | flag | `False` | Skip auto-opening browser for `--web-gui` |
| `--full-run` | flag | `False` | v1 preset: enables GHunt, `--leaks`, `--identity`, `--user-scanner` (`limit=25`, `cross-scan`), `--maigret` (`top-sites=300`), `depth=deep`, `preset=all`, `limit=50`, `format=json` (explicit flags win) |
| `--ui`, `--tui` | flag | `False` | Interactive `curses` TUI |
| `-i`, `--interactive` | flag | `False` | Polish text wizard (mode v1 / v2) |
| `-q`, `--quiet` | flag | `False` | Suppress summary logs on `stderr` |
| `--pl` | flag | `False` | Switch terminal output and summaries to Polish (**default language is English**) |
| `-h`, `--help` | flag | — | CLI help |
| `--version` | flag | — | Version (`1.0.0`) |

### 4.3 GHUNT-Masscan (Google Maps permanently disabled)
| Flag | Type / Choices | Default | Description |
|---|---|---|---|
| `--check-ghunt`, `--verify` | flag | `False` | Run GHUNT-Masscan (in v2 forces run even on non-Google domains) |
| `--ghunt-scope` | `all\|google` | `all` | `all` also checks iCloud/WP/Onet/Interia/o2/Tlen (Google accounts on external emails) |
| `--ghunt-delay` | `float` | `2.0` | Delay between requests (seconds) |
| `--ghunt-timeout` | `int` | `60` | Per-email timeout (seconds) |
| `--ghunt-only-existing` | flag | `False` | Output only `EXISTS` Google accounts |

### 4.4 Keyless Leaks (`--leaks`)
| Flag | Type | Default | Description |
|---|---|---|---|
| `--leaks` | flag | `False` | LeakCheck Public, XposedOrNot, Hudson Rock v2, HIBP catalog |
| `--leaks-providers` | `str` (comma-sep) | `leakcheck,xposedornot,hudsonrock,hibp_catalog` | Enabled leak sources |
| `--leaks-no-hash` | flag | `False` | Disable default `SHA-256[:24]` hashing for LeakCheck |
| `--leaks-deep-limit` | `int` | `20` | Max candidates for `XposedOrNot /v1/breach-analytics` |
| `--leaks-timeout` | `float` | `15.0` | HTTP request timeout (seconds) |
| `--no-cache` | flag | `False` | Bypass SQLite cache reads (XON budget still tracked) |

### 4.5 `user-scanner` (`email-only`, `--hudson`/`--leakcheck` disabled)
| Flag | Type | Default | Description |
|---|---|---|---|
| `--user-scanner` | flag | `False` | Verify registrations for top emails |
| `--user-scanner-path` | `path` | auto | Custom binary path |
| `--user-scanner-limit` | `int` | `15` | Max emails scanned |
| `--user-scanner-categories` | `str` (comma-sep) | `""` | Filter categories (e.g. `dev,social`) |
| `--user-scanner-modules` | `str` (comma-sep) | `""` | Specific modules (e.g. `github,gitlab`) |
| `--user-scanner-delay` | `float` | `0.5` | Delay between requests (`-d`) |
| `--user-scanner-concurrency` | `int` (`1..500`) | `6` | Concurrency (`-C`) |
| `--user-scanner-timeout` | `int` | `15` | Per-request timeout (`-t`) |
| `--user-scanner-cross-scan` | flag | `False` | Enables `--cross-scan --cross-links verified --cross-depth 1` |

*AI agent tip:* running `user-scanner` with `limit=25` + `cross-scan` can exceed the `300s` subprocess timeout. For reliable JSON output in v1, pass `--user-scanner-limit 8` (v2 scans 1 address in ~1 min).

### 4.6 `maigret` (soft username clues)
| Flag | Type | Default | Description |
|---|---|---|---|
| `--maigret` | flag | `False` | Scan `-u` usernames (or v2 derived/pivot handles) |
| `--maigret-path` | `path` | auto | Custom binary path |
| `--maigret-top-sites` | `int` | `150` | Number of top sites checked |
| `--maigret-timeout` | `int` | `12` | Per-request timeout (seconds) |
| `--maigret-save-raw` | flag | `False` | Save raw JSON next to `-o` |

### 4.7 Keyless Identity Correlation (`--identity`)
| Flag | Type | Default | Description |
|---|---|---|---|
| `--identity` | flag | `False` | Gravatar v3, `keys.openpgp.org`, Ubuntu HKP, GitLab v4, GitHub REST, Keybase 1.0 |
| `--identity-providers` | `str` (comma-sep) | all 6 | Filter identity providers |
| `--identity-email-limit` | `int` | `25` | Max emails checked |
| `--identity-timeout` | `float` | `10.0` | HTTP timeout (seconds) |
| `--identity-github-events` | flag | `False` | Inspect recent public GitHub `PushEvent`s (skips `noreply`) |

### 4.8 Optional Free API Keys (33 services, `--need-api-free`)
| Flag | Type | Default | Description |
|---|---|---|---|
| `--need-api-free` | flag | `False` | Run all configured services from the 33 free-tier keyed APIs |
| `--need-api-free-providers` | `str` (comma-sep) | all | Subset filter (e.g. `github,tavily,hunter`) |
| `--configure-keys` | flag | `False` | Interactive key wizard (`chmod 0600`) |
| `--keys-status` | flag | `False` | Show masked status table of all 33 services |
| `--verify-keys` | flag | `False` | Test keys using free status/account endpoints only |
| `--non-interactive` | flag | `False` | Never prompt on TTY (essential for scripts & AI agents!) |
| `--keys-file` | `path` | `None` | Custom `.env` path (highest load priority) |
| `--skip-one-time-credits` | flag | `False` | Skip one-time starter pools (`enzoic`, `abstract_email`, `rocketreach`, `serper`, `whoisfreaks`, `whoisxml`) |

### 4.9 Mode v2 (Single Email, `--email`)
| Flag | Type | Default | Description |
|---|---|---|---|
| `--email` | `str` | `None` | Enable v2 single-email mode (skips permutation generator) |
| `--all-free` | flag | `False` | Explicit alias confirming full keyless stack |
| `--no-ghunt` / `--no-user-scanner` / `--no-maigret` / `--no-leaks` / `--no-identity` | flags | `False` | Disable individual module in v2 |
| `--derive-username` / `--no-derive-username` | flags | `True` | Derive safe handle from local part (skips `info`, `admin`, `kontakt`, `jan`, `<4` chars, Proton aliases) |
| `--max-pivots` | `int` | `3` | Max verified handles queried in shallow 1-level pass (no recursion) |

### 4.10 Paid Opt-in: DeHashed API v2 (`--dehashed`)
| Flag | `.env` var | Endpoint | Description |
|---|---|---|---|
| `--dehashed` | `DEHASHED_API_KEY` | `POST https://api.dehashed.com/v2/search` (`Dehashed-Api-Key`) | Full metadata dump **email-only** (no usernames; paid plan, excluded from `--need-api-free` and `--full-run`). `password` and `hashed_password` are stripped in parser (`has_password` / `has_hashed_password`). |

## 5. Domain Presets (`-p`)

| Preset | Count | Contents |
|---|---:|---|
| `pl_popular` | 10 | `gmail.com`, `wp.pl`, `onet.pl`, `interia.pl`, `o2.pl`, `op.pl`, `icloud.com`, `poczta.onet.pl`, `onet.eu`, `tlen.pl` |
| `popular` | 16 | `pl_popular` + `outlook.com`, `hotmail.com`, `live.com`, `yahoo.com`, `proton.me`, `protonmail.com` |
| `pl` | 28 | `pl_popular` + 18 rare/legacy Polish domains (`vp.pl`, `poczta.fm`, `interia.eu`, `int.pl`, `go2.pl`, `prokonto.pl`, `gazeta.pl`, `amorki.pl`, `buziaczek.pl`, `neostrada.pl`, …) |
| `proton` | 4 | `proton.me`, `protonmail.com`, `protonmail.ch`, `pm.me` |
| `tuta` | 6 | `tuta.com`, `tuta.io`, `tutamail.com`, `tutanota.com`, `tutanota.de`, `keemail.me` |
| `privacy` | 10 | `proton` + `tuta` |
| `microsoft` | 5 | `outlook.com`, `hotmail.com`, `live.com`, `msn.com`, `windowslive.com` |
| `microsoft_regional` | 82 | Regional Outlook/Hotmail/Live domains + 5 `unverified_regional` |
| `global` | 17 | Mainstream global domains (excludes `microsoft_regional`) |
| `all` | 44 | `pl` + `global` + `windowslive.com` |
| `all_extended` | 126 | `all` + `microsoft_regional` |

## 6. Scan Profiles (`--scan-profile`)

| Profile | Default `depth` | `local_limit` | `leaks_limit` | `xon_check` / `deep` | `identity` / `gitlab` | `user-scanner` (`cross`) | `maigret top` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `low` | `basic` | 100 | 15 | 10 / 3 | 10 / 5 | 5 (`False`) | 100 |
| `medium` | `standard` | 500 | 50 | 18 / 8 | 25 / 8 | 15 (`False`) | 150 |
| `high` | `deep` | 2500 | 180 | 25 / 15 | 80 / 20 | 30 (`False`) | 300 |
| `max` | `deep` | 10000 | 10000 | 100 / 25 | 200 / 60 | 50 (`True`) | 500 |

## 7. JSON Output Schemas (for parsers & AI agents)

### v1 (`results[]` — ranked candidates)
Top-level keys: `metadata`, `warnings`, `results[]` (`email`, `score`, `confidence`, `reasons`, `provider_statuses`, `breaches`, `infostealer`, `ghunt_summary`, `user_scanner`, `identity`, `free_apis`, `flags`), optional `maigret`, `identity_summary`, `free_api_results`.

### v2 (`mode: "single_email"` — full dossier for 1 address)
Top-level keys: `mode`, `email`, `canonical_email`, `local_part`, `domain`, `provider_family`, `is_public_domain`, `is_proton_alias`, `derived_username`, `domain_mx`, `assessment` (`existence_status`, `existence_reasons`, `exposure_risk`, `breach_count`, `pastes_count`, `infostealer_hit`, `date_span`, `data_categories`, `identity_summary`), `breach_timeline`, `infostealer_summary`, `registrations` (`registered_sites`, `categories`, `ghunt`), `identity_profiles`, `dorking_hits`, `domain_context`, `maigret_hints`, `discovered_pivots`, `provider_statuses`, `raw_api_data`, `warnings`, `credits_used`, `one_time_credits_used`, `aborted`.

## 8. Local Paths & Recipes
- User API keys: `~/.config/namesur_osint/api_keys.env` (Windows: `%APPDATA%\namesur_osint\api_keys.env`), template: `.env.example`.
- SQLite caches & Web UI sessions: `~/.cache/namesur_osint/`.
- Cloned `GHUNT-Masscan`: `ghunt_masscan/` or `.tools/GHUNT-Masscan/` (Google Maps disabled).

```bash
# 1. Offline diagnostics
python3 -m namesur --doctor

# 2. v1: popular domains only, keyless full scan, fast user-scanner cap
python3 -m namesur -f Jan -l Kowalski -u jkow99 --full-run --popular-only --limit 60 --user-scanner-limit 8 --non-interactive -o out_v1.json

# 3. v2: single known email audit (keyless)
python3 -m namesur --email jan.kowalski@gmail.com --non-interactive -o out_v2.json

# 4. v2: with configured API keys, protecting one-time credits
python3 -m namesur --email jan@company.com --need-api-free --skip-one-time-credits --non-interactive -o out_v2_api.json

# 5. Zero-request plan preview
python3 -m namesur --email jan@company.com --dry-run
```
