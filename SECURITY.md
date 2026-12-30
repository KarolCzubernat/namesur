# Security & Responsible Use Policy

## Responsible Use
`namesur` is designed strictly for **authorized security audits, self-checks, and controlled OSINT research**.

- **Metadata only**: The tool never retrieves, stores, logs, or displays cleartext passwords, password hashes, session cookies, auth tokens, or raw infostealer logs. Sensitive fields returned by third-party APIs are stripped inside parsers before storage or display.
- **No bypasses**: The tool does not implement CAPTCHA solving, WAF bypasses, or automatic proxy rotation. Respect upstream rate limits and terms of service.
- **Secrets handling**: Never commit `.env`, `api_keys.env`, session files, cookies, `reports/`, or `TESTS123/` to Git. Use `.env.example` as a template; local key files created by `--configure-keys` use `chmod 0600`.
- **Local Web UI (`--web-gui`)**: Binds strictly to `127.0.0.1`, validates `Host`/`Origin` headers, uses per-process CSRF tokens, sets strict CSP headers, and escapes all untrusted output against XSS.

## Reporting a Vulnerability
If you discover a security issue (e.g., XSS in the HTML report / Web UI, command injection in a CLI adapter, or accidental secret leakage), please report it privately via **GitHub Security Advisories** instead of opening a public issue.
