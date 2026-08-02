# Config Audit — Web App Vulnerability Scanner + Remediation Tracker

A small Flask site that runs a **read-only configuration audit** against a
URL, gives plain-language remediation steps, and **tracks issues over time**
in a local SQLite database (`audit.db`, created automatically). It checks:

- Security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy)
- Cookie flags (Secure / HttpOnly / SameSite)
- TLS certificate validity, expiry, and protocol version
- Server/framework banner disclosure (Server, X-Powered-By, etc.)
- A handful of commonly-exposed paths (`.git/config`, `.env`, backup files, etc.)

It does **not** send exploit payloads, brute-force anything, or attempt
injection attacks — only ordinary GET requests, same as a browser would send.

**Only scan sites you own or have explicit authorization to test.**

## Run it locally

```bash
cd vulnscanner
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Then open **http://127.0.0.1:5050** and enter a URL.

## Remediation tracking

Every scan is saved to `audit.db` (SQLite, created automatically on first run):

- **New issues** are recorded as `open`.
- **Re-scanning the same target** compares against what's already tracked:
  - an open issue that no longer reproduces is **auto-resolved**
  - an issue marked resolved that comes back is **reopened**
- Visit **Remediation tracker** in the nav to see every issue across every
  scan, filter by target/status, and:
  - **Mark fixed** — manually close an issue
  - **Accept risk / ignore** — suppress it without deleting the history (add
    a note, e.g. a ticket link or justification)
  - **Reopen** — undo either of the above

This gives you an audit trail: what was found, when, whether it's still
open, and who/what decided to accept the risk.

## Project layout

```
vulnscanner/
├── app.py           # Flask routes (scan form + tracker)
├── scanner.py        # All scan logic (headers, cookies, TLS, paths)
├── db.py             # SQLite persistence + remediation-tracking logic
├── templates/
│   ├── index.html    # Scan form + one-off report
│   └── history.html  # Remediation tracker view
├── static/
│   └── style.css
└── requirements.txt
```

## Extending it

- Add new checks by writing a `check_*` function in `scanner.py` and calling
  it from `run_scan()`.
- Each finding is a `Finding(id, title, severity, detail, remediation)` —
  severities are `high | medium | low | info | pass`.
- To scan many sites at once, you could loop over a list of URLs and call
  `run_scan(url)` directly from a script, no Flask required.
