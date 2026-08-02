import socket
import ssl
import datetime
from dataclasses import dataclass, field
from urllib.parse import urlparse, urljoin

import requests

TIMEOUT = 8
USER_AGENT = "ConfigAuditBot/1.0 (+defensive-scan; contact-owner-before-use)"


@dataclass
class Finding:
    id: str
    title: str
    severity: str  # "high" | "medium" | "low" | "info" | "pass"
    detail: str
    remediation: str = ""


@dataclass
class ScanResult:
    target: str
    ok: bool = True
    error: str = ""
    findings: list = field(default_factory=list)

    def add(self, *args, **kwargs):
        self.findings.append(Finding(*args, **kwargs))

    def summary(self):
        counts = {"high": 0, "medium": 0, "low": 0, "info": 0, "pass": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts


SECURITY_HEADERS = {
    "content-security-policy": {
        "title": "Content-Security-Policy",
        "severity": "high",
        "remediation": (
            "Add a Content-Security-Policy header that restricts script, style, "
            "and frame sources to trusted origins, e.g. "
            "default-src 'self'; script-src 'self'. Start in report-only mode "
            "to avoid breaking existing pages, then enforce."
        ),
    },
    "strict-transport-security": {
        "title": "Strict-Transport-Security (HSTS)",
        "severity": "high",
        "remediation": (
            "Add Strict-Transport-Security: max-age=63072000; includeSubDomains; "
            "preload once every subdomain reliably serves HTTPS."
        ),
    },
    "x-frame-options": {
        "title": "X-Frame-Options",
        "severity": "medium",
        "remediation": (
            "Add X-Frame-Options: DENY (or SAMEORIGIN if framing by your own "
            "pages is required) to prevent clickjacking. CSP frame-ancestors "
            "can replace this for modern browsers."
        ),
    },
    "x-content-type-options": {
        "title": "X-Content-Type-Options",
        "severity": "medium",
        "remediation": "Add X-Content-Type-Options: nosniff to stop MIME-sniffing attacks.",
    },
    "referrer-policy": {
        "title": "Referrer-Policy",
        "severity": "low",
        "remediation": (
            "Add Referrer-Policy: strict-origin-when-cross-origin to limit how "
            "much URL data leaks to third-party sites via the Referer header."
        ),
    },
    "permissions-policy": {
        "title": "Permissions-Policy",
        "severity": "low",
        "remediation": (
            "Add a Permissions-Policy header to explicitly disable browser "
            "features (camera, microphone, geolocation, etc.) your app doesn't use."
        ),
    },
}

SENSITIVE_PATHS = [
    ("/.git/config", "Exposed .git directory can leak full source history."),
    ("/.env", "Exposed .env file often contains credentials and API keys."),
    ("/wp-config.php.bak", "Backup config files can leak database credentials."),
    ("/.DS_Store", "Directory metadata file can reveal file/folder structure."),
    ("/server-status", "Apache server-status can leak internal request info."),
]

BANNER_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-generator"]


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        return raw
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    return raw


def check_headers(resp, result: ScanResult):
    headers_lower = {k.lower(): v for k, v in resp.headers.items()}

    for key, meta in SECURITY_HEADERS.items():
        if key in headers_lower:
            result.add(
                id=key,
                title=meta["title"],
                severity="pass",
                detail=f"Present: {headers_lower[key][:120]}",
            )
        else:
            result.add(
                id=key,
                title=meta["title"],
                severity=meta["severity"],
                detail="Header not found in the response.",
                remediation=meta["remediation"],
            )

    for hdr in BANNER_HEADERS:
        if hdr in headers_lower:
            result.add(
                id=f"banner-{hdr}",
                title=f"Banner disclosure: {hdr}",
                severity="low",
                detail=f"{hdr}: {headers_lower[hdr]}",
                remediation=(
                    f"Suppress or generalize the '{hdr}' header at the server/"
                    "framework level so software name and version aren't handed "
                    "to anyone probing the site."
                ),
            )


def check_cookies(resp, result: ScanResult, is_https: bool):
    if not resp.cookies:
        result.add(
            id="cookies",
            title="Cookie flags",
            severity="info",
            detail="No cookies were set on this response — nothing to check here.",
        )
        return

    for cookie in resp.cookies:
        issues = []
        if is_https and not cookie.secure:
            issues.append("missing Secure flag")
        rest = getattr(cookie, "_rest", {}) or {}
        httponly = "HttpOnly" in rest or cookie.has_nonstandard_attr("HttpOnly")
        if not httponly:
            issues.append("missing HttpOnly flag")
        samesite = rest.get("SameSite")
        if not samesite:
            issues.append("missing SameSite attribute")

        if issues:
            result.add(
                id=f"cookie-{cookie.name}",
                title=f"Cookie '{cookie.name}' flags",
                severity="medium",
                detail="Issues: " + ", ".join(issues),
                remediation=(
                    "Set Secure (HTTPS-only transmission), HttpOnly (blocks JS "
                    "access, mitigates XSS cookie theft), and SameSite=Lax or "
                    "Strict (mitigates CSRF) on every session/auth cookie."
                ),
            )
        else:
            result.add(
                id=f"cookie-{cookie.name}",
                title=f"Cookie '{cookie.name}' flags",
                severity="pass",
                detail="Secure, HttpOnly, and SameSite are all set.",
            )


def check_tls(hostname: str, result: ScanResult):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                proto = ssock.version()

        not_after = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        days_left = (not_after - datetime.datetime.utcnow()).days

        if days_left < 0:
            result.add("tls-expiry", "TLS certificate expiry", "high",
                       f"Certificate EXPIRED {abs(days_left)} days ago.",
                       "Renew the TLS certificate immediately.")
        elif days_left < 14:
            result.add("tls-expiry", "TLS certificate expiry", "medium",
                       f"Certificate expires in {days_left} days.",
                       "Renew soon and set up automatic renewal (e.g. Let's Encrypt + certbot/ACME).")
        else:
            result.add("tls-expiry", "TLS certificate expiry", "pass",
                       f"Valid, expires in {days_left} days.")

        if proto in ("TLSv1", "TLSv1.1"):
            result.add("tls-version", "TLS protocol version", "high",
                       f"Server negotiated outdated protocol {proto}.",
                       "Disable TLS 1.0/1.1 in your server config; support TLS 1.2+ only.")
        else:
            result.add("tls-version", "TLS protocol version", "pass", f"Negotiated {proto}.")

    except ssl.SSLCertVerificationError as e:
        result.add("tls-verify", "TLS certificate validity", "high",
                   f"Certificate verification failed: {e}",
                   "Install a valid certificate chain from a trusted CA and ensure it matches the hostname.")
    except (socket.timeout, socket.gaierror, ConnectionRefusedError, OSError) as e:
        result.add("tls-connect", "TLS connection", "info",
                   f"Could not establish a TLS connection on port 443: {e}")


def check_sensitive_paths(base_url: str, result: ScanResult):
    exposed = 0
    for path, why in SENSITIVE_PATHS:
        try:
            r = requests.get(urljoin(base_url, path), timeout=TIMEOUT,
                              headers={"User-Agent": USER_AGENT}, allow_redirects=False)
            if r.status_code == 200 and len(r.content) > 0:
                exposed += 1
                result.add(
                    id=f"path-{path}",
                    title=f"Exposed path: {path}",
                    severity="high",
                    detail=f"Returned HTTP 200. {why}",
                    remediation=f"Block access to {path} at the web-server or deployment config level; it should never be publicly reachable.",
                )
        except requests.RequestException:
            continue

    if exposed == 0:
        result.add("paths", "Common sensitive paths", "pass",
                   f"None of {len(SENSITIVE_PATHS)} commonly-exposed paths were reachable.")


def run_scan(raw_url: str) -> ScanResult:
    url = normalize_url(raw_url)
    result = ScanResult(target=url)
    parsed = urlparse(url)

    if not parsed.netloc:
        result.ok = False
        result.error = "That doesn't look like a valid URL."
        return result

    try:
        resp = requests.get(url, timeout=TIMEOUT, headers={"User-Agent": USER_AGENT}, allow_redirects=True)
    except requests.RequestException as e:
        result.ok = False
        result.error = f"Could not reach the target: {e}"
        return result

    is_https = urlparse(resp.url).scheme == "https"

    check_headers(resp, result)
    check_cookies(resp, result, is_https)
    check_sensitive_paths(f"{parsed.scheme}://{parsed.netloc}", result)

    if is_https:
        check_tls(urlparse(resp.url).hostname, result)
    else:
        result.add("tls", "HTTPS", "high",
                   "Site was reached over plain HTTP.",
                   "Serve the site exclusively over HTTPS and redirect all HTTP traffic to HTTPS.")

    return result
