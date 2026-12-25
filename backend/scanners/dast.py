"""Authorized public-URL DAST engine with SSRF protection, cancellation, and OWASP ZAP support."""

from collections import deque
import re
import threading
import time
from urllib.parse import urljoin, urlparse
import uuid

import requests

from backend.config import Config
from backend.scanners.sast import compute_score_and_counts
from backend.security.validation import validate_public_url

_CANCEL_LOCK = threading.Lock()
_CANCEL_EVENTS = {}

ZAP_RISK_MAP = {
    "3": "CRITICAL",
    "high": "HIGH",
    "2": "HIGH",
    "medium": "MEDIUM",
    "1": "LOW",
    "low": "LOW",
    "0": "INFO",
    "informational": "INFO",
}


def register_dast_cancel_token(scan_id):
    ev = threading.Event()
    with _CANCEL_LOCK:
        _CANCEL_EVENTS[scan_id] = ev
    return ev


def cancel_dast_scan(scan_id):
    with _CANCEL_LOCK:
        ev = _CANCEL_EVENTS.get(scan_id)
        if ev:
            ev.set()
            return True
    return False


def clear_dast_cancel_token(scan_id):
    with _CANCEL_LOCK:
        _CANCEL_EVENTS.pop(scan_id, None)


def _try_zap_dast(target, cancel_ev):
    """Run OWASP ZAP spider + passive/active scan if ZAP daemon is reachable."""
    zap_url = Config.ZAP_API_URL
    if not zap_url:
        return None
    params_base = {"apikey": Config.ZAP_API_KEY} if Config.ZAP_API_KEY else {}
    try:
        v = requests.get(f"{zap_url}/JSON/core/view/version/", params=params_base, timeout=2)
        if not v.ok:
            return None
    except Exception:
        return None

    try:
        spider = requests.get(
            f"{zap_url}/JSON/spider/action/scan/",
            params={**params_base, "url": target, "maxChildren": str(Config.DAST_MAX_REQUESTS)},
            timeout=10,
        ).json()
        spider_id = spider.get("scan")
        if spider_id is not None:
            for _ in range(15):
                if cancel_ev.is_set():
                    return {"cancelled": True, "findings": [], "requests_performed": 1}
                st = requests.get(
                    f"{zap_url}/JSON/spider/view/status/",
                    params={**params_base, "scanId": spider_id},
                    timeout=5,
                ).json()
                if int(st.get("status", 100)) >= 100:
                    break
                time.sleep(1)

        alerts_resp = requests.get(
            f"{zap_url}/JSON/core/view/alerts/",
            params={**params_base, "baseurl": target},
            timeout=10,
        ).json()
        findings = []
        seen = set()
        for a in alerts_resp.get("alerts", []):
            risk_key = str(a.get("riskcode") or a.get("risk") or "medium").lower()
            sev = ZAP_RISK_MAP.get(risk_key, "MEDIUM")
            title = a.get("alert") or a.get("name") or "ZAP Alert"
            url = a.get("url") or target
            dedup = (a.get("pluginId", title), url)
            if dedup in seen:
                continue
            seen.add(dedup)
            cwe_id = a.get("cweid")
            findings.append(
                {
                    "id": uuid.uuid4().hex[:12],
                    "rule_id": f"ZAP-{a.get('pluginId', 'ALERT')}",
                    "title": title,
                    "severity": sev,
                    "scanner": "DAST / OWASP ZAP",
                    "language": "HTTP",
                    "file": url,
                    "line": 1,
                    "cwe": f"CWE-{cwe_id}" if cwe_id and str(cwe_id) != "-1" else "",
                    "owasp": "A05:2021 - Security Misconfiguration",
                    "evidence": (a.get("evidence") or a.get("description") or "")[:400],
                    "description": (a.get("description") or "")[:400],
                    "remediation": (a.get("solution") or "Apply OWASP ZAP recommended configuration.")[:400],
                    "confidence": str(a.get("confidence", "Medium")).title(),
                    "status": "Open",
                }
            )
        return {"cancelled": False, "findings": findings, "requests_performed": len(findings) + 1}
    except Exception:
        return None


def _analyze_response(url, resp):
    """Run passive, evidence-based security checks on a single HTTP response."""
    findings = []
    headers = {k.lower(): v for k, v in resp.headers.items()}
    parsed = urlparse(url)

    header_checks = [
        (
            "content-security-policy",
            "HIGH",
            "DAST-CSP-MISSING",
            "Missing Content-Security-Policy header",
            "CWE-693",
            "A05:2021 - Security Misconfiguration",
            "Add a restrictive Content-Security-Policy header (e.g., default-src 'self').",
        ),
        (
            "x-frame-options",
            "MEDIUM",
            "DAST-XFO-MISSING",
            "Missing X-Frame-Options header (clickjacking risk)",
            "CWE-1021",
            "A04:2021 - Insecure Design",
            "Set X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
        ),
        (
            "x-content-type-options",
            "MEDIUM",
            "DAST-XCTO-MISSING",
            "Missing X-Content-Type-Options: nosniff header",
            "CWE-16",
            "A05:2021 - Security Misconfiguration",
            "Set X-Content-Type-Options: nosniff on all responses.",
        ),
        (
            "referrer-policy",
            "LOW",
            "DAST-REFERRER-MISSING",
            "Missing Referrer-Policy header",
            "CWE-200",
            "A01:2021 - Broken Access Control",
            "Set Referrer-Policy: strict-origin-when-cross-origin.",
        ),
        (
            "permissions-policy",
            "INFO",
            "DAST-PERMISSIONS-MISSING",
            "Missing Permissions-Policy header",
            "CWE-16",
            "A05:2021 - Security Misconfiguration",
            "Set Permissions-Policy to restrict unused browser APIs.",
        ),
    ]
    for h_name, sev, rule_id, title, cwe, owasp, rem in header_checks:
        if h_name not in headers:
            findings.append(
                {
                    "id": uuid.uuid4().hex[:12],
                    "rule_id": rule_id,
                    "title": title,
                    "severity": sev,
                    "scanner": "DAST / Passive HTTP Analyzer",
                    "language": "HTTP",
                    "file": url,
                    "line": 1,
                    "cwe": cwe,
                    "owasp": owasp,
                    "evidence": f"HTTP {resp.status_code} response headers did not include '{h_name}'.",
                    "description": f"The response from {url} is missing the '{h_name}' security header.",
                    "remediation": rem,
                    "confidence": "High",
                    "status": "Open",
                }
            )

    if parsed.scheme == "http":
        findings.append(
            {
                "id": uuid.uuid4().hex[:12],
                "rule_id": "DAST-HTTPS-NOT-USED",
                "title": "Target accessed over unencrypted HTTP",
                "severity": "HIGH",
                "scanner": "DAST / Passive HTTP Analyzer",
                "language": "TLS/HTTP",
                "file": url,
                "line": 1,
                "cwe": "CWE-319",
                "owasp": "A02:2021 - Cryptographic Failures",
                "evidence": f"Final URL scheme is 'http://' ({url}).",
                "description": "Cleartext HTTP traffic can be intercepted or altered in transit.",
                "remediation": "Serve the application exclusively over HTTPS and redirect HTTP to HTTPS.",
                "confidence": "High",
                "status": "Open",
            }
        )
    elif "strict-transport-security" not in headers:
        findings.append(
            {
                "id": uuid.uuid4().hex[:12],
                "rule_id": "DAST-HSTS-MISSING",
                "title": "Missing Strict-Transport-Security (HSTS) header",
                "severity": "MEDIUM",
                "scanner": "DAST / Passive HTTP Analyzer",
                "language": "TLS/HTTP",
                "file": url,
                "line": 1,
                "cwe": "CWE-523",
                "owasp": "A02:2021 - Cryptographic Failures",
                "evidence": "HTTPS response omitted Strict-Transport-Security header.",
                "description": "Without HSTS, browsers may allow downgrade attacks on initial HTTP connections.",
                "remediation": "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                "confidence": "High",
                "status": "Open",
            }
        )

    for info_h in ("server", "x-powered-by", "x-aspnet-version"):
        if info_h in headers:
            findings.append(
                {
                    "id": uuid.uuid4().hex[:12],
                    "rule_id": f"DAST-DISCLOSURE-{info_h.upper()}",
                    "title": f"Technology disclosure via '{info_h}' header",
                    "severity": "LOW",
                    "scanner": "DAST / Passive HTTP Analyzer",
                    "language": "HTTP",
                    "file": url,
                    "line": 1,
                    "cwe": "CWE-200",
                    "owasp": "A05:2021 - Security Misconfiguration",
                    "evidence": f"{info_h}: {headers[info_h]}",
                    "description": "Server software/version disclosure assists reconnaissance.",
                    "remediation": f"Suppress or mask the '{info_h}' header at the web server or proxy.",
                    "confidence": "High",
                    "status": "Open",
                }
            )

    acao = headers.get("access-control-allow-origin", "")
    if acao == "*" or acao == "https://untrusted.example":
        findings.append(
            {
                "id": uuid.uuid4().hex[:12],
                "rule_id": "DAST-CORS-PERMISSIVE",
                "title": "Permissive CORS Access-Control-Allow-Origin policy",
                "severity": "HIGH",
                "scanner": "DAST / Passive HTTP Analyzer",
                "language": "HTTP",
                "file": url,
                "line": 1,
                "cwe": "CWE-942",
                "owasp": "A01:2021 - Broken Access Control",
                "evidence": f"Access-Control-Allow-Origin: {acao}",
                "description": "Permissive CORS allows arbitrary origins to read responses.",
                "remediation": "Restrict Access-Control-Allow-Origin to explicit trusted origins.",
                "confidence": "High",
                "status": "Open",
            }
        )

    raw_cookie = resp.headers.get("Set-Cookie", "")
    if raw_cookie:
        lc = raw_cookie.lower()
        if "httponly" not in lc:
            findings.append(
                {
                    "id": uuid.uuid4().hex[:12],
                    "rule_id": "DAST-COOKIE-HTTPONLY",
                    "title": "Cookie missing HttpOnly attribute",
                    "severity": "MEDIUM",
                    "scanner": "DAST / Passive HTTP Analyzer",
                    "language": "HTTP",
                    "file": url,
                    "line": 1,
                    "cwe": "CWE-1004",
                    "owasp": "A07:2021 - Identification and Authentication Failures",
                    "evidence": f"Set-Cookie: {raw_cookie[:160]}",
                    "description": "Cookies without HttpOnly can be accessed by client-side JavaScript.",
                    "remediation": "Add the HttpOnly flag to session and authentication cookies.",
                    "confidence": "High",
                    "status": "Open",
                }
            )
        if "samesite" not in lc:
            findings.append(
                {
                    "id": uuid.uuid4().hex[:12],
                    "rule_id": "DAST-COOKIE-SAMESITE",
                    "title": "Cookie missing SameSite attribute",
                    "severity": "LOW",
                    "scanner": "DAST / Passive HTTP Analyzer",
                    "language": "HTTP",
                    "file": url,
                    "line": 1,
                    "cwe": "CWE-352",
                    "owasp": "A01:2021 - Broken Access Control",
                    "evidence": f"Set-Cookie: {raw_cookie[:160]}",
                    "description": "Cookies without SameSite provide weaker protection against CSRF.",
                    "remediation": "Set SameSite=Lax or SameSite=Strict on session cookies.",
                    "confidence": "High",
                    "status": "Open",
                }
            )

    body = resp.text or ""
    if parsed.scheme == "https" and re.search(r'(?:src|href)\s*=\s*["\']http://', body, re.IGNORECASE):
        findings.append(
            {
                "id": uuid.uuid4().hex[:12],
                "rule_id": "DAST-MIXED-CONTENT",
                "title": "Potential mixed content (HTTP resource on HTTPS page)",
                "severity": "MEDIUM",
                "scanner": "DAST / Passive HTTP Analyzer",
                "language": "HTML",
                "file": url,
                "line": 1,
                "cwe": "CWE-319",
                "owasp": "A02:2021 - Cryptographic Failures",
                "evidence": "Found http:// resource reference inside HTTPS HTML body.",
                "description": "Loading scripts/assets over HTTP on an HTTPS page weakens transport security.",
                "remediation": "Update embedded resource URLs to HTTPS.",
                "confidence": "Medium",
                "status": "Open",
            }
        )

    return findings


def run_public_dast(raw_url, authorized=False, scan_id=None):
    """Run safe, rate-limited, SSRF-protected DAST against an authorized public URL."""
    if not authorized:
        raise ValueError("You must confirm authorization to test this target before starting a DAST scan.")

    normalized_url, resolved_ip = validate_public_url(raw_url)
    scan_id = scan_id or uuid.uuid4().hex[:12]
    cancel_ev = register_dast_cancel_token(scan_id)
    started = time.monotonic()

    try:
        # Try OWASP ZAP first if running
        zap_res = _try_zap_dast(normalized_url, cancel_ev)
        if zap_res is not None:
            findings = zap_res["findings"]
            score, counts = compute_score_and_counts(findings)
            return {
                "scan_id": scan_id,
                "target_url": normalized_url,
                "resolved_ip": resolved_ip,
                "scanner": "DAST / OWASP ZAP",
                "status": "Cancelled" if zap_res["cancelled"] else "Completed",
                "findings": findings,
                "finding_count": len(findings),
                "severity_counts": counts,
                "security_score": score,
                "duration_ms": int((time.monotonic() - started) * 1000),
                "requests_performed": zap_res["requests_performed"],
            }

        # Safe bounded passive HTTP/TLS crawl (no destructive/offensive payloads)
        base_host = urlparse(normalized_url).netloc
        visited = set()
        queue = deque([(normalized_url, 0)])
        all_findings = []
        requests_performed = 0
        cancelled = False

        while queue and requests_performed < Config.DAST_MAX_REQUESTS:
            if cancel_ev.is_set():
                cancelled = True
                break
            current_url, depth = queue.popleft()
            if current_url in visited:
                continue
            visited.add(current_url)

            time.sleep(Config.DAST_RATE_DELAY)
            requests_performed += 1
            resp = requests.get(
                current_url,
                headers={"User-Agent": "SecureCodeAI-DefensiveDAST/1.0", "Origin": "https://untrusted.example"},
                timeout=Config.DAST_REQUEST_TIMEOUT,
                allow_redirects=False,
            )
            all_findings.extend(_analyze_response(current_url, resp))

            if depth < Config.DAST_MAX_DEPTH and "text/html" in resp.headers.get("Content-Type", "").lower():
                for match in re.findall(r'href\s*=\s*["\']([^"\'#]+)["\']', resp.text or "", re.IGNORECASE):
                    next_url = urljoin(current_url, match)
                    np = urlparse(next_url)
                    if np.scheme in ("http", "https") and np.netloc.lower() == base_host.lower():
                        if next_url not in visited:
                            queue.append((next_url, depth + 1))

        # Deduplicate by (rule_id, file)
        deduped = []
        seen = set()
        for f in all_findings:
            key = (f["rule_id"], f["file"])
            if key not in seen:
                seen.add(key)
                deduped.append(f)

        score, counts = compute_score_and_counts(deduped)
        return {
            "scan_id": scan_id,
            "target_url": normalized_url,
            "resolved_ip": resolved_ip,
            "scanner": "DAST / Passive HTTP Analyzer",
            "status": "Cancelled" if cancelled else "Completed",
            "findings": deduped,
            "finding_count": len(deduped),
            "severity_counts": counts,
            "security_score": score,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "requests_performed": requests_performed,
        }
    finally:
        clear_dast_cancel_token(scan_id)
