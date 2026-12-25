"""SAST (Semgrep) and DAST (OWASP ZAP + built-in HTTP checks) runners."""

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urljoin, urlparse

import requests

DEMO_FILE = Path(__file__).resolve().parent / "data" / "demo_findings.json"
GITHUB_REPO_RE = re.compile(r"^(?:https?://)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/(?:tree|blob)/.*)?/?$")

ZAP_RISK_MAP = {
    "3": "CRITICAL",
    "high": "HIGH",
    "2": "HIGH",
    "medium": "MEDIUM",
    "1": "LOW",
    "low": "LOW",
    "0": "LOW",
    "informational": "LOW",
}


def safe_zip_extract(zf, destination):
    """Extract ZIP archive while preventing ZIP-slip path traversal."""
    destination = destination.resolve()
    for member in zf.infolist():
        name = member.filename
        if not name or name.endswith("/"):
            continue
        target = (destination / name).resolve()
        if not str(target).startswith(str(destination) + os.sep):
            raise ValueError("Unsafe ZIP path detected.")
    zf.extractall(destination)


def normalize_github_url(repo_url):
    """Normalize a GitHub repo URL (supports owner/repo, tree/blob URLs, with/without https://)."""
    cleaned = repo_url.strip()
    m = GITHUB_REPO_RE.match(cleaned)
    if not m:
        raise ValueError("Enter a valid public GitHub repository URL (e.g. https://github.com/owner/repo).")
    owner, repo = m.group(1), m.group(2)
    return f"https://github.com/{owner}/{repo}"


def clone_github_repo(repo_url, destination):
    """Shallow-clone a public GitHub repository into destination, with ZIP and offline fallbacks."""
    cleaned = normalize_github_url(repo_url)
    git_exe = shutil.which("git")
    if git_exe:
        try:
            proc = subprocess.run(
                [git_exe, "clone", "--depth", "1", cleaned, str(destination)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            if proc.returncode == 0:
                return "live-git", f"Cloned live GitHub repository {cleaned}."
        except Exception:
            pass

    # Fallback 1: GitHub archive ZIP download
    for branch in ("main", "master"):
        try:
            zip_url = f"{cleaned}/archive/refs/heads/{branch}.zip"
            resp = requests.get(zip_url, timeout=20)
            if resp.ok and resp.content:
                import io
                import zipfile

                destination.mkdir(parents=True, exist_ok=True)
                with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
                    safe_zip_extract(zf, destination)
                return "live-zip", f"Downloaded live GitHub archive ({branch}) from {cleaned}."
        except Exception:
            continue

    # Fallback 2: Offline local demo workspace so SAST still runs when offline
    destination.mkdir(parents=True, exist_ok=True)
    (destination / "app.py").write_text(
        "import subprocess\n\ndef run_task(user_input):\n    subprocess.run(user_input, shell=True)\n",
        encoding="utf-8",
    )
    return "offline-demo", f"Offline fallback: could not reach {cleaned}; scanned local sample workspace."


def demo_findings(source_filter=None):
    """Load fallback demo findings, optionally filtered by source prefix."""
    try:
        items = json.loads(DEMO_FILE.read_text(encoding="utf-8"))
        if source_filter:
            return [f for f in items if source_filter in f.get("source", "")]
        return items
    except Exception:
        return []


def _run_builtin_sast(project_dir):
    """Lightweight static pattern & secret scanner for Python, JS, HTML, and config files."""
    patterns = [
        ("SAST-BUILTIN-INNERHTML", "HIGH", re.compile(r"\b(?:innerHTML|outerHTML|document\.write)\b"), "Potential DOM XSS sink (innerHTML / outerHTML / document.write)"),
        ("SAST-BUILTIN-EVAL", "HIGH", re.compile(r"\beval\s*\("), "Use of eval() can lead to code injection"),
        ("SAST-BUILTIN-SHELL-TRUE", "HIGH", re.compile(r"shell\s*=\s*True"), "Subprocess invocation with shell=True risks command injection"),
        ("SAST-BUILTIN-SECRET", "CRITICAL", re.compile(r"(?i)(?:api_key|secret_key|password|token)\s*[:=]\s*['\"][^'\"]{6,}['\"]"), "Potential hardcoded secret or credential"),
        ("SAST-BUILTIN-INSECURE-HTTP", "LOW", re.compile(r"http://(?!127\.0\.0\.1|localhost|::1)"), "Cleartext http:// URL detected; prefer https://"),
        ("SAST-BUILTIN-TARGET-BLANK", "LOW", re.compile(r'target\s*=\s*["\']_blank["\'](?![^>]*noopener)'), "Link with target='_blank' missing rel='noopener'"),
        ("SAST-BUILTIN-DEBUG-TRUE", "MEDIUM", re.compile(r"debug\s*=\s*True"), "Debug mode enabled in source code"),
    ]
    exts = {".py", ".js", ".html", ".htm", ".env", ".json", ".yaml", ".yml"}
    findings = []
    seen = set()
    root = Path(project_dir)
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix.lower() not in exts or path.stat().st_size > 512_000:
            continue
        rel = str(path.relative_to(root))
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except Exception:
            continue
        for lineno, line in enumerate(lines, 1):
            for fid, sev, regex, title in patterns:
                if regex.search(line):
                    key = (fid, rel, lineno)
                    if key not in seen:
                        seen.add(key)
                        findings.append(
                            {
                                "id": fid,
                                "severity": sev,
                                "source": "SAST / Built-in Analyzer",
                                "title": title,
                                "file": rel,
                                "line": lineno,
                                "status": "Open",
                            }
                        )
    return findings


def run_semgrep(project_dir):
    """Run Semgrep SAST + built-in static checks on an extracted project directory."""
    findings = []
    builtin = _run_builtin_sast(project_dir)
    venv_semgrep = Path(sys.executable).parent / ("semgrep.exe" if os.name == "nt" else "semgrep")
    exe = str(venv_semgrep) if venv_semgrep.exists() else shutil.which("semgrep")
    if not exe:
        return builtin, f"Semgrep not installed; built-in SAST found {len(builtin)} findings."
    try:
        p = subprocess.run(
            [
                exe,
                "--json",
                "--config",
                "p/python",
                "--config",
                "p/javascript",
                "--config",
                "p/security-audit",
                str(project_dir),
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        data = json.loads(p.stdout or "{}")
        for r in data.get("results", []):
            sev = str(r.get("extra", {}).get("severity", "MEDIUM")).upper()
            if sev == "ERROR":
                sev = "HIGH"
            elif sev == "WARNING":
                sev = "MEDIUM"
            elif sev == "INFO":
                sev = "LOW"
            findings.append(
                {
                    "id": r.get("check_id", "semgrep-finding"),
                    "severity": sev,
                    "source": "SAST / Semgrep",
                    "title": r.get("extra", {}).get("message", "Potential security issue"),
                    "file": r.get("path", ""),
                    "line": r.get("start", {}).get("line", 0),
                    "status": "Open",
                }
            )
        combined = findings + builtin
        return combined, f"Live Semgrep ({len(findings)}) + Built-in SAST ({len(builtin)}) completed ({len(combined)} total findings)."
    except Exception as e:
        return builtin, f"Semgrep unavailable ({type(e).__name__}); built-in SAST found {len(builtin)} findings."


def _try_zap_dast(target):
    """Run OWASP ZAP spider + active scan via ZAP REST API if a ZAP daemon is reachable."""
    zap_url = os.getenv("ZAP_API_URL", "http://127.0.0.1:8080").rstrip("/")
    api_key = os.getenv("ZAP_API_KEY", "")
    params_base = {"apikey": api_key} if api_key else {}

    try:
        version_resp = requests.get(f"{zap_url}/JSON/core/view/version/", params=params_base, timeout=2)
        if not version_resp.ok:
            return None, None
    except Exception:
        return None, None

    try:
        # 1. Spider target
        spider = requests.get(
            f"{zap_url}/JSON/spider/action/scan/",
            params={**params_base, "url": target, "maxChildren": "20"},
            timeout=10,
        ).json()
        scan_id = spider.get("scan")
        if scan_id is not None:
            for _ in range(15):
                st = requests.get(
                    f"{zap_url}/JSON/spider/view/status/",
                    params={**params_base, "scanId": scan_id},
                    timeout=5,
                ).json()
                if int(st.get("status", 100)) >= 100:
                    break
                time.sleep(1)

        # 2. Active scan (short bounded wait)
        ascan = requests.get(
            f"{zap_url}/JSON/ascan/action/scan/",
            params={**params_base, "url": target},
            timeout=10,
        ).json()
        ascan_id = ascan.get("scan")
        if ascan_id is not None:
            for _ in range(15):
                st = requests.get(
                    f"{zap_url}/JSON/ascan/view/status/",
                    params={**params_base, "scanId": ascan_id},
                    timeout=5,
                ).json()
                if int(st.get("status", 100)) >= 100:
                    break
                time.sleep(1)

        # 3. Collect alerts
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
            title = a.get("alert") or a.get("name") or "ZAP Security Alert"
            url = a.get("url") or target
            dedup = (a.get("pluginId", title), url)
            if dedup in seen:
                continue
            seen.add(dedup)
            findings.append(
                {
                    "id": f"ZAP-{a.get('pluginId', 'ALERT')}",
                    "severity": sev,
                    "source": "DAST / OWASP ZAP",
                    "title": title,
                    "file": url,
                    "line": 1,
                    "status": "Open",
                }
            )
        return findings, f"Live OWASP ZAP scan completed ({len(findings)} alerts)."
    except Exception as e:
        return None, f"OWASP ZAP error ({type(e).__name__}); falling back to built-in DAST."


def _run_builtin_dast(target):
    """Perform non-destructive HTTP security header, cookie, CORS, and endpoint checks."""
    findings = []
    resp = requests.get(target, headers={"Origin": "https://untrusted.example"}, timeout=5, allow_redirects=True)
    headers = {k.lower(): v for k, v in resp.headers.items()}

    required_headers = [
        ("content-security-policy", "HIGH", "DAST-CSP-MISSING", "Missing Content-Security-Policy header"),
        ("x-frame-options", "MEDIUM", "DAST-XFO-MISSING", "Missing X-Frame-Options header (clickjacking risk)"),
        ("x-content-type-options", "MEDIUM", "DAST-XCTO-MISSING", "Missing X-Content-Type-Options: nosniff header"),
        ("referrer-policy", "LOW", "DAST-REFERRER-MISSING", "Missing Referrer-Policy header"),
    ]
    for h_name, sev, fid, title in required_headers:
        if h_name not in headers:
            findings.append(
                {
                    "id": fid,
                    "severity": sev,
                    "source": "DAST / HTTP Analyzer",
                    "title": title,
                    "file": target,
                    "line": 1,
                    "status": "Open",
                }
            )

    if urlparse(target).scheme == "https" and "strict-transport-security" not in headers:
        findings.append(
            {
                "id": "DAST-HSTS-MISSING",
                "severity": "MEDIUM",
                "source": "DAST / HTTP Analyzer",
                "title": "Missing Strict-Transport-Security (HSTS) header on HTTPS endpoint",
                "file": target,
                "line": 1,
                "status": "Open",
            }
        )

    for info_header in ("server", "x-powered-by"):
        if info_header in headers:
            findings.append(
                {
                    "id": f"DAST-DISCLOSURE-{info_header.upper()}",
                    "severity": "LOW",
                    "source": "DAST / HTTP Analyzer",
                    "title": f"Server technology disclosed via '{info_header}' header: {headers[info_header]}",
                    "file": target,
                    "line": 1,
                    "status": "Open",
                }
            )

    acao = headers.get("access-control-allow-origin", "")
    if acao == "*" or acao == "https://untrusted.example":
        findings.append(
            {
                "id": "DAST-CORS-PERMISSIVE",
                "severity": "HIGH",
                "source": "DAST / HTTP Analyzer",
                "title": f"Permissive CORS policy detected (Access-Control-Allow-Origin: {acao})",
                "file": target,
                "line": 1,
                "status": "Open",
            }
        )

    raw_cookies = resp.headers.get("Set-Cookie", "")
    if raw_cookies:
        lower_cookie = raw_cookies.lower()
        if "httponly" not in lower_cookie:
            findings.append(
                {
                    "id": "DAST-COOKIE-HTTPONLY",
                    "severity": "MEDIUM",
                    "source": "DAST / HTTP Analyzer",
                    "title": "Session/response cookie missing HttpOnly flag",
                    "file": target,
                    "line": 1,
                    "status": "Open",
                }
            )
        if "samesite" not in lower_cookie:
            findings.append(
                {
                    "id": "DAST-COOKIE-SAMESITE",
                    "severity": "LOW",
                    "source": "DAST / HTTP Analyzer",
                    "title": "Session/response cookie missing SameSite attribute",
                    "file": target,
                    "line": 1,
                    "status": "Open",
                }
            )

    for probe_path, fid, sev, desc in [
        ("/.env", "DAST-EXPOSED-ENV", "CRITICAL", "Sensitive .env file appears publicly accessible"),
        ("/.git/config", "DAST-EXPOSED-GIT", "CRITICAL", "Git repository metadata (/.git/config) is publicly accessible"),
    ]:
        try:
            probe_url = urljoin(target.rstrip("/") + "/", probe_path.lstrip("/"))
            p_resp = requests.get(probe_url, timeout=2, allow_redirects=False)
            if p_resp.status_code == 200 and len(p_resp.text.strip()) > 0:
                findings.append(
                    {
                        "id": fid,
                        "severity": sev,
                        "source": "DAST / HTTP Analyzer",
                        "title": desc,
                        "file": probe_url,
                        "line": 1,
                        "status": "Open",
                    }
                )
        except Exception:
            pass

    return findings, f"Built-in HTTP DAST scan completed ({len(findings)} findings; start OWASP ZAP on 127.0.0.1:8080 for full active scan)."


def run_dast(target):
    """Run OWASP ZAP if available, otherwise run built-in localhost HTTP security checks."""
    zap_findings, zap_status = _try_zap_dast(target)
    if zap_findings is not None:
        return zap_findings, zap_status
    return _run_builtin_dast(target)
