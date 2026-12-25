"""Real SAST orchestration: Semgrep, Bandit, Gitleaks, Trivy, normalization & scoring."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import uuid

from backend.config import ROOT_DIR
from backend.scanners.dependencies import run_trivy
from backend.scanners.secrets import run_gitleaks

DEMO_FILE = ROOT_DIR / "data" / "demo_findings.json"

EXT_LANG_MAP = {
    ".py": "Python",
    ".java": "Java",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".c": "C",
    ".h": "C",
    ".cpp": "C++",
    ".hpp": "C++",
    ".cs": "C#",
    ".go": "Go",
    ".php": "PHP",
    ".rb": "Ruby",
    ".kt": "Kotlin",
    ".swift": "Swift",
    ".html": "HTML",
    ".htm": "HTML",
    ".css": "CSS",
    ".sql": "SQL",
    ".sh": "Shell",
    ".bash": "Shell",
    ".json": "JSON",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".tf": "Terraform",
}


def _find_venv_or_path(name):
    venv_bin = Path(sys.executable).parent / (f"{name}.exe" if os.name == "nt" else name)
    if venv_bin.exists():
        return str(venv_bin)
    return shutil.which(name)


def detect_available_scanners():
    return {
        "semgrep": bool(_find_venv_or_path("semgrep")),
        "bandit": bool(_find_venv_or_path("bandit")),
        "gitleaks": bool(shutil.which("gitleaks")),
        "trivy": bool(shutil.which("trivy")),
        "eslint": bool(shutil.which("eslint")),
    }


def _extract_snippet(project_dir, rel_file, line_no, radius=2):
    try:
        target = (Path(project_dir) / rel_file).resolve()
        if not str(target).startswith(str(Path(project_dir).resolve())) or not target.is_file():
            return ""
        lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
        if not lines or line_no <= 0:
            return ""
        start = max(0, line_no - 1 - radius)
        end = min(len(lines), line_no + radius)
        return "\n".join(f"{idx + 1}: {lines[idx]}" for idx in range(start, end))[:800]
    except Exception:
        return ""


def _rel_path(project_dir, raw_path):
    try:
        p = Path(raw_path).resolve()
        root = Path(project_dir).resolve()
        if str(p).startswith(str(root)):
            return str(p.relative_to(root)).replace("\\", "/")
    except Exception:
        pass
    return str(raw_path).replace("\\", "/")


def _lang_from_file(file_path):
    p = Path(file_path)
    if p.name.lower() == "dockerfile":
        return "Dockerfile"
    return EXT_LANG_MAP.get(p.suffix.lower(), p.suffix.lstrip(".").upper() or "Text")


def compute_score_and_counts(findings):
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        sev = str(f.get("severity", "MEDIUM")).upper()
        if sev not in counts:
            sev = "MEDIUM"
        counts[sev] += 1
    score = max(
        0,
        100
        - counts["CRITICAL"] * 25
        - counts["HIGH"] * 10
        - counts["MEDIUM"] * 3
        - counts["LOW"] * 1,
    )
    return score, counts


def _run_semgrep(project_dir):
    exe = _find_venv_or_path("semgrep")
    if not exe:
        return [], None
    try:
        proc = subprocess.run(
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
        data = json.loads(proc.stdout or "{}")
        findings = []
        for r in data.get("results", []):
            extra = r.get("extra", {})
            meta = extra.get("metadata", {})
            raw_sev = str(extra.get("severity", "MEDIUM")).upper()
            sev_map = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "INFO"}
            sev = sev_map.get(raw_sev, raw_sev if raw_sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO") else "MEDIUM")
            rel = _rel_path(project_dir, r.get("path", ""))
            line = int(r.get("start", {}).get("line", 0) or 0)
            cwe_list = meta.get("cwe") or []
            owasp_list = meta.get("owasp") or []
            cwe = cwe_list[0].split(":")[0] if isinstance(cwe_list, list) and cwe_list else str(cwe_list or "")
            owasp = owasp_list[0] if isinstance(owasp_list, list) and owasp_list else str(owasp_list or "")
            snippet = _extract_snippet(project_dir, rel, line)
            findings.append(
                {
                    "id": uuid.uuid4().hex[:12],
                    "rule_id": r.get("check_id", "semgrep-rule"),
                    "title": extra.get("message", "Potential security issue"),
                    "severity": sev,
                    "scanner": "SAST / Semgrep",
                    "language": _lang_from_file(rel),
                    "file": rel,
                    "line": line,
                    "cwe": cwe,
                    "owasp": owasp,
                    "evidence": snippet,
                    "description": extra.get("message", ""),
                    "remediation": meta.get("fix", "") or "Review the flagged code and apply secure coding practices.",
                    "confidence": str(meta.get("confidence", "Medium")).title(),
                    "status": "Open",
                }
            )
        return findings, f"Semgrep completed ({len(findings)} findings)."
    except Exception as exc:
        return [], f"Semgrep error: {type(exc).__name__}"


def _run_bandit(project_dir):
    exe = _find_venv_or_path("bandit")
    if not exe:
        return [], None
    try:
        proc = subprocess.run(
            [exe, "-r", str(project_dir), "-f", "json", "-q"],
            capture_output=True,
            text=True,
            timeout=90,
        )
        data = json.loads(proc.stdout or "{}")
        findings = []
        for r in data.get("results", []):
            rel = _rel_path(project_dir, r.get("filename", ""))
            line = int(r.get("line_number", 0) or 0)
            cwe_id = r.get("issue_cwe", {}).get("id")
            findings.append(
                {
                    "id": uuid.uuid4().hex[:12],
                    "rule_id": r.get("test_id", "bandit"),
                    "title": r.get("issue_text", "Python security issue"),
                    "severity": str(r.get("issue_severity", "MEDIUM")).upper(),
                    "scanner": "SAST / Bandit",
                    "language": "Python",
                    "file": rel,
                    "line": line,
                    "cwe": f"CWE-{cwe_id}" if cwe_id else "",
                    "owasp": "A03:2021 - Injection" if cwe_id in (78, 89, 94) else "",
                    "evidence": _extract_snippet(project_dir, rel, line) or r.get("code", ""),
                    "description": r.get("issue_text", ""),
                    "remediation": "Replace insecure Python API usage with a safe alternative.",
                    "confidence": str(r.get("issue_confidence", "Medium")).title(),
                    "status": "Open",
                }
            )
        return findings, f"Bandit completed ({len(findings)} findings)."
    except Exception as exc:
        return [], f"Bandit error: {type(exc).__name__}"


def load_demo_sast_findings():
    try:
        items = json.loads(DEMO_FILE.read_text(encoding="utf-8"))
    except Exception:
        items = []
    normalized = []
    for item in items:
        if "DAST" in item.get("source", ""):
            continue
        normalized.append(
            {
                "id": uuid.uuid4().hex[:12],
                "rule_id": item.get("id", "DEMO-RULE"),
                "title": f"[DEMO MODE] {item.get('title', 'Demo finding')}",
                "severity": item.get("severity", "MEDIUM"),
                "scanner": "DEMO MODE / Sample Dataset",
                "language": _lang_from_file(item.get("file", "")),
                "file": item.get("file", ""),
                "line": int(item.get("line", 0) or 0),
                "cwe": "CWE-89" if "SQL" in item.get("id", "") else "CWE-20",
                "owasp": "A03:2021 - Injection",
                "evidence": "Demo mode finding (no real scanner executed).",
                "description": item.get("title", ""),
                "remediation": "Install Semgrep (`pip install semgrep`) for real source analysis.",
                "confidence": "Low",
                "status": "Open",
            }
        )
    return normalized


def orchestrate_sast_scan(project_dir, demo_mode=False):
    """Orchestrate SAST scanners, normalize, deduplicate, and score."""
    started = time.monotonic()
    available = detect_available_scanners()

    if demo_mode:
        findings = load_demo_sast_findings()
        score, counts = compute_score_and_counts(findings)
        return {
            "findings": findings,
            "scanner": "DEMO MODE",
            "status": "DEMO MODE enabled by user — showing sample dataset (not a real scan).",
            "available_scanners": available,
            "security_score": score,
            "severity_counts": counts,
            "duration_ms": int((time.monotonic() - started) * 1000),
            "demo_mode": True,
        }

    all_findings = []
    statuses = []
    scanners_used = []

    sem_findings, sem_status = _run_semgrep(project_dir)
    if sem_status:
        scanners_used.append("Semgrep")
        statuses.append(sem_status)
        all_findings.extend(sem_findings)

    ban_findings, ban_status = _run_bandit(project_dir)
    if ban_status:
        scanners_used.append("Bandit")
        statuses.append(ban_status)
        all_findings.extend(ban_findings)

    git_findings, git_status = run_gitleaks(project_dir)
    if git_status:
        scanners_used.append("Gitleaks")
        statuses.append(git_status)
        all_findings.extend(git_findings)

    trv_findings, trv_status = run_trivy(project_dir)
    if trv_status:
        scanners_used.append("Trivy")
        statuses.append(trv_status)
        all_findings.extend(trv_findings)

    if not scanners_used:
        return {
            "findings": [],
            "scanner": "Unavailable",
            "status": (
                "No real SAST scanner is installed. Install Semgrep (`pip install semgrep`) "
                "or Bandit (`pip install bandit`), or explicitly enable DEMO MODE to preview sample findings."
            ),
            "available_scanners": available,
            "security_score": 100,
            "severity_counts": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "duration_ms": int((time.monotonic() - started) * 1000),
            "demo_mode": False,
            "scanner_missing": True,
        }

    # Deduplicate by (rule_id, file, line)
    deduped = []
    seen = set()
    for f in all_findings:
        key = (f["rule_id"], f["file"], f["line"])
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    score, counts = compute_score_and_counts(deduped)
    return {
        "findings": deduped,
        "scanner": " + ".join(scanners_used),
        "status": " | ".join(statuses),
        "available_scanners": available,
        "security_score": score,
        "severity_counts": counts,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "demo_mode": False,
    }
