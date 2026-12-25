"""Secret detection via Gitleaks (if installed)."""

import json
from pathlib import Path
import shutil
import subprocess
import uuid


def run_gitleaks(project_dir):
    """Run Gitleaks secret scanner if installed. Returns (findings, status_msg)."""
    exe = shutil.which("gitleaks")
    if not exe:
        return [], None

    report_file = Path(project_dir).parent / "gitleaks_report.json"
    try:
        subprocess.run(
            [
                exe,
                "detect",
                "--source",
                str(project_dir),
                "--no-git",
                "--report-format",
                "json",
                "--report-path",
                str(report_file),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if not report_file.exists():
            return [], "Gitleaks completed (0 secrets)."
        raw = json.loads(report_file.read_text(encoding="utf-8") or "[]")
        findings = []
        for item in raw:
            findings.append(
                {
                    "id": uuid.uuid4().hex[:12],
                    "rule_id": item.get("RuleID", "gitleaks-secret"),
                    "title": item.get("Description", "Hardcoded secret detected"),
                    "severity": "CRITICAL",
                    "scanner": "Secrets / Gitleaks",
                    "language": Path(item.get("File", "")).suffix.lstrip(".") or "config",
                    "file": item.get("File", ""),
                    "line": int(item.get("StartLine", 0) or 0),
                    "cwe": "CWE-798",
                    "owasp": "A07:2021 - Identification and Authentication Failures",
                    "evidence": "[REDACTED SECRET MATCH]",
                    "description": f"Gitleaks rule '{item.get('RuleID')}' matched a potential credential.",
                    "remediation": "Revoke/rotate the credential and move it to environment variables or a secret manager.",
                    "confidence": "High",
                    "status": "Open",
                }
            )
        return findings, f"Gitleaks completed ({len(findings)} findings)."
    except Exception as exc:
        return [], f"Gitleaks error: {type(exc).__name__}"
    finally:
        if report_file.exists():
            report_file.unlink(missing_ok=True)
