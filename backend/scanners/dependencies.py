"""Dependency & IaC vulnerability scanning via Trivy (if installed)."""

import json
from pathlib import Path
import shutil
import subprocess
import uuid


def run_trivy(project_dir):
    """Run Trivy filesystem scan if installed. Returns (findings, status_msg)."""
    exe = shutil.which("trivy")
    if not exe:
        return [], None
    try:
        proc = subprocess.run(
            [exe, "fs", "--format", "json", "--quiet", str(project_dir)],
            capture_output=True,
            text=True,
            timeout=90,
        )
        data = json.loads(proc.stdout or "{}")
        findings = []
        for res in data.get("Results", []):
            target = res.get("Target", "")
            for vuln in res.get("Vulnerabilities", []) or []:
                sev = str(vuln.get("Severity", "MEDIUM")).upper()
                if sev not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                    sev = "MEDIUM"
                findings.append(
                    {
                        "id": uuid.uuid4().hex[:12],
                        "rule_id": vuln.get("VulnerabilityID", "TRIVY-CVE"),
                        "title": f"{vuln.get('PkgName', 'package')} ({vuln.get('InstalledVersion', '')}): {vuln.get('Title') or vuln.get('VulnerabilityID')}",
                        "severity": sev,
                        "scanner": "SCA / Trivy",
                        "language": Path(target).suffix.lstrip(".") or "dependency",
                        "file": target,
                        "line": 1,
                        "cwe": ", ".join(vuln.get("CweIDs") or []) or "CWE-1395",
                        "owasp": "A06:2021 - Vulnerable and Outdated Components",
                        "evidence": f"Installed: {vuln.get('InstalledVersion', '')} | Fixed: {vuln.get('FixedVersion', 'N/A')}",
                        "description": vuln.get("Description", "")[:300],
                        "remediation": f"Upgrade {vuln.get('PkgName', 'package')} to {vuln.get('FixedVersion', 'a patched version')}.",
                        "confidence": "High",
                        "status": "Open",
                    }
                )
        return findings, f"Trivy completed ({len(findings)} findings)."
    except Exception as exc:
        return [], f"Trivy error: {type(exc).__name__}"
