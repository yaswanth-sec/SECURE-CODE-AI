"""Verify-fix scan comparison engine."""

import uuid
from backend import database as db


def _finding_key(f):
    return (f.get("rule_id") or f.get("title"), f.get("file", ""))


def compare_scans(previous_scan, current_scan, user_email):
    """Compare previous scan findings against current scan findings."""
    prev_findings = previous_scan.get("findings", [])
    curr_findings = current_scan.get("findings", [])

    prev_map = {}
    for f in prev_findings:
        prev_map.setdefault(_finding_key(f), f)

    curr_map = {}
    for f in curr_findings:
        curr_map.setdefault(_finding_key(f), f)

    fixed = []
    still_present = []
    new_findings = []

    for key, pf in prev_map.items():
        if key not in curr_map:
            db.update_finding_status(pf["id"], user_email, "Fixed")
            fixed.append(
                {
                    "title": pf["title"],
                    "rule_id": pf["rule_id"],
                    "severity": pf["severity"],
                    "file": pf["file"],
                    "line": pf["line"],
                    "result": "FIXED",
                    "verification": "NO LONGER DETECTED",
                }
            )
        else:
            cf = curr_map[key]
            still_present.append(
                {
                    "title": cf["title"],
                    "rule_id": cf["rule_id"],
                    "severity": cf["severity"],
                    "file": cf["file"],
                    "line": cf["line"],
                    "result": "STILL PRESENT",
                    "verification": "STILL PRESENT",
                }
            )

    for key, cf in curr_map.items():
        if key not in prev_map:
            new_findings.append(
                {
                    "title": cf["title"],
                    "rule_id": cf["rule_id"],
                    "severity": cf["severity"],
                    "file": cf["file"],
                    "line": cf["line"],
                    "result": "NEW FINDING",
                    "verification": "NEW FINDING",
                }
            )

    if len(fixed) > 0 and len(still_present) == 0 and len(new_findings) == 0:
        ver_status = "Verified Fixed"
    elif len(fixed) > 0:
        ver_status = "Partially Fixed"
    elif len(still_present) > 0:
        ver_status = "Issues Still Present"
    else:
        ver_status = "Verified Clean"

    summary = {
        "previous_scan_id": previous_scan["id"],
        "current_scan_id": current_scan["id"],
        "fixed_count": len(fixed),
        "still_present_count": len(still_present),
        "new_finding_count": len(new_findings),
        "verification_status": ver_status,
    }
    details = {
        "fixed": fixed,
        "still_present": still_present,
        "new_findings": new_findings,
    }
    comp_id = uuid.uuid4().hex[:12]
    db.save_scan_comparison(comp_id, user_email, previous_scan["id"], current_scan["id"], summary, details)
    return {"id": comp_id, "summary": summary, "details": details}
