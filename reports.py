"""Unified report generation and security scoring for SecureCode AI."""

from datetime import datetime, timezone
import html
import json


def compute_metrics(findings):
    """Return severity counts and security score (0-100)."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = str(f.get("severity", "MEDIUM")).upper()
        if sev not in counts:
            sev = "MEDIUM"
        counts[sev] += 1
    score = max(
        0,
        100 - counts["CRITICAL"] * 25 - counts["HIGH"] * 10 - counts["MEDIUM"] * 3 - counts["LOW"] * 1,
    )
    return {"score": score, "counts": counts, "total": len(findings)}


def render_markdown_report(user, findings, scans):
    """Render a unified SAST + DAST vulnerability report in Markdown."""
    metrics = compute_metrics(findings)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# SecureCode AI — Unified Security Report",
        "",
        f"- **Generated:** {now}",
        f"- **User:** {user.get('name', '')} ({user.get('email', '')})",
        f"- **Security Score:** {metrics['score']}/100",
        f"- **Total Findings:** {metrics['total']} "
        f"(Critical: {metrics['counts']['CRITICAL']}, High: {metrics['counts']['HIGH']}, "
        f"Medium: {metrics['counts']['MEDIUM']}, Low: {metrics['counts']['LOW']})",
        "",
        "## Scan History",
        "",
        "| Type | Target | Status | Timestamp |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for s in scans:
        lines.append(f"| {s['scan_type']} | `{s['target']}` | {s['status']} | {s['created_at']} |")

    lines.extend(["", "## Findings", ""])
    if not findings:
        lines.append("No vulnerabilities recorded.")
    else:
        lines.extend(
            [
                "| Severity | Source | Title | Location |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for f in findings:
            loc = f.get("file", "")
            if f.get("line"):
                loc = f"{loc}:{f['line']}"
            lines.append(
                f"| **{f.get('severity', 'MEDIUM')}** | {f.get('source', '')} | "
                f"{f.get('title', '')} | `{loc}` |"
            )
    return "\n".join(lines) + "\n"


def render_html_report(user, findings, scans):
    """Render a self-contained printable HTML vulnerability report."""
    metrics = compute_metrics(findings)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rows = []
    for f in findings:
        sev = html.escape(str(f.get("severity", "MEDIUM")).upper())
        loc = str(f.get("file", ""))
        if f.get("line"):
            loc = f"{loc}:{f['line']}"
        rows.append(
            f"<tr><td><span class='badge {sev}'>{sev}</span></td>"
            f"<td>{html.escape(str(f.get('source', '')))}</td>"
            f"<td>{html.escape(str(f.get('title', '')))}</td>"
            f"<td><code>{html.escape(loc)}</code></td></tr>"
        )
    rows_html = "\n".join(rows) or "<tr><td colspan='4'>No findings recorded.</td></tr>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>SecureCode AI — Security Report</title>
<style>
body{{font-family:Inter,Segoe UI,Arial,sans-serif;margin:40px;color:#14213d;background:#fff}}
h1{{margin-bottom:4px}} .muted{{color:#667085;margin-top:0}}
.summary{{display:flex;gap:16px;margin:20px 0}}
.box{{border:1px solid #e1e8f0;border-radius:10px;padding:12px 18px;min-width:110px}}
.box span{{display:block;font-size:12px;color:#667085}} .box b{{font-size:22px}}
table{{width:100%;border-collapse:collapse;margin-top:18px}}
th,td{{border:1px solid #e1e8f0;padding:10px 12px;text-align:left;font-size:13px}}
th{{background:#f4f7fb}}
.badge{{font-weight:700;padding:3px 8px;border-radius:6px;font-size:11px}}
.CRITICAL{{background:#fee4e2;color:#b42318}} .HIGH{{background:#fef0c7;color:#b54708}}
.MEDIUM{{background:#fef9c3;color:#8a6116}} .LOW{{background:#e0f2fe;color:#026aa2}}
</style></head><body>
<h1>SecureCode AI — Unified Security Report</h1>
<p class="muted">Generated {html.escape(now)} · {html.escape(user.get('name', ''))} ({html.escape(user.get('email', ''))}) · {len(scans)} scan(s)</p>
<div class="summary">
  <div class="box"><span>Security Score</span><b>{metrics['score']}/100</b></div>
  <div class="box"><span>Critical</span><b>{metrics['counts']['CRITICAL']}</b></div>
  <div class="box"><span>High</span><b>{metrics['counts']['HIGH']}</b></div>
  <div class="box"><span>Medium</span><b>{metrics['counts']['MEDIUM']}</b></div>
  <div class="box"><span>Low</span><b>{metrics['counts']['LOW']}</b></div>
</div>
<table><thead><tr><th>Severity</th><th>Source</th><th>Finding</th><th>Location</th></tr></thead>
<tbody>{rows_html}</tbody></table>
</body></html>"""


def render_json_report(user, findings, scans):
    """Render a structured JSON report."""
    return json.dumps(
        {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "user": {"email": user.get("email"), "name": user.get("name")},
            "metrics": compute_metrics(findings),
            "scans": [
                {
                    "id": s["id"],
                    "scan_type": s["scan_type"],
                    "target": s["target"],
                    "status": s["status"],
                    "created_at": s["created_at"],
                }
                for s in scans
            ],
            "findings": findings,
        },
        indent=2,
    )
