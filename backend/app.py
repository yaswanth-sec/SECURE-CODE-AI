"""Main Flask application factory and API routes for SecureCode AI."""

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import uuid

# Ensure project root is on sys.path when running `python backend/app.py` directly
_ROOT = str(Path(__file__).resolve().parent.parent)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from flask import Flask, Response, jsonify, render_template, request, session

from backend.ai.ollama import analyze_finding_with_ollama, check_ollama_status
from backend.auth.email_service import is_smtp_configured
from backend.auth.routes import auth_bp, init_oauth, oauth_configured
from backend.config import Config, ROOT_DIR
from backend import database as db
from backend.reports.generator import generate_csv_report, generate_json_report, generate_pdf_report
from backend.scanners.dast import cancel_dast_scan, run_public_dast
from backend.scanners.sast import compute_score_and_counts, detect_available_scanners, orchestrate_sast_scan
from backend.scanners.verify import compare_scans
from backend.security.archive_security import save_uploaded_sources

ALLOWED_STATUSES = {"Open", "In Progress", "Fixed", "Verified", "False Positive"}


def create_app():
    app = Flask(
        __name__,
        template_folder=str(ROOT_DIR / "templates"),
        static_folder=str(ROOT_DIR / "static"),
    )
    app.secret_key = Config.SECRET_KEY
    app.config.update(
        SESSION_COOKIE_HTTPONLY=Config.SESSION_COOKIE_HTTPONLY,
        SESSION_COOKIE_SAMESITE=Config.SESSION_COOKIE_SAMESITE,
        SESSION_COOKIE_SECURE=Config.SESSION_COOKIE_SECURE,
        MAX_CONTENT_LENGTH=Config.MAX_CONTENT_LENGTH,
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=Config.SESSION_LIFETIME_MINUTES),
    )

    db.init_db()
    init_oauth(app)
    app.register_blueprint(auth_bp)

    @app.before_request
    def enforce_session_expiry():
        if "user" in session and "expires_at" in session:
            try:
                if datetime.now(timezone.utc) > datetime.fromisoformat(session["expires_at"]):
                    session.clear()
            except Exception:
                session.clear()

    def _require_user():
        user = session.get("user")
        if not user:
            return None, (jsonify(error="Authentication required."), 401)
        return user, None

    @app.get("/")
    def home():
        return render_template(
            "login.html" if "user" not in session else "dashboard.html",
            user=session.get("user"),
            oauth_google=oauth_configured("google"),
            oauth_github=oauth_configured("github"),
            smtp_ready=is_smtp_configured(),
        )

    @app.get("/api/system/status")
    def system_status():
        user, err = _require_user()
        if err:
            return err
        return jsonify(
            ok=True,
            sast_scanners=detect_available_scanners(),
            ollama=check_ollama_status(),
            smtp_configured=is_smtp_configured(),
            zap_configured=bool(Config.ZAP_API_URL),
            oauth={"google": oauth_configured("google"), "github": oauth_configured("github")},
        )

    @app.post("/api/sast/scan")
    def sast_scan():
        user, err = _require_user()
        if err:
            return err

        demo_mode = str(request.form.get("demo_mode") or (request.get_json(silent=True) or {}).get("demo_mode") or "").lower() in ("1", "true", "yes")
        files = request.files.getlist("files") or request.files.getlist("project_zip")
        project_name = (request.form.get("project_name") or "").strip()

        workspace_root = Path(tempfile.mkdtemp(prefix="sc_sast_"))
        extracted = workspace_root / "src"
        try:
            if demo_mode and not any(f and f.filename for f in files):
                label = project_name or "Demo Sample Project"
                input_type = "demo_mode"
                extracted.mkdir(parents=True, exist_ok=True)
            else:
                label, input_type = save_uploaded_sources(files, extracted)
                if project_name:
                    label = project_name

            result = orchestrate_sast_scan(extracted, demo_mode=demo_mode)
            scan_id = secrets.token_hex(8)
            project_id = secrets.token_hex(6)

            db.save_project_and_scan(
                scan_id=scan_id,
                user_email=user["email"],
                project_id=project_id,
                project_name=label,
                input_type=input_type,
                target_url="",
                scan_type="SAST",
                scanner=result["scanner"],
                status="Completed" if not result.get("scanner_missing") else "Scanner Unavailable",
                security_score=result["security_score"],
                severity_counts=result["severity_counts"],
                findings_list=result["findings"],
                duration_ms=result["duration_ms"],
                requests_performed=0,
                demo_mode=result["demo_mode"],
            )
            db.log_audit(user["email"], "sast_scan", f"{label} ({result['scanner']})")

            # Optional automatic comparison with previous SAST scan for verify-fix
            prev_scans = [s for s in db.get_scans(user["email"], limit=10) if s["scan_type"] == "SAST" and s["id"] != scan_id]
            comparison = None
            if prev_scans and not result.get("scanner_missing"):
                prev_full = db.get_scan_by_id(prev_scans[0]["id"], user["email"])
                curr_full = db.get_scan_by_id(scan_id, user["email"])
                if prev_full and curr_full:
                    comparison = compare_scans(prev_full, curr_full, user["email"])

            merged, active_scans = db.get_latest_findings(user["email"])
            return jsonify(
                ok=True,
                scan_id=scan_id,
                project_name=label,
                scanner=result["scanner"],
                status=result["status"],
                scanner_missing=result.get("scanner_missing", False),
                demo_mode=result["demo_mode"],
                available_scanners=result["available_scanners"],
                findings=merged,
                scan_findings=result["findings"],
                security_score=result["security_score"],
                severity_counts=result["severity_counts"],
                duration_ms=result["duration_ms"],
                comparison=comparison,
                active_scans=active_scans,
            )
        except Exception as exc:
            return jsonify(error=str(exc)), 400
        finally:
            shutil.rmtree(workspace_root, ignore_errors=True)

    @app.post("/api/dast/scan")
    def dast_scan():
        user, err = _require_user()
        if err:
            return err

        data = request.get_json(silent=True) or {}
        target_url = (data.get("url") or "").strip()
        authorized = bool(data.get("authorized"))
        scan_id = (data.get("scan_id") or "").strip() or secrets.token_hex(8)

        try:
            res = run_public_dast(target_url, authorized=authorized, scan_id=scan_id)
        except ValueError as exc:
            return jsonify(error=str(exc)), 400
        except Exception as exc:
            return jsonify(error=f"Target could not be scanned: {type(exc).__name__}"), 502

        db.save_project_and_scan(
            scan_id=res["scan_id"],
            user_email=user["email"],
            project_id=secrets.token_hex(6),
            project_name=res["target_url"],
            input_type="public_url",
            target_url=res["target_url"],
            scan_type="DAST",
            scanner=res["scanner"],
            status=res["status"],
            security_score=res["security_score"],
            severity_counts=res["severity_counts"],
            findings_list=res["findings"],
            duration_ms=res["duration_ms"],
            requests_performed=res["requests_performed"],
            demo_mode=False,
        )
        db.log_audit(user["email"], "dast_scan", f"{res['target_url']} ({res['status']})")
        merged, active_scans = db.get_latest_findings(user["email"])
        return jsonify(
            ok=True,
            scan_id=res["scan_id"],
            target_url=res["target_url"],
            scanner=res["scanner"],
            status=res["status"],
            duration_ms=res["duration_ms"],
            requests_performed=res["requests_performed"],
            finding_count=res["finding_count"],
            security_score=res["security_score"],
            severity_counts=res["severity_counts"],
            findings=merged,
            scan_findings=res["findings"],
            active_scans=active_scans,
        )

    @app.post("/api/dast/cancel/<scan_id>")
    def dast_cancel(scan_id):
        _, err = _require_user()
        if err:
            return err
        cancelled = cancel_dast_scan(scan_id)
        return jsonify(ok=True, cancelled=cancelled)

    @app.post("/api/ai/analyze")
    def ai_analyze():
        user, err = _require_user()
        if err:
            return err
        data = request.get_json(silent=True) or {}

        # Optional batch mode (bounded to max 5 findings to protect RAM)
        finding_ids = data.get("finding_ids")
        if isinstance(finding_ids, list) and finding_ids:
            results = []
            for fid in finding_ids[:5]:
                f = db.get_finding_by_id(fid, user["email"])
                if not f:
                    continue
                res = analyze_finding_with_ollama(f)
                if res.get("ok"):
                    db.save_finding_ai_analysis(fid, user["email"], res["text"])
                results.append({"finding_id": fid, **res})
            return jsonify(ok=True, batch=results)

        finding_id = data.get("finding_id")
        finding = db.get_finding_by_id(finding_id, user["email"]) if finding_id else data.get("finding")
        if not finding:
            return jsonify(error="Finding not found."), 404

        res = analyze_finding_with_ollama(finding)
        if not res.get("ok"):
            return jsonify(ok=False, error=res.get("error")), 503

        if finding_id:
            db.save_finding_ai_analysis(finding_id, user["email"], res["text"])
        db.log_audit(user["email"], "ai_analyze", str(finding.get("rule_id") or finding.get("id")))
        return jsonify(ok=True, text=res["text"], model=res.get("model"))

    @app.get("/api/scans")
    def list_scans():
        user, err = _require_user()
        if err:
            return err
        scans = db.get_scans(user["email"], limit=50)
        findings, active_scans = db.get_latest_findings(user["email"])
        score, counts = compute_score_and_counts(findings)
        return jsonify(
            ok=True,
            scans=scans,
            active_scans=active_scans,
            findings=findings,
            security_score=score if findings else 100,
            severity_counts=counts,
        )

    @app.get("/api/scans/<scan_id>")
    def get_scan(scan_id):
        user, err = _require_user()
        if err:
            return err
        scan = db.get_scan_by_id(scan_id, user["email"])
        if not scan:
            return jsonify(error="Scan not found."), 404
        return jsonify(ok=True, scan=scan)

    @app.get("/api/findings/<finding_id>")
    def get_finding(finding_id):
        user, err = _require_user()
        if err:
            return err
        finding = db.get_finding_by_id(finding_id, user["email"])
        if not finding:
            return jsonify(error="Finding not found."), 404
        return jsonify(ok=True, finding=finding)

    @app.patch("/api/findings/<finding_id>/status")
    def patch_finding_status(finding_id):
        user, err = _require_user()
        if err:
            return err
        status = ((request.get_json(silent=True) or {}).get("status") or "").strip()
        if status not in ALLOWED_STATUSES:
            return jsonify(error=f"Status must be one of: {', '.join(sorted(ALLOWED_STATUSES))}"), 400
        if not db.update_finding_status(finding_id, user["email"], status):
            return jsonify(error="Finding not found."), 404
        return jsonify(ok=True, status=status)

    @app.post("/api/scans/<scan_id>/verify")
    def verify_scan_fix(scan_id):
        user, err = _require_user()
        if err:
            return err
        data = request.get_json(silent=True) or {}
        previous_id = data.get("previous_scan_id")
        curr = db.get_scan_by_id(scan_id, user["email"])
        if not curr:
            return jsonify(error="Current scan not found."), 404

        if not previous_id:
            candidates = [
                s for s in db.get_scans(user["email"], limit=20)
                if s["scan_type"] == curr["scan_type"] and s["id"] != scan_id
            ]
            if not candidates:
                return jsonify(error="No previous scan available to compare against."), 400
            previous_id = candidates[0]["id"]

        prev = db.get_scan_by_id(previous_id, user["email"])
        if not prev:
            return jsonify(error="Previous scan not found."), 404

        comp = compare_scans(prev, curr, user["email"])
        db.log_audit(user["email"], "verify_fix", f"{previous_id} -> {scan_id}")
        return jsonify(ok=True, comparison=comp)

    @app.delete("/api/scans/<scan_id>")
    def remove_scan(scan_id):
        user, err = _require_user()
        if err:
            return err
        if not db.delete_scan(scan_id, user["email"]):
            return jsonify(error="Scan not found."), 404
        db.log_audit(user["email"], "delete_scan", scan_id)
        return jsonify(ok=True)

    @app.get("/api/report")
    def download_report():
        user, err = _require_user()
        if err:
            return err
        fmt = (request.args.get("format") or "json").lower()
        findings, active_scans = db.get_latest_findings(user["email"])
        scans = active_scans or db.get_scans(user["email"], limit=10)

        if fmt == "csv":
            return Response(
                generate_csv_report(scans, findings),
                mimetype="text/csv",
                headers={"Content-Disposition": "attachment; filename=securecode-report.csv"},
            )
        if fmt == "pdf":
            return Response(
                generate_pdf_report(user, scans, findings),
                mimetype="application/pdf",
                headers={"Content-Disposition": "attachment; filename=securecode-report.pdf"},
            )
        return Response(
            generate_json_report(user, scans, findings),
            mimetype="application/json",
            headers={"Content-Disposition": "attachment; filename=securecode-report.json"},
        )

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host=Config.HOST, port=Config.PORT, debug=False)
