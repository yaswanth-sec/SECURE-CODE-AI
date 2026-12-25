"""Comprehensive test suite for SecureCode AI upgraded platform."""

from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

_TMP_DB = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_TMP_DB.close()
os.environ["NAVYSHIELD_DB_PATH"] = _TMP_DB.name
os.environ["SMTP_HOST"] = "smtp.test.local"
os.environ["SMTP_PORT"] = "587"
os.environ["SMTP_USERNAME"] = "noreply@test.local"
os.environ["SMTP_PASSWORD"] = "test-smtp-pass"
os.environ["SMTP_FROM"] = "SecureCode AI <noreply@test.local>"
os.environ["OTP_RESEND_COOLDOWN_SECONDS"] = "0"

from backend.app import create_app  # noqa: E402
from backend.config import Config  # noqa: E402
from backend import database as db  # noqa: E402
from backend.scanners import dast as dast_mod  # noqa: E402
from backend.scanners import sast as sast_mod  # noqa: E402


class _SafeLocalApp(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "TestServer/1.0")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Set-Cookie", "sid=abc123")
        self.end_headers()
        self.wfile.write(b"<html><body><h1>Authorized Test App</h1></body></html>")

    def log_message(self, format, *args):
        return


class SecureCodeAITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = create_app()
        cls.server = HTTPServer(("127.0.0.1", 0), _SafeLocalApp)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        try:
            os.unlink(_TMP_DB.name)
        except OSError:
            pass

    def setUp(self):
        self.client = self.app.test_client()
        self.sent_codes = []

    def _mock_send_email(self, to_email, recipient_name, code, purpose="verification"):
        self.sent_codes.append((to_email, code, purpose))

    def _auth_user(self, email="user@example.com", name="Test User", password="StrongPassword123!"):
        with patch("backend.auth.routes.send_security_code_email", side_effect=self._mock_send_email):
            r = self.client.post("/api/auth/register", json={"name": name, "email": email, "password": password})
            self.assertEqual(r.status_code, 200)
            # Ensure verification code is NEVER exposed in API response
            self.assertNotIn("demo_code", r.get_json())
            self.assertNotIn("code", r.get_json())
            reg_code = self.sent_codes[-1][1]

            # Invalid code rejected
            bad = self.client.post("/api/auth/verify-email", json={"email": email, "code": "000000"})
            self.assertEqual(bad.status_code, 400)

            # Valid code activates account
            ok = self.client.post("/api/auth/verify-email", json={"email": email, "code": reg_code})
            self.assertEqual(ok.status_code, 200)

            # Logout then test Email + Password -> Email OTP Login
            self.client.post("/api/auth/logout")
            l1 = self.client.post("/api/auth/login", json={"email": email, "password": password})
            self.assertEqual(l1.status_code, 200)
            self.assertTrue(l1.get_json()["otp_required"])
            otp_code = self.sent_codes[-1][1]

            l2 = self.client.post("/api/auth/verify-login", json={"email": email, "code": otp_code})
            self.assertEqual(l2.status_code, 200)

            # Reusing same OTP fails (invalidated after use)
            l3 = self.client.post("/api/auth/verify-login", json={"email": email, "code": otp_code})
            self.assertEqual(l3.status_code, 400)

    def test_01_auth_register_verify_otp_login_logout(self):
        self._auth_user("auth_flow@example.com")
        # Expired code test
        with patch("backend.auth.routes.send_security_code_email", side_effect=self._mock_send_email):
            self.client.post("/api/auth/logout")
            self.client.post("/api/auth/login", json={"email": "auth_flow@example.com", "password": "StrongPassword123!"})
            otp = self.sent_codes[-1][1]
            with db.get_connection() as conn:
                past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
                conn.execute("UPDATE login_otp SET expires_at = ? WHERE email = ?", (past, "auth_flow@example.com"))
            exp = self.client.post("/api/auth/verify-login", json={"email": "auth_flow@example.com", "code": otp})
            self.assertEqual(exp.status_code, 400)
            self.assertIn("expired", exp.get_json()["error"].lower())

    def test_02_sast_archives_files_and_security(self):
        self._auth_user("sast_user@example.com")

        # ZIP upload with vulnerable code
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("app/main.py", "import subprocess\ndef run(c):\n    subprocess.run(c, shell=True)\n")
        zbuf.seek(0)
        r_zip = self.client.post(
            "/api/sast/scan",
            data={"files": (zbuf, "vuln.zip")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_zip.status_code, 200)
        self.assertGreater(len(r_zip.get_json()["scan_findings"]), 0)

        # TAR.GZ upload
        tbuf = io.BytesIO()
        with tarfile.open(fileobj=tbuf, mode="w:gz") as tf:
            data_bytes = b"import subprocess\nsubprocess.run('ls', shell=True)\n"
            info = tarfile.TarInfo("proj/tool.py")
            info.size = len(data_bytes)
            tf.addfile(info, io.BytesIO(data_bytes))
        tbuf.seek(0)
        r_tar = self.client.post(
            "/api/sast/scan",
            data={"files": (tbuf, "proj.tar.gz")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_tar.status_code, 200)

        # Individual source file + multiple source files
        r_single = self.client.post(
            "/api/sast/scan",
            data={"files": (io.BytesIO(b"print('safe')\n"), "clean.py")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_single.status_code, 200)

        r_multi = self.client.post(
            "/api/sast/scan",
            data={
                "files": [
                    (io.BytesIO(b"print('a')\n"), "a.py"),
                    (io.BytesIO(b"console.log('b');\n"), "b.js"),
                ]
            },
            content_type="multipart/form-data",
        )
        self.assertEqual(r_multi.status_code, 200)

        # Path traversal archive blocked
        bad_zip = io.BytesIO()
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("../../evil.py", "print(1)")
        bad_zip.seek(0)
        r_trav = self.client.post(
            "/api/sast/scan",
            data={"files": (bad_zip, "traversal.zip")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_trav.status_code, 400)

        # Invalid archive blocked
        r_inv = self.client.post(
            "/api/sast/scan",
            data={"files": (io.BytesIO(b"not a zip"), "broken.zip")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r_inv.status_code, 400)

        # Oversized archive blocked
        with patch.object(Config, "MAX_ARCHIVE_BYTES", 10):
            small_zip = io.BytesIO()
            with zipfile.ZipFile(small_zip, "w") as zf:
                zf.writestr("a.py", "x = 1\n" * 20)
            small_zip.seek(0)
            r_big = self.client.post(
                "/api/sast/scan",
                data={"files": (small_zip, "big.zip")},
                content_type="multipart/form-data",
            )
            self.assertEqual(r_big.status_code, 400)

    def test_03_sast_scanner_unavailable_and_demo_mode(self):
        self._auth_user("noscan@example.com")
        with patch("backend.scanners.sast._find_venv_or_path", return_value=None), patch("shutil.which", return_value=None):
            r_real = self.client.post(
                "/api/sast/scan",
                data={"files": (io.BytesIO(b"x = 1\n"), "x.py")},
                content_type="multipart/form-data",
            )
            self.assertEqual(r_real.status_code, 200)
            d = r_real.get_json()
            self.assertTrue(d["scanner_missing"])
            self.assertEqual(d["scan_findings"], [])

            r_demo = self.client.post(
                "/api/sast/scan",
                data={"demo_mode": "true"},
                content_type="multipart/form-data",
            )
            self.assertEqual(r_demo.status_code, 200)
            self.assertTrue(r_demo.get_json()["demo_mode"])
            self.assertGreater(len(r_demo.get_json()["scan_findings"]), 0)

    def test_04_dast_ssrf_blocking_and_authorized_public_scan(self):
        self._auth_user("dast_user@example.com")

        # Missing authorization checkbox rejected
        r_noauth = self.client.post("/api/dast/scan", json={"url": "https://example.com", "authorized": False})
        self.assertEqual(r_noauth.status_code, 400)

        # Blocked localhost, private IP, metadata IP
        for blocked in [
            "http://127.0.0.1:5000",
            "http://localhost:8080",
            "http://10.0.0.1",
            "http://192.168.1.10",
            "http://169.254.169.254/latest/meta-data/",
        ]:
            rb = self.client.post("/api/dast/scan", json={"url": blocked, "authorized": True})
            self.assertEqual(rb.status_code, 400, f"Expected {blocked} to be blocked")

        # Safe local test server simulating an authorized public URL (without hitting real third-party sites)
        with patch("backend.scanners.dast.validate_public_url", return_value=(f"http://127.0.0.1:{self.port}/", "93.184.216.34")):
            rd = self.client.post("/api/dast/scan", json={"url": "https://authorized-test.example", "authorized": True})
            self.assertEqual(rd.status_code, 200)
            dd = rd.get_json()
            self.assertGreater(dd["finding_count"], 0)
            rule_ids = {f["rule_id"] for f in dd["scan_findings"]}
            self.assertIn("DAST-CSP-MISSING", rule_ids)
            self.assertIn("DAST-CORS-PERMISSIVE", rule_ids)

    def test_05_verify_fix_ollama_history_and_reports(self):
        self._auth_user("verify_user@example.com")

        # Initial vulnerable scan
        z1 = io.BytesIO()
        with zipfile.ZipFile(z1, "w") as zf:
            zf.writestr("svc/app.py", "import subprocess\ndef run(c):\n    subprocess.run(c, shell=True)\n")
        z1.seek(0)
        s1 = self.client.post("/api/sast/scan", data={"files": (z1, "v1.zip")}, content_type="multipart/form-data").get_json()
        self.assertGreater(len(s1["scan_findings"]), 0)

        # Fixed rescan
        z2 = io.BytesIO()
        with zipfile.ZipFile(z2, "w") as zf:
            zf.writestr("svc/app.py", "import subprocess\ndef run():\n    subprocess.run(['echo', 'ok'], shell=False)\n")
        z2.seek(0)
        s2 = self.client.post("/api/sast/scan", data={"files": (z2, "v2.zip")}, content_type="multipart/form-data").get_json()
        self.assertEqual(s2["comparison"]["summary"]["verification_status"], "Verified Fixed")
        self.assertGreater(s2["comparison"]["summary"]["fixed_count"], 0)

        # Ollama unavailable handling
        with patch("backend.ai.ollama.Config.OLLAMA_BASE_URL", "http://127.0.0.1:59999"):
            ai_off = self.client.post("/api/ai/analyze", json={"finding_id": s1["scan_findings"][0]["id"]})
            self.assertEqual(ai_off.status_code, 503)

        # Ollama available handling (mocked HTTP response)
        class _FakeOllamaResp:
            status_code = 200
            def raise_for_status(self): pass
            def json(self): return {"response": "1. Vulnerability Name: Command Injection\n7. AI RECOMMENDATION: Use shell=False."}

        with patch("backend.ai.ollama.requests.post", return_value=_FakeOllamaResp()):
            ai_on = self.client.post("/api/ai/analyze", json={"finding_id": s1["scan_findings"][0]["id"]})
            self.assertEqual(ai_on.status_code, 200)
            self.assertIn("SCANNER EVIDENCE", ai_on.get_json()["text"])
            self.assertIn("AI ANALYSIS", ai_on.get_json()["text"])

        # Reports: PDF, JSON, CSV
        r_pdf = self.client.get("/api/report?format=pdf")
        self.assertEqual(r_pdf.status_code, 200)
        self.assertTrue(r_pdf.data.startswith(b"%PDF"))

        r_json = self.client.get("/api/report?format=json")
        self.assertEqual(r_json.status_code, 200)
        self.assertIn("scans", json.loads(r_json.data.decode("utf-8")))

        r_csv = self.client.get("/api/report?format=csv")
        self.assertEqual(r_csv.status_code, 200)
        self.assertIn("Project/URL,Date,Scanner", r_csv.data.decode("utf-8"))

        # Scan history & delete
        scans = self.client.get("/api/scans").get_json()["scans"]
        self.assertGreaterEqual(len(scans), 2)
        del_r = self.client.delete(f"/api/scans/{scans[0]['id']}")
        self.assertEqual(del_r.status_code, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
