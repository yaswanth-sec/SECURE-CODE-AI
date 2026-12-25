# SecureCode AI — Defensive Application Security Platform

SecureCode AI combines **real SAST** (Semgrep, Bandit, Gitleaks, Trivy), **authorized public-URL DAST** (OWASP ZAP or built-in safe passive HTTP/TLS analyzer), **Verify-Fix scan comparison**, **Email OTP authentication**, and **local Ollama AI** remediation into a single cross-platform Flask application.

---

## Architecture

```text
backend/
  app.py                # Flask app factory & REST API endpoints
  config.py             # Environment-driven configuration & limits
  database.py           # Parameterized SQLite persistence
  auth/                 # Real SMTP verification, Email OTP login, optional OAuth2
  scanners/             # SAST orchestrator, public DAST engine, Verify-Fix comparison
  ai/                   # Bounded-context Ollama local AI analyst
  security/             # SSRF URL validator, safe archive extraction, rate limiter
  reports/              # PDF, JSON, and CSV report generators
templates/              # login.html, dashboard.html
static/                 # css/ and js/
tests/                  # Automated unit & integration tests
```

---

## Requirements

- **Python 3.10+**
- **Semgrep** (recommended SAST engine): `pip install semgrep`
- **Optional SAST tools:** `bandit`, `gitleaks`, `trivy`
- **Optional Archive tools (for `.7z` / `.rar`):** `7-Zip` (`7z`) or `UnRAR` (`unrar`)
- **Optional DAST:** OWASP ZAP running on `http://127.0.0.1:8080`
- **Local AI:** [Ollama](https://ollama.com/download) + a local model (e.g., `qwen2.5-coder:1.5b` or `qwen2.5-coder:3b`)
- **SMTP Account:** Any SMTP provider (e.g., Gmail App Password, Mailtrap, SendGrid, Outlook) for email verification & OTP login

---

## Setup & Installation

### 1. Clone & Create Virtual Environment

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install semgrep
```

**Windows (CMD):**
```cmd
python -m venv .venv
.venv\Scripts\activate.bat
pip install -r requirements.txt
pip install semgrep
```

**Windows (Git Bash) / macOS / Linux:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install semgrep
```

### 2. Install Ollama & Pull Model

- **Windows:** Download from https://ollama.com/download or run `winget install --id Ollama.Ollama`
- **macOS:** `brew install ollama`
- **Linux:** `curl -fsSL https://ollama.com/install.sh | sh`

Start Ollama and pull the model:
```bash
ollama serve
ollama pull qwen2.5-coder:1.5b
```

### 3. Install OWASP ZAP (Optional)

- **Windows:** `winget install --id ZAP.ZAP`
- **macOS:** `brew install --cask owasp-zap`
- **Linux:** Download from https://www.zaproxy.org/download/

If ZAP is not running, SecureCode AI automatically uses its built-in passive HTTP/TLS DAST analyzer.

### 4. Configure Environment Variables (`.env.example`)

Copy `.env.example` to `.env` (never commit `.env` or real credentials):

```bash
cp .env.example .env
```

Required for real email verification & OTP login:
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_USE_TLS`

Optional:
- `OLLAMA_BASE_URL` (default `http://127.0.0.1:11434`), `OLLAMA_MODEL` (default `qwen2.5-coder:1.5b`)
- `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`
- `ZAP_API_URL`, `ZAP_API_KEY`

---

## Running the Application

**Windows (PowerShell):**
```powershell
.\.venv\Scripts\python.exe app.py
```

**Windows (CMD):**
```cmd
.venv\Scripts\python.exe app.py
```

**macOS / Linux / Git Bash:**
```bash
python3 app.py
```

Open **http://127.0.0.1:5000** in your browser.

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```
