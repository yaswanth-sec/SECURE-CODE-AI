"""Local Ollama AI analyst with bounded context and strict evidence separation."""

import json
import requests

from backend.config import Config


def check_ollama_status():
    """Return dict describing Ollama reachability and whether configured model is present."""
    try:
        resp = requests.get(f"{Config.OLLAMA_BASE_URL}/api/tags", timeout=2)
        if not resp.ok:
            return {"available": False, "model_ready": False, "error": f"HTTP {resp.status_code}"}
        models = [m.get("name", "") for m in resp.json().get("models", [])]
        model_ready = any(
            Config.OLLAMA_MODEL == m or m.startswith(Config.OLLAMA_MODEL + ":") or Config.OLLAMA_MODEL.split(":")[0] == m.split(":")[0]
            for m in models
        )
        return {"available": True, "model_ready": model_ready, "models": models}
    except Exception as exc:
        return {"available": False, "model_ready": False, "error": type(exc).__name__}


def analyze_finding_with_ollama(finding):
    """Send ONLY the finding metadata and bounded code/header evidence to local Ollama."""
    if not finding or not (finding.get("title") or finding.get("rule_id")):
        return {
            "ok": False,
            "error": "No scanner finding provided. AI analysis requires verified scanner evidence.",
        }

    evidence = str(finding.get("evidence") or "")[: Config.MAX_AI_CONTEXT_CHARS]
    if not evidence.strip():
        evidence = "No raw code snippet captured; rely only on the scanner title and location below."

    payload_context = {
        "rule_id": finding.get("rule_id", ""),
        "title": finding.get("title", ""),
        "severity": finding.get("severity", ""),
        "scanner": finding.get("scanner", ""),
        "cwe": finding.get("cwe", ""),
        "owasp": finding.get("owasp", ""),
        "file": finding.get("file", ""),
        "line": finding.get("line", 0),
        "confidence": finding.get("confidence", "Medium"),
        "scanner_evidence": evidence,
    }

    prompt = (
        "You are a defensive application-security analyst. Analyze ONLY the verified scanner finding below.\n"
        "STRICT RULES:\n"
        "- Do NOT claim any new vulnerability exists beyond the scanner evidence.\n"
        "- Do NOT provide offensive exploit payloads or attack instructions.\n"
        "- Clearly separate SCANNER EVIDENCE, AI ANALYSIS, and AI RECOMMENDATION.\n\n"
        "Respond using these exact headings:\n"
        "1. Vulnerability Name\n"
        "2. Simple Explanation\n"
        "3. Why It Matters\n"
        "4. Severity / CWE / OWASP\n"
        "5. Affected File & Line\n"
        "6. SCANNER EVIDENCE (Code/Header Context)\n"
        "7. AI RECOMMENDATION — Recommended Fix\n"
        "8. Safer Corrected-Code Example\n"
        "9. Verification Steps\n"
        "10. Confidence Level\n\n"
        f"Finding JSON:\n{json.dumps(payload_context, indent=2)}"
    )

    try:
        resp = requests.post(
            f"{Config.OLLAMA_BASE_URL}/api/generate",
            json={"model": Config.OLLAMA_MODEL, "prompt": prompt, "stream": False},
            timeout=Config.OLLAMA_TIMEOUT,
        )
        if resp.status_code == 404:
            return {
                "ok": False,
                "error": (
                    f"Configured Ollama model '{Config.OLLAMA_MODEL}' is not installed. "
                    f"Run: ollama pull {Config.OLLAMA_MODEL}"
                ),
            }
        resp.raise_for_status()
        ai_text = (resp.json().get("response") or "").strip()
        formatted = (
            f"=== SCANNER EVIDENCE ({finding.get('scanner', 'Scanner')}) ===\n"
            f"File: {finding.get('file', '')} (Line {finding.get('line', 0)})\n"
            f"{evidence}\n\n"
            f"=== AI ANALYSIS ({Config.OLLAMA_MODEL}) ===\n"
            f"{ai_text}"
        )
        return {"ok": True, "text": formatted, "model": Config.OLLAMA_MODEL}
    except requests.exceptions.ConnectionError:
        return {
            "ok": False,
            "error": (
                f"Local Ollama is not running at {Config.OLLAMA_BASE_URL}. "
                "Start Ollama (`ollama serve`) and ensure the configured model is pulled."
            ),
        }
    except requests.exceptions.Timeout:
        return {"ok": False, "error": "Ollama analysis timed out. Try analyzing one finding at a time."}
    except Exception as exc:
        return {"ok": False, "error": f"Ollama error: {type(exc).__name__}"}
