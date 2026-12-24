# SecureCode AI — Hackathon Prototype

A working interactive prototype demonstrating the proposed workflow:
Source Code + Running App -> SAST (Semgrep concept) + DAST (OWASP ZAP concept) -> Python automation -> Local AI (Ollama concept) -> Severity + Explanation + Suggested Remediation -> Dashboard.

## Run
Python 3.10+:
`pip install -r requirements.txt`
`streamlit run app.py`

This prototype intentionally uses controlled demonstration findings for the hackathon concept stage. It does not claim to be a complete scanner. Real Semgrep, OWASP ZAP and Ollama integrations are the next implementation stage.

## Target users
Developers, startups, small/medium businesses, security teams and cybersecurity learners.

## Value
Find -> Prioritize -> Explain -> Suggest -> Report
