import streamlit as st
import pandas as pd
import json
from datetime import datetime

st.set_page_config(page_title="SecureCode AI", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.stApp{background:linear-gradient(135deg,#f7fbff,#edf4ff,#fff)}
[data-testid="stSidebar"]{background:#0b1730}
[data-testid="stSidebar"] *{color:white!important}
.hero{background:linear-gradient(135deg,#071a3a,#123c75);padding:28px;border-radius:18px;color:white;margin-bottom:20px}
.card{background:white;border:1px solid #dce7f5;border-radius:15px;padding:18px;box-shadow:0 5px 18px rgba(12,44,88,.08);margin-bottom:12px}
.badge{display:inline-block;padding:4px 9px;border-radius:15px;font-size:12px;font-weight:700}
.high{background:#fff0d5;color:#8a4b00}.medium{background:#fff8cc;color:#735d00}.low{background:#e4f5e8;color:#176b2c}
</style>
""",unsafe_allow_html=True)

F=[
{"id":"SAST-001","source":"Semgrep / SAST","severity":"High","title":"Potential unsafe input handling","location":"app/routes.py:42","category":"Injection","explanation":"User-controlled input reaches a sensitive operation without enough validation.","fix":"Validate input and use safer APIs or parameterized operations."},
{"id":"SAST-002","source":"Semgrep / SAST","severity":"Medium","title":"Hard-coded configuration value","location":"config.py:18","category":"Configuration","explanation":"An environment-specific or sensitive value appears directly in source code.","fix":"Move configuration and secrets to protected environment variables or a secret manager."},
{"id":"SAST-003","source":"Semgrep / SAST","severity":"Low","title":"Missing input length validation","location":"forms.py:27","category":"Input Validation","explanation":"An input field does not clearly enforce a reasonable length limit.","fix":"Add server-side length limits and reject unexpected input."},
{"id":"DAST-001","source":"OWASP ZAP / DAST","severity":"High","title":"Missing security response header","location":"https://demo.local/login","category":"Web Security","explanation":"The running application appears to be missing a useful browser security control in its response headers.","fix":"Review the application's security-header configuration."},
{"id":"DAST-002","source":"OWASP ZAP / DAST","severity":"Medium","title":"Session cookie configuration needs review","location":"https://demo.local/account","category":"Authentication","explanation":"Session cookie settings may not use all recommended security attributes.","fix":"Review Secure, HttpOnly and SameSite settings."},
{"id":"DAST-003","source":"OWASP ZAP / DAST","severity":"Low","title":"Informational server detail","location":"https://demo.local/","category":"Information Exposure","explanation":"The response reveals information that may help identify the technology stack.","fix":"Minimize unnecessary technology disclosure."}
]

def score(x):
    return max(0,100-sum({"High":15,"Medium":8,"Low":2,"Critical":25}[i["severity"]] for i in x))

st.markdown('<div class="hero"><h1>🛡️ SecureCode AI</h1><p>Intelligent security assistance for source code and running applications</p></div>',unsafe_allow_html=True)
page=st.sidebar.radio("Navigation",["Overview","Run Security Scan","Findings","How It Works","About"])

if page=="Overview":
    st.subheader("Security Overview")
    a,b,c,d=st.columns(4)
    a.metric("Total Findings",len(F)); b.metric("High",sum(x["severity"]=="High" for x in F)); c.metric("Medium",sum(x["severity"]=="Medium" for x in F)); d.metric("Security Score",f"{score(F)}/100")
    st.markdown('<div class="card"><b>Problem:</b> security testing can be time-consuming, reports can be technical, and private source code may not be suitable for online AI analysis.<br><br><b>Proposed answer:</b> combine SAST + DAST, automate the workflow, use local AI assistance, and present one understandable dashboard.</div>',unsafe_allow_html=True)
    st.subheader("Target users")
    cols=st.columns(4)
    for col,t,desc in zip(cols,["Developers","Startups","SMBs","Security Teams"],["Find issues earlier","Security assistance with limited resources","Reduce repetitive security work","Centralize findings"]):
        col.markdown(f'<div class="card"><b>{t}</b><br>{desc}</div>',unsafe_allow_html=True)

elif page=="Run Security Scan":
    st.subheader("Run Prototype Security Scan")
    st.info("This hackathon prototype demonstrates the intended product workflow with controlled sample findings. Real Semgrep/ZAP/Ollama integrations are the next implementation stage.")
    code=st.text_area("Source code / project input","Paste a small code sample here...",height=120)
    url=st.text_input("Authorized running application URL (optional)","https://demo.local")
    x,y=st.columns(2); sast=x.checkbox("Run SAST — Semgrep",True); dast=y.checkbox("Run DAST — OWASP ZAP",True)
    if st.button("🚀 Start Security Scan",type="primary",use_container_width=True):
        r=([i for i in F if "SAST" in i["source"]] if sast else [])+([i for i in F if "DAST" in i["source"]] if dast else [])
        st.session_state["results"]=r
        st.success(f"Prototype scan completed — {len(r)} findings")
        st.dataframe(pd.DataFrame(r)[["id","source","severity","title","category"]],use_container_width=True,hide_index=True)
        st.subheader("AI-assisted interpretation")
        for i in r:
            st.markdown(f'<div class="card"><span class="badge {i["severity"].lower()}">{i["severity"]}</span><h4>{i["title"]}</h4><b>Why it matters:</b> {i["explanation"]}<br><br><b>Suggested remediation:</b> {i["fix"]}</div>',unsafe_allow_html=True)

elif page=="Findings":
    st.subheader("Unified Vulnerability Findings")
    r=st.session_state.get("results",F)
    q=st.text_input("🔎 Search")
    sev=st.selectbox("Severity",["All","Critical","High","Medium","Low"])
    if q:r=[i for i in r if q.lower() in json.dumps(i).lower()]
    if sev!="All":r=[i for i in r if i["severity"]==sev]
    st.write(f"Showing {len(r)} finding(s).")
    for i in r:
        with st.expander(f'{i["id"]} — {i["title"]} — {i["severity"]}'):
            st.write(f'**Source:** {i["source"]}'); st.write(f'**Location:** {i["location"]}'); st.write(f'**Category:** {i["category"]}')
            st.write(f'**Explanation:** {i["explanation"]}'); st.write(f'**Suggested remediation:** {i["fix"]}')
    if r:
        st.download_button("⬇️ Download JSON Report",json.dumps({"product":"SecureCode AI","generated_at":datetime.now().isoformat(),"findings":r},indent=2),"securecode_ai_report.json","application/json")

elif page=="How It Works":
    st.subheader("Proposed Solution Approach")
    steps=[("1","Source Code","Developer provides project source code."),("2","SAST — Semgrep","Analyzes source code without running it."),("3","DAST — OWASP ZAP","Tests the authorized running application."),("4","Python Automation","Combines scanner results."),("5","Local AI — Ollama","Proposed local AI layer explains and prioritizes findings."),("6","Dashboard","Shows severity, explanation and suggested remediation.")]
    for n,t,dsc in steps: st.markdown(f'<div class="card"><b>{n}. {t}</b><br>{dsc}</div>',unsafe_allow_html=True)

else:
    st.subheader("About SecureCode AI")
    st.markdown('<div class="card"><h3>One-line idea</h3>SecureCode AI is a proposed intelligent security assistant that combines SAST and DAST, automates result collection, uses local AI to explain findings, and presents them in one dashboard.</div>',unsafe_allow_html=True)
    st.warning("This prototype does not guarantee complete security. Findings and remediation suggestions should be reviewed and validated.")
