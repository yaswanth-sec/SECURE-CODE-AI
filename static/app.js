let findings = [];
let activeFilter = "ALL";
const themeBtn = document.getElementById("themeBtn");
if (localStorage.getItem("sc-theme") === "dark") document.body.classList.add("dark");
themeBtn.onclick = () => {
  document.body.classList.toggle("dark");
  localStorage.setItem("sc-theme", document.body.classList.contains("dark") ? "dark" : "light");
};

function esc(s) {
  return String(s).replace(/[&<>"']/g, m => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;" }[m]));
}

function render() {
  const c = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  findings.forEach(f => {
    const sev = (f.severity || "MEDIUM").toUpperCase();
    c[sev] = (c[sev] || 0) + 1;
  });
  critical.textContent = c.CRITICAL || 0;
  high.textContent = c.HIGH || 0;
  medium.textContent = c.MEDIUM || 0;
  low.textContent = c.LOW || 0;
  score.textContent = findings.length
    ? Math.max(0, 100 - (c.CRITICAL || 0) * 25 - (c.HIGH || 0) * 10 - (c.MEDIUM || 0) * 3 - (c.LOW || 0))
    : "--";

  const visible = findings.map((f, idx) => ({ f, idx })).filter(({ f }) => {
    if (activeFilter === "ALL") return true;
    return String(f.source || "").toUpperCase().includes(activeFilter);
  });

  if (!visible.length) {
    findingsList.innerHTML = `<p class="muted">${findings.length ? "No findings match this filter." : "Run a scan to see findings."}</p>`;
    return;
  }

  findingsList.innerHTML = visible.map(({ f, idx }) => `
    <div class="finding">
      <div class="sev ${esc(f.severity || "MEDIUM")}">${esc(f.severity || "MEDIUM")}</div>
      <div>
        <div class="finding-title">${esc(f.title || "Security finding")}</div>
        <div class="finding-meta">${esc(f.source || "Scanner")} · ${esc(f.file || "")}${f.line ? ":" + f.line : ""}</div>
      </div>
      <button class="analyze" onclick="analyze(${idx})">Analyze</button>
    </div>
  `).join("");
}

document.querySelectorAll(".filter").forEach(btn => {
  btn.onclick = () => {
    document.querySelectorAll(".filter").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    activeFilter = btn.dataset.filter;
    render();
  };
});

const dropZone = document.getElementById("drop");
const dropTitle = dropZone.querySelector("strong");
const dropSub = dropZone.querySelector("span");
let droppedFile = null;

function setSelectedZip(file) {
  droppedFile = file || null;
  if (file) {
    dropTitle.textContent = file.name;
    dropSub.textContent = `${Math.max(1, Math.round(file.size / 1024))} KB · Ready to scan`;
  } else {
    dropTitle.textContent = "Choose project ZIP";
    dropSub.textContent = "Entire source project · ZIP only";
  }
}

zipInput.onchange = () => setSelectedZip(zipInput.files[0]);
dropZone.ondragover = e => { e.preventDefault(); dropZone.style.borderColor = "#163b6d"; };
dropZone.ondragleave = () => { dropZone.style.borderColor = ""; };
dropZone.ondrop = e => {
  e.preventDefault();
  dropZone.style.borderColor = "";
  const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
  if (file) setSelectedZip(file);
};

scanBtn.onclick = async () => {
  const f = zipInput.files[0] || droppedFile;
  const gh = (githubUrl.value || "").trim();
  if (!f && !gh) { scanMsg.textContent = "Choose a project ZIP or enter a GitHub repo URL."; return; }
  const fd = new FormData();
  if (gh) {
    fd.append("github_url", gh);
    scanMsg.textContent = "Cloning GitHub repository and running SAST...";
  } else {
    if (!f.name.toLowerCase().endsWith(".zip")) { scanMsg.textContent = "Only .zip project archives are accepted."; return; }
    fd.append("project_zip", f);
    scanMsg.textContent = "Uploading, extracting and scanning the complete project...";
  }
  scanBtn.disabled = true;
  try {
    const r = await fetch("/api/source-scan", { method: "POST", body: fd });
    const d = await r.json();
    if (d.ok) {
      findings = d.findings || [];
      render();
      scanMsg.textContent = d.message + " " + d.status;
    } else {
      scanMsg.textContent = d.error || "Scan failed.";
    }
  } catch (err) {
    scanMsg.textContent = "Upload/scan error: " + (err.message || "Network error");
  } finally {
    scanBtn.disabled = false;
  }
};

webBtn.onclick = async () => {
  webMsg.textContent = "Connecting...";
  const r = await fetch("/api/web-scan", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: webUrl.value })
  });
  const d = await r.json();
  if (d.ok) {
    findings = d.findings || [];
    render();
    webMsg.textContent = d.message;
  } else {
    webMsg.textContent = d.error || "DAST failed.";
  }
};

clearBtn.onclick = async () => {
  const r = await fetch("/api/scans/clear", { method: "POST" });
  const d = await r.json();
  if (d.ok) {
    findings = [];
    render();
    aiText.textContent = "Select a finding and choose Analyze.";
  }
};

async function analyze(i) {
  aiText.textContent = "Analyzing finding...";
  aiText.scrollIntoView({ behavior: "smooth", block: "nearest" });
  const r = await fetch("/api/ai", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ finding: findings[i] })
  });
  const d = await r.json();
  aiText.textContent = d.text || d.error || "No response.";
}

(async () => {
  try {
    const r = await fetch("/api/scans");
    const d = await r.json();
    if (d.ok && Array.isArray(d.findings)) {
      findings = d.findings;
      render();
    }
  } catch (_) {}
})();
