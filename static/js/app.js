let allFindings = [];
let scanHistory = [];
let selectedFinding = null;
let selectedFiles = [];
let activeDastScanId = null;

const themeBtn = document.getElementById("themeBtn");
if (localStorage.getItem("sc-theme") === "dark") document.body.classList.add("dark");
themeBtn.onclick = () => {
  document.body.classList.toggle("dark");
  localStorage.setItem("sc-theme", document.body.classList.contains("dark") ? "dark" : "light");
};

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, m => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;" }[m]));
}

function setMsg(el, text, isErr = false) {
  el.textContent = text || "";
  el.classList.toggle("err", Boolean(isErr));
}

function updateSelectedFiles(fileList) {
  selectedFiles = Array.from(fileList || []);
  if (!selectedFiles.length) {
    dropTitle.textContent = "Drop archives or source files here";
    dropSub.textContent = "Or click to select .zip, .rar, .7z, .tar, .tar.gz, or source files";
    return;
  }
  if (selectedFiles.length === 1) {
    dropTitle.textContent = selectedFiles[0].name;
    dropSub.textContent = `${Math.max(1, Math.round(selectedFiles[0].size / 1024))} KB · Ready to scan`;
  } else {
    const totalKb = Math.round(selectedFiles.reduce((a, f) => a + f.size, 0) / 1024);
    dropTitle.textContent = `${selectedFiles.length} files selected`;
    dropSub.textContent = `${totalKb} KB total · Ready to scan`;
  }
}

fileInput.onchange = () => updateSelectedFiles(fileInput.files);
folderInput.onchange = () => updateSelectedFiles(folderInput.files);
folderBtn.onclick = () => folderInput.click();
drop.ondragover = e => { e.preventDefault(); drop.style.borderColor = "#163b6d"; };
drop.ondragleave = () => { drop.style.borderColor = ""; };
drop.ondrop = e => {
  e.preventDefault();
  drop.style.borderColor = "";
  if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
    updateSelectedFiles(e.dataTransfer.files);
  }
};

function populateFilterOptions() {
  const scanners = [...new Set(allFindings.map(f => f.scanner).filter(Boolean))];
  const langs = [...new Set(allFindings.map(f => f.language).filter(Boolean))];
  const prevS = fScanner.value;
  const prevL = fLanguage.value;
  fScanner.innerHTML = `<option value="">All Scanners</option>` + scanners.map(s => `<option value="${esc(s)}">${esc(s)}</option>`).join("");
  fLanguage.innerHTML = `<option value="">All Languages</option>` + langs.map(l => `<option value="${esc(l)}">${esc(l)}</option>`).join("");
  fScanner.value = prevS;
  fLanguage.value = prevL;
}

function updateMetrics(findingsList) {
  const c = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  findingsList.forEach(f => {
    const sev = (f.severity || "MEDIUM").toUpperCase();
    c[sev] = (c[sev] || 0) + 1;
  });
  mTotal.textContent = findingsList.length;
  mCritical.textContent = c.CRITICAL;
  mHigh.textContent = c.HIGH;
  mMedium.textContent = c.MEDIUM;
  mLow.textContent = c.LOW;
  mInfo.textContent = c.INFO;
  mScore.textContent = findingsList.length
    ? Math.max(0, 100 - c.CRITICAL * 25 - c.HIGH * 10 - c.MEDIUM * 3 - c.LOW)
    : (scanHistory.length ? "100" : "--");
}

function renderFindings() {
  populateFilterOptions();
  updateMetrics(allFindings);

  const sevFilter = fSeverity.value;
  const scanFilter = fScanner.value;
  const langFilter = fLanguage.value;
  const statusFilter = fStatus.value;
  const q = (fSearch.value || "").trim().toLowerCase();

  const filtered = allFindings.filter(f => {
    if (sevFilter && (f.severity || "").toUpperCase() !== sevFilter) return false;
    if (scanFilter && f.scanner !== scanFilter) return false;
    if (langFilter && f.language !== langFilter) return false;
    if (statusFilter && (f.status || "Open") !== statusFilter) return false;
    if (q) {
      const hay = `${f.title} ${f.file} ${f.cwe} ${f.owasp} ${f.rule_id}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (!filtered.length) {
    findingsList.innerHTML = `<p class="muted">${allFindings.length ? "No findings match the active filters." : "Run a SAST or DAST scan to see findings."}</p>`;
    return;
  }

  findingsList.innerHTML = filtered.map(f => `
    <div class="finding" onclick="selectFinding('${esc(f.id)}')">
      <div class="sev ${esc(f.severity)}">${esc(f.severity)}</div>
      <div>
        <div class="finding-title">${esc(f.title)}</div>
        <div class="finding-meta">${esc(f.scanner)} · ${esc(f.file)}${f.line ? ":" + f.line : ""} ${f.cwe ? "· " + esc(f.cwe) : ""}</div>
      </div>
      <span class="pill">${esc(f.status || "Open")}</span>
      <button class="secondary" type="button" onclick="event.stopPropagation(); selectFinding('${esc(f.id)}', true)">Analyze</button>
    </div>
  `).join("");
}

[fSeverity, fScanner, fLanguage, fStatus].forEach(el => { el.onchange = renderFindings; });
fSearch.oninput = renderFindings;

function selectFinding(id, autoAnalyze = false) {
  const f = allFindings.find(x => x.id === id);
  if (!f) return;
  selectedFinding = f;
  detailTitle.textContent = f.title;
  detailMeta.textContent = `${f.severity} · ${f.scanner} · ${f.file}${f.line ? ":" + f.line : ""} · CWE: ${f.cwe || "N/A"} · OWASP: ${f.owasp || "N/A"}`;
  detailStatusSelect.value = f.status || "Open";
  analyzeBtn.disabled = false;

  detailEvidence.textContent =
    `Rule ID: ${f.rule_id || "N/A"}\n` +
    `Language: ${f.language || "N/A"} | Confidence: ${f.confidence || "Medium"}\n\n` +
    `Problem:\n${f.description || f.title}\n\n` +
    `Scanner Evidence:\n${f.evidence || "No snippet captured."}\n\n` +
    `Recommended Fix:\n${f.remediation || "Review and apply secure coding practices."}\n\n` +
    `Verification:\nUpload/rescan the updated project to verify the issue is fixed.`;

  aiText.textContent = f.ai_analysis || "Click 'Analyze with Ollama' to generate local AI explanation & safer code.";
  document.getElementById("details").scrollIntoView({ behavior: "smooth", block: "nearest" });
  if (autoAnalyze) analyzeSelected();
}

detailStatusSelect.onchange = async () => {
  if (!selectedFinding) return;
  const r = await fetch(`/api/findings/${encodeURIComponent(selectedFinding.id)}/status`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status: detailStatusSelect.value })
  });
  const d = await r.json();
  if (d.ok) {
    selectedFinding.status = d.status;
    renderFindings();
  }
};

async function analyzeSelected() {
  if (!selectedFinding) return;
  aiText.textContent = "Analyzing with local Ollama...";
  analyzeBtn.disabled = true;
  try {
    const r = await fetch("/api/ai/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ finding_id: selectedFinding.id })
    });
    const d = await r.json();
    if (d.ok) {
      selectedFinding.ai_analysis = d.text;
      aiText.textContent = d.text;
    } else {
      aiText.textContent = d.error || "AI analysis unavailable.";
    }
  } catch (e) {
    aiText.textContent = "Network error contacting AI endpoint.";
  } finally {
    analyzeBtn.disabled = false;
  }
}
analyzeBtn.onclick = analyzeSelected;

batchAiBtn.onclick = async () => {
  const ids = allFindings.slice(0, 5).map(f => f.id);
  if (!ids.length) return;
  aiText.textContent = `Running batch Ollama analysis on ${ids.length} findings...`;
  const r = await fetch("/api/ai/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ finding_ids: ids })
  });
  const d = await r.json();
  if (d.ok && Array.isArray(d.batch)) {
    d.batch.forEach(item => {
      const f = allFindings.find(x => x.id === item.finding_id);
      if (f && item.ok) f.ai_analysis = item.text;
    });
    const okCount = d.batch.filter(x => x.ok).length;
    aiText.textContent = `Batch analysis finished: ${okCount}/${d.batch.length} analyzed. Select a finding to view its result.`;
  } else {
    aiText.textContent = d.error || "Batch analysis failed.";
  }
};

function renderComparison(comp) {
  if (!comp) return;
  const s = comp.summary;
  const d = comp.details;
  const rows = [
    ...d.fixed.map(x => `<div><span class="badge FIXED">FIXED / NO LONGER DETECTED</span> <strong>${esc(x.title)}</strong> (${esc(x.file)})</div>`),
    ...d.still_present.map(x => `<div><span class="badge STILL">STILL PRESENT</span> <strong>${esc(x.title)}</strong> (${esc(x.file)})</div>`),
    ...d.new_findings.map(x => `<div><span class="badge NEW">NEW FINDING</span> <strong>${esc(x.title)}</strong> (${esc(x.file)})</div>`),
  ].join("");
  verifyBox.innerHTML = `
    <p><strong>Result: ${esc(s.verification_status)}</strong> — Fixed: ${s.fixed_count} | Still Present: ${s.still_present_count} | New: ${s.new_finding_count}</p>
    <div style="display:grid;gap:6px">${rows || "No differences detected."}</div>
  `;
}

function renderHistory() {
  if (!scanHistory.length) {
    historyBody.innerHTML = `<tr><td colspan="8" class="muted">No scans recorded yet.</td></tr>`;
    return;
  }
  historyBody.innerHTML = scanHistory.map(s => `
    <tr>
      <td><strong>${esc(s.target_url || s.project_name)}</strong>${s.demo_mode ? ' <span class="badge NEW">DEMO MODE</span>' : ""}</td>
      <td>${esc(s.scan_type)}</td>
      <td>${esc(s.scanner)}</td>
      <td>${esc(s.security_score)}/100</td>
      <td>${esc(s.finding_count)}</td>
      <td>${esc(s.verification_status)}</td>
      <td>${esc(String(s.created_at).slice(0, 19).replace("T", " "))}</td>
      <td>
        <button class="secondary" type="button" onclick="loadScan('${esc(s.id)}')">View</button>
        <button class="danger" type="button" onclick="deleteScan('${esc(s.id)}')">Delete</button>
      </td>
    </tr>
  `).join("");
}

async function loadScan(scanId) {
  const r = await fetch(`/api/scans/${encodeURIComponent(scanId)}`);
  const d = await r.json();
  if (d.ok && d.scan) {
    allFindings = d.scan.findings || [];
    renderFindings();
    document.getElementById("findings").scrollIntoView({ behavior: "smooth" });
  }
}

async function deleteScan(scanId) {
  const r = await fetch(`/api/scans/${encodeURIComponent(scanId)}`, { method: "DELETE" });
  if (r.ok) await refreshDashboard();
}

scanBtn.onclick = async () => {
  const demo = demoModeCheck.checked;
  if (!selectedFiles.length && !demo) {
    setMsg(scanMsg, "Select an archive, source files, or a folder (or enable DEMO MODE).", true);
    return;
  }
  const fd = new FormData();
  selectedFiles.forEach(f => fd.append("files", f, f.webkitRelativePath || f.name));
  if (projectName.value.trim()) fd.append("project_name", projectName.value.trim());
  if (demo) fd.append("demo_mode", "true");

  setMsg(scanMsg, "Uploading and running SAST scanners...");
  scanBtn.disabled = true;
  try {
    const r = await fetch("/api/sast/scan", { method: "POST", body: fd });
    const d = await r.json();
    if (d.ok) {
      setMsg(scanMsg, `${d.scanner}: ${d.status}`, Boolean(d.scanner_missing));
      if (d.comparison) renderComparison(d.comparison);
      await refreshDashboard();
    } else {
      setMsg(scanMsg, d.error || "SAST scan failed.", true);
    }
  } catch (e) {
    setMsg(scanMsg, "Upload failed or connection interrupted.", true);
  } finally {
    scanBtn.disabled = false;
  }
};

webBtn.onclick = async () => {
  if (!authConfirmCheck.checked) {
    setMsg(webMsg, "Please confirm authorization before starting a DAST scan.", true);
    return;
  }
  activeDastScanId = Math.random().toString(16).slice(2, 14);
  setMsg(webMsg, "Running authorized public DAST scan...");
  dastMeta.textContent = "";
  webBtn.disabled = true;
  cancelDastBtn.classList.remove("hidden");
  try {
    const r = await fetch("/api/dast/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: webUrl.value, authorized: true, scan_id: activeDastScanId })
    });
    const d = await r.json();
    if (d.ok) {
      setMsg(webMsg, `${d.scanner} — ${d.status} (${d.finding_count} findings)`);
      dastMeta.textContent = `Target: ${d.target_url} · Duration: ${d.duration_ms} ms · Requests: ${d.requests_performed}`;
      await refreshDashboard();
    } else {
      setMsg(webMsg, d.error || "DAST scan failed.", true);
    }
  } catch (e) {
    setMsg(webMsg, "DAST request failed or timed out.", true);
  } finally {
    webBtn.disabled = false;
    cancelDastBtn.classList.add("hidden");
    activeDastScanId = null;
  }
};

cancelDastBtn.onclick = async () => {
  if (!activeDastScanId) return;
  await fetch(`/api/dast/cancel/${encodeURIComponent(activeDastScanId)}`, { method: "POST" });
  setMsg(webMsg, "Cancellation requested...");
};

verifyBtn.onclick = async () => {
  const latestSast = scanHistory.find(s => s.scan_type === "SAST");
  if (!latestSast) {
    verifyBox.textContent = "Run at least two SAST scans to compare.";
    return;
  }
  const r = await fetch(`/api/scans/${encodeURIComponent(latestSast.id)}/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({})
  });
  const d = await r.json();
  if (d.ok) renderComparison(d.comparison);
  else verifyBox.textContent = d.error || "Comparison unavailable.";
};

async function loadSystemStatus() {
  try {
    const r = await fetch("/api/system/status");
    const d = await r.json();
    if (!d.ok) return;
    const sastList = Object.entries(d.sast_scanners).filter(([, v]) => v).map(([k]) => k);
    const pills = [
      `<span class="pill ${sastList.length ? "ok" : "warn"}">SAST: ${sastList.length ? esc(sastList.join(", ")) : "None installed"}</span>`,
      `<span class="pill ${d.ollama.available ? "ok" : "warn"}">Ollama: ${d.ollama.available ? (d.ollama.model_ready ? "Ready" : "Model missing") : "Offline"}</span>`,
      `<span class="pill ${d.smtp_configured ? "ok" : "warn"}">SMTP: ${d.smtp_configured ? "Configured" : "Not configured"}</span>`
    ];
    statusBar.innerHTML = pills.join("");
  } catch (_) {}
}

async function refreshDashboard() {
  const r = await fetch("/api/scans");
  const d = await r.json();
  if (d.ok) {
    scanHistory = d.scans || [];
    allFindings = d.findings || [];
    renderFindings();
    renderHistory();
  }
}

loadSystemStatus();
refreshDashboard();
