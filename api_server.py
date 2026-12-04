import os
import glob
import subprocess
from fastapi import FastAPI, UploadFile, File
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

HTML_UI = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><title>Agentic SOAR Workbench</title>
<style>
  * { box-sizing: border-box; font-family: 'Segoe UI', system-ui, sans-serif; }
  body { background: #090d16; color: #e2e8f0; margin: 0; padding: 24px; }
  .wrap { max-width: 1200px; margin: 0 auto; }
  header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 24px; }
  h1 { color: #34d399; margin: 0; font-size: 24px; }
  .sub { color: #94a3b8; font-size: 13px; margin-top: 4px; }
  .kpis { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 24px; }
  .kpi { background: #0f172a; border: 1px solid #1e293b; padding: 16px; border-radius: 12px; }
  .kpi-lbl { color: #94a3b8; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }
  .kpi-val { font-size: 28px; font-weight: 700; margin-top: 4px; }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
  .panel { background: #0f172a; border: 1px solid #1e293b; border-radius: 12px; padding: 20px; }
  .card { background: #020617; border: 1px solid #1e293b; border-radius: 8px; padding: 14px; margin-bottom: 12px; }
  .card-top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
  .fname { font-family: monospace; color: #34d399; font-size: 12px; }
  .badge { font-size: 11px; padding: 3px 8px; border-radius: 6px; background: rgba(245, 158, 11, 0.15); color: #fbbf24; }
  .badge.ok { background: rgba(16, 185, 129, 0.15); color: #34d399; }
  .badge.dim { background: #334155; color: #cbd5e1; }
  pre { white-space: pre-wrap; font-size: 12px; color: #cbd5e1; max-height: 180px; overflow-y: auto; background: #090d16; padding: 10px; border-radius: 6px; border: 1px solid #1e293b; }
  button, .upload-btn { background: #059669; color: #fff; border: none; padding: 8px 14px; border-radius: 6px; cursor: pointer; font-size: 12px; font-weight: 600; }
  button:hover, .upload-btn:hover { background: #10b981; }
  .btn-dim { background: #334155; margin-left: 8px; }
  .btn-dim:hover { background: #475569; }
  .drop { border: 2px dashed #334155; border-radius: 10px; padding: 28px; text-align: center; margin-bottom: 16px; }
  .upload-btn { background: #0284c7; display: inline-block; }
  .upload-btn:hover { background: #0ea5e9; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Agentic SOAR & SOC Analyst Workbench</h1>
      <div class="sub">Live Wazuh SIEM Triage + Autonomous Phishing Investigator</div>
    </div>
    <button onclick="loadReports()">Refresh SIEM Alerts</button>
  </header>

  <div class="kpis">
    <div class="kpi"><div class="kpi-lbl">Total SIEM Reports</div><div id="kpi-total" class="kpi-val">0</div></div>
    <div class="kpi"><div class="kpi-lbl">Pending SOAR Gate</div><div id="kpi-pending" class="kpi-val" style="color:#fbbf24">0</div></div>
    <div class="kpi"><div class="kpi-lbl">Approved Containments</div><div id="kpi-approved" class="kpi-val" style="color:#34d399">0</div></div>
  </div>

  <div class="grid">
    <section class="panel">
      <h2 style="color:#fbbf24;margin-top:0;font-size:17px">1. Live Wazuh SIEM Incident Reports</h2>
      <div id="reports-list" style="max-height:560px;overflow-y:auto"></div>
    </section>

    <section class="panel">
      <h2 style="color:#38bdf8;margin-top:0;font-size:17px">2. Phishing EML Autonomous Investigator</h2>
      <div class="drop">
        <input type="file" id="eml-file" accept=".eml" style="display:none" onchange="scanEml()">
        <label for="eml-file" class="upload-btn">Upload .eml Sample to Investigate</label>
        <div class="sub" style="margin-top:10px">Runs WHOIS Domain Age + VirusTotal + MITRE ATT&CK Agent</div>
      </div>
      <div id="phish-status" style="display:none;color:#fbbf24;font-size:13px;margin-bottom:10px">Investigating email with multi-tool AI agent...</div>
      <pre id="phish-result" style="display:none;max-height:420px"></pre>
    </section>
  </div>
</div>

<script>
let approvedCount = 0;
async function loadReports() {
  const res = await fetch('/api/wazuh-reports');
  const data = await res.json();
  const list = document.getElementById('reports-list');
  list.innerHTML = '';
  document.getElementById('kpi-total').innerText = data.reports.length;
  document.getElementById('kpi-pending').innerText = Math.max(0, data.reports.length - approvedCount);

  data.reports.forEach((r, idx) => {
    const card = document.createElement('div');
    card.className = 'card';
    card.innerHTML = `
      <div class="card-top">
        <span class="fname">${r.filename}</span>
        <span id="badge-${idx}" class="badge">Pending Review</span>
      </div>
      <pre>${r.content.replace(/</g, '&lt;')}</pre>
      <div>
        <button onclick="approve(${idx})">Approve SOAR Containment</button>
        <button class="btn-dim" onclick="dismiss(${idx})">Dismiss</button>
      </div>`;
    list.appendChild(card);
  });
}
function approve(i) {
  const b = document.getElementById('badge-' + i);
  if (b.innerText !== 'Containment Approved') { approvedCount++; }
  b.innerText = 'Containment Approved';
  b.className = 'badge ok';
  document.getElementById('kpi-approved').innerText = approvedCount;
  document.getElementById('kpi-pending').innerText = Math.max(0, parseInt(document.getElementById('kpi-total').innerText) - approvedCount);
}
function dismiss(i) {
  const b = document.getElementById('badge-' + i);
  b.innerText = 'Dismissed';
  b.className = 'badge dim';
}
async function scanEml() {
  const input = document.getElementById('eml-file');
  if (!input.files.length) return;
  const formData = new FormData();
  formData.append('file', input.files[0]);
  document.getElementById('phish-status').style.display = 'block';
  document.getElementById('phish-result').style.display = 'none';
  const res = await fetch('/api/scan-phishing', { method: 'POST', body: formData });
  const data = await res.json();
  document.getElementById('phish-status').style.display = 'none';
  const box = document.getElementById('phish-result');
  box.innerText = data.report;
  box.style.display = 'block';
}
loadReports();
</script>
</body>
</html>"""

@app.get("/", response_class=HTMLResponse)
def dashboard():
    return HTML_UI

@app.get("/api/wazuh-reports")
def get_wazuh_reports():
    reports = []
    for path in sorted(glob.glob(r"D:\ai-soc-platform\reports\*.md"), reverse=True):
        with open(path, "r", encoding="utf-8") as f:
            reports.append({"filename": os.path.basename(path), "content": f.read()})
    return {"reports": reports}

@app.post("/api/scan-phishing")
async def scan_phishing(file: UploadFile = File(...)):
    os.makedirs(r"D:\soc-portfolio\uploads", exist_ok=True)
    save_path = os.path.join(r"D:\soc-portfolio\uploads", file.filename)
    with open(save_path, "wb") as f:
        f.write(await file.read())
    subprocess.run(["python", r"D:\soc-portfolio\agent.py", save_path], cwd=r"D:\soc-portfolio")
    base_name = os.path.splitext(file.filename)[0]
    report_path = rf"D:\soc-portfolio\reports\{base_name}_report.md"
    if os.path.exists(report_path):
        with open(report_path, "r", encoding="utf-8") as r:
            return {"filename": file.filename, "report": r.read()}
    return {"filename": file.filename, "report": "Scan completed."}
