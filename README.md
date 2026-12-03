# AI-Augmented & Autonomous SOC Alert Triage Platform

A home-lab SOC platform built on **Wazuh SIEM (`v4.14.8`) + Sysmon + Autonomous AI Agents** that evolves from deterministic local alert triage (`triage.py` + Ollama) into a **real-time tool-calling SOC Investigator (`soc_agent.py` + Gemini + AbuseIPDB + Cross-Project Phishing IOCs)**. Includes a fully investigated multi-stage external attack chain and a custom Wazuh detection rule written to close a real Sysmon persistence gap.

> **Lab environment:** All attacks were simulated against systems I own on an isolated private network, with no real victims involved.

---

## What's in This Repo

| File / Folder | What It Is |
| :--- | :--- |
| **`soc_agent.py`** | **Real-Time Autonomous SOC Agent:** Streams live high-severity alerts (`rule.level >= 7`) from Wazuh's `alerts.json` over SSH, invokes threat-intel tools, maps MITRE ATT&CK, and generates live SOAR incident reports (`reports/live_alert_*.md`). |
| **`soc_tools.py`** | **Agent Threat-Intel Tools:** Queries **AbuseIPDB API v2** for external IP reputation (filtering out RFC1918 private IPs) and cross-correlates indicators against IOCs exported by my [Phishing Investigation Lab](https://github.com). |
| **`triage.py`** | **Offline Deterministic Baseline:** Reads sanitized Wazuh alerts (`alert1.json`, `alert3.json`), applies deterministic checks to decide a verdict, uses a local LLM (`Llama 3.2 3B` via Ollama) to explain it, and records the analyst's final decision. |
| **`detection-rules/schtasks-persistence-rule.xml`** | Custom Wazuh rule engineered after discovering a real detection gap for scheduled task persistence (`schtasks.exe /create`, MITRE `T1053.005`). |
| **`incident-report-lab2.md`** | Full investigation of a simulated external attack: reconnaissance → SSH brute force → successful breach → post-compromise discovery. |
| **`reports/`** | Generated Markdown triage reports from both offline tests (`alert1_triage.md`, `alert3_triage.md`) and live SIEM streaming (`live_alert_*.md`). |
| **`learning-log.md`** | Engineering notes documenting false-positive/false-negative failure modes and iterative fixes. |

---

## Architecture: Two-Tier Triage Workflow

### Mode 1: Real-Time Autonomous SOC Agent (`soc_agent.py`)
```text
Live Wazuh SIEM (/var/ossec/logs/alerts/alerts.json)
    └──> Real-Time SSH Streamer (Paramiko)
            └──> Filter: High-Severity Alerts (rule.level >= 7)
                    └──> Autonomous SOC Analyst Agent (gemini-3.5-flash-lite)
                            ├──> Tool 1: Live IP Reputation (AbuseIPDB API v2)
                            ├──> Tool 2: Cross-Project Phishing IOC Correlation (*_iocs.json)
                            ├──> MITRE ATT&CK Mapping & SOAR Containment Recommendation
                            └──> Saved Report: reports/live_alert_<id>.md
```

### Mode 2: Offline Deterministic Baseline (`triage.py`)
```text
Wazuh Alert JSON ─> Deterministic Rule Verdict ─> Local LLM Explanation (Ollama) ─> Human Analyst Decision ─> Markdown Report
```

**Engineering Takeaway (Deterministic + Tool-Grounded AI):** Early versions let a small local LLM guess verdicts directly, causing both false positives (invented evidence) and false negatives. Separating deterministic rules from AI reasoning—and grounding the live agent with real threat-intelligence APIs (**AbuseIPDB** + local **Phishing IOC feeds**)—eliminates hallucinations while automating Tier-1/Tier-2 enrichment.

---

## Real Lab Findings

### 1. Detection Engineering: Closing a Scheduled Task Persistence Gap
While testing Windows persistence techniques (`schtasks.exe /create`), Sysmon logged the process creation event (`Event ID 1`), but no default Wazuh rule fired—a real detection gap. I wrote and validated a custom rule (`detection-rules/schtasks-persistence-rule.xml`) mapped to **MITRE ATT&CK `T1053.005`** and confirmed it triggered on a live test.

### 2. Full Attacker Kill-Chain Investigation (`incident-report-lab2.md`)
Using a second device on an isolated network as an external attacker against the lab's Wazuh server:
* **Reconnaissance (`nmap` ping sweep & port scan):** Not detected (host-based SIEM lacks network-level visibility without an IDS like Suricata).
* **SSH Brute-Force (17 failed logins):** Detected — **MITRE `T1110`**.
* **Successful Breach:** Detected — **MITRE `T1078`** *(notably logged at a lower severity level than the failed attempts preceding it—demonstrating how alert severity alone can mislead triage)*.
* **Post-Compromise Discovery (`whoami`, `id`, `/etc/passwd`, failed `sudo -l`):** Observed and documented; privilege escalation blocked.

---

## Setup & Usage

### Option A: Run the Live Autonomous Wazuh Agent
1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Create a `.env` file (ignored by Git via `.gitignore`):
   ```env
   GEMINI_API_KEY=your_google_ai_studio_key
   ABUSEIPDB_API_KEY=your_abuseipdb_key
   WAZUH_HOST=127.0.0.1
   WAZUH_PORT=2222
   WAZUH_USER=wazuh-user
   WAZUH_PASS=your_wazuh_ssh_password
   ```
3. Start real-time SIEM alert streaming & AI triage:
   ```bash
   python soc_agent.py
   ```

### Option B: Run the Offline Local LLM Baseline
```bash
ollama pull llama3.2:3b
pip install ollama
python triage.py alert1.json alert3.json
```

---

## Future Roadmap
* **Suricata Network IDS Integration:** Close the network reconnaissance detection gap (`nmap` scans) and feed Suricata EVE JSON alerts into `soc_agent.py`.
* **Automated Active Response Execution:** Connect human-approved SOAR containment actions directly to Wazuh's Active Response API.
* **Web Analyst Workbench:** Wrap live alert streams, threat-intel scores, and SOAR approval buttons in a visual dashboard using Dyad.
