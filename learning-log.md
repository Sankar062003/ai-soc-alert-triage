# SOC Learning Log

## Lab 1: Windows Persistence Detection Gap
- **What I did:** Ran discovery commands (`whoami`, `net user`) and created a scheduled task (`schtasks.exe /create`) on my Windows 11 PC.
- **What Sysmon recorded:** Sysmon Event ID 1 logged `schtasks.exe /create` with its parent shell (`powershell.exe` / `cmd.exe`) and user account.
- **What Wazuh missed & how I fixed it:** Default Wazuh rules did not alert on `schtasks.exe /create`. I wrote a custom rule (`detection-rules/schtasks-persistence-rule.xml`, MITRE `T1053.005`) and verified it fired on a live test.
- **The 5 questions (schtasks alert):**
  1. **What happened:** A new Windows scheduled task was created (`T1053.005`).
  2. **Who did it:** The active Windows user logged by Sysmon.
  3. **What launched it:** `powershell.exe` / `cmd.exe` (`ParentImage`).
  4. **What else happened:** Host discovery commands ran right before task creation.
  5. **Is it normal:** No — manual `schtasks.exe /create` outside admin maintenance is suspicious.
- **What I learned:** Even when Sysmon captures an attack, the SIEM stays silent without a matching detection rule.

---

## Lab 2: Network Recon vs. Host SIEM Visibility
- **What I did:** Ran `nmap -sn` (ping sweep) and `nmap -sV` (port scan) against the Wazuh VM from my phone over a hotspot, followed by SSH login attempts.
- **What Wazuh recorded:** Failed SSH logins triggered brute-force alerts (`T1110`).
- **What was missed & why:** `nmap` scans produced zero alerts because Wazuh is a host-based SIEM (log-based), not a network IDS like Suricata.
- **What I learned:** Host logs catch failed logins; network IDS tools are required to catch port scans before login attempts start.

---

## Lab 3: Live Mobile SSH Brute Force & Autonomous SOAR Triage
- **What I did:**
  1. Opened VirtualBox NAT port `2222` (`0.0.0.0:2222 -> 22`) and added a temporary Windows Firewall rule (`TEMP-Wazuh-SSH-2222`), then deleted the firewall rule right after testing.
  2. Used **Termux** + `sshpass` on my Android phone (`192.168.149.166`) to run rapid password-only SSH brute-force attempts against `phone_attacker@192.168.149.42`.
- **What happened & how I fixed a detection gap:**
  - Wazuh logged each failed attempt as **Rule `5710`** (non-existent user, **Level 5**), which stayed below `soc_agent.py`'s `level >= 7` filter for short 6-attempt bursts.
  - I wrote custom correlation rule **`100105`** (`detection-rules/ssh-bruteforce-rule.xml`) to escalate **5+ failed logins from the same IP within 120s** to **Level 10 (`T1110`)**, validated it with `wazuh-analysisd -t`, and restarted `soc_agent.py`.
- **End-to-end result:** `soc_agent.py` caught Rule `100105` live over SSH, skipped AbuseIPDB for private LAN IP `192.168.149.166`, saved `reports/live_alert_1796831604.200005.md`, and synced it to the **AEGIS SOAR** dashboard.
- **What I learned:** Restarting `wazuh-manager` rotates `alerts.json` (requiring `soc_agent.py` to reconnect), and custom correlation thresholds turn noisy Level 5 events into actionable Level 10 SOAR incidents.