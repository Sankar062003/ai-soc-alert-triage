# SOC Learning Log

## Lab 1: Discovery and persistence on my own PC
- **What I did:** Simulated Windows endpoint discovery (`whoami`, `net user`, `ipconfig`) and scheduled task persistence (`schtasks.exe /create`) on my Windows 11 host monitored by Sysmon and the Wazuh agent.
- **What Sysmon recorded:** Sysmon Event ID 1 (Process Creation) captured the full execution telemetry for `schtasks.exe`, including `Image`, `CommandLine` (`/create`), `ParentImage` (`powershell.exe` / `cmd.exe`), `User`, and `UtcTime`.
- **What Wazuh alerted on (and what it missed):** Wazuh ingested the Sysmon EventChannel log (`Microsoft-Windows-Sysmon/Operational`), **but no default rule alerted on `schtasks.exe /create`** — a real detection gap. I engineered and validated a custom detection rule (`detection-rules/schtasks-persistence-rule.xml`, mapped to MITRE ATT&CK `T1053.005`) to close the gap.
- **The 5 questions, answered for the schtasks alert:**
  1. **What happened:** A new Windows Scheduled Task was created via `schtasks.exe /create` (`T1053.005` — Scheduled Task/Job) to establish persistence.
  2. **Who did it:** The active Windows user account recorded in the Sysmon `User` field.
  3. **What launched it:** The parent shell process (`ParentImage`, e.g., `powershell.exe` or `cmd.exe`) invoked during the simulation.
  4. **What else happened:** Preceding host discovery commands (`whoami`, system/network enumeration) in the same process tree before task registration.
  5. **Is it normal:** **No** — user-initiated `schtasks.exe /create` outside scheduled software installation or administrative maintenance windows is suspicious persistence behavior.
- **What I learned:** Endpoint telemetry (Sysmon) can record an attacker action in full detail while the SIEM still stays silent if no correlation rule matches that specific command-line pattern. Writing and testing custom detection rules turns raw telemetry into actionable alerts.
- **What I still don't understand:** How to baseline legitimate scheduled tasks across enterprise Windows builds so custom `schtasks.exe` rules catch attacker persistence without triggering false positives on software updaters.

---

## Lab 2: Outsider attack simulation (phone as attacker)
- **What I did:** Ran a ping sweep (`nmap -sn`) followed by a service/version port scan (`nmap -sV`) against the Wazuh VM from my phone over an isolated hotspot, then attempted SSH logins.
- **What Sysmon/Wazuh recorded:** Failed SSH logins triggered default authentication failure alerts (mapped to MITRE `T1110` Brute Force), with the attacker source IP logged inside the event payload.
- **What was MISSED:** The `nmap` ping sweep and port scan generated zero alerts — Wazuh only alerted once actual SSH authentication attempts began.
- **Why:** Wazuh in this setup operates as a host-based SIEM (analyzing OS and service logs), not a network IDS. Port probes that do not complete an application-layer login leave no entry in `/var/log/auth.log` or `/var/log/secure`.
- **What I learned:** A SIEM's visibility is strictly bounded by its telemetry sources. Host logs catch *"someone tried to authenticate,"* whereas a network IDS (such as Suricata) is required to catch *"someone scanned open ports"* prior to exploitation.
- **What I still don't understand:** How to forward Suricata `eve.json` alerts into Wazuh on a single-NIC virtualized lab without drowning the dashboard in benign LAN broadcast noise.

---

## Lab 3: Live Multi-Device SSH Brute Force, Custom Rule `100105` & Autonomous SOAR Triage
- **What I did:**
  1. Configured VirtualBox NAT port forwarding (`0.0.0.0:2222 -> 22`) and a temporary scoped Windows Firewall rule (`TEMP-Wazuh-SSH-2222`) to expose the Wazuh VM SSH service to my local Wi-Fi subnet (`192.168.149.42`), then immediately removed the firewall rule after testing.
  2. Used **Termux** on Android (`192.168.149.166`) with `sshpass` to execute rapid automated password-only SSH brute-force loops against a non-existent account (`phone_attacker`):
     ```bash
     for i in \$(seq 1 6); do sshpass -p "wrong\$i" ssh -o StrictHostKeyChecking=no -o PreferredAuthentications=password -o PubkeyAuthentication=no -p 2222 phone_attacker@192.168.149.42; done
     ```
- **What Wazuh recorded (and why default correlation stayed at Level 5):**
  - Wazuh captured my phone's real LAN IP (`data.srcip: 192.168.149.166`) and invalid username (`data.srcuser: phone_attacker`), firing **Rule `5710`** (*Attempt to login using a non-existent user*, **Level 5**) per attempt.
  - Because `soc_agent.py` filters for high-severity alerts (`rule.level >= 7`) and default **Rule `5712`** requires **8** failed non-existent user logins within 120 seconds before escalating to Level 10, shorter 6-attempt bursts remained at Level 5 and did not trigger autonomous triage.
- **How I closed the detection gap (Rule `100105`):**
  - Engineered custom correlation rule **`100105`** in `/var/ossec/etc/rules/local_rules.xml` (saved in `detection-rules/ssh-bruteforce-rule.xml`) matching `<if_matched_sid>5710</if_matched_sid>` with `<same_srcip />`, `frequency="5"`, and `timeframe="120"`, escalating to **Level 10** (`T1110` Brute Force).
  - Validated syntax with `sudo /var/ossec/bin/wazuh-analysisd -t`, restarted `wazuh-manager`, and restarted `soc_agent.py` so Paramiko tailed the newly rotated `alerts.json` file.
- **End-to-End Autonomous SOAR Execution:**
  - On the 5th/6th Termux login attempt, Wazuh fired **Rule `100105` (Level 10)**.
  - `soc_agent.py` ingested the live alert over SSH, bypassed AbuseIPDB via RFC1918 private-IP filtering (`192.168.149.166`), generated the incident report (`reports/live_alert_1796831604.200005.md`) with MITRE `T1110` mapping and firewall containment steps, and auto-synced it via `api_server.py` (`:8000`) into the **AEGIS SOAR Command Center** React dashboard (`:5173`).
- **What I learned:**
  1. **Rule Tuning & Log Rotation:** Restarting `wazuh-manager` rotates/reopens `alerts.json`, requiring live `tail -f` stream consumers (`soc_agent.py`) to reconnect; additionally, Wazuh's `<if_matched_sid>` accepts a single rule ID rather than comma-separated lists.
  2. **Deterministic + AI Separation:** Keeping severity thresholds (`level >= 7`) and RFC1918 IP filtering in deterministic code prevents wasted threat-intel API calls and ensures the LLM only investigates validated high-severity incidents.