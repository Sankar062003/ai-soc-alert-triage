   # SOC Learning Log

   ## Lab 1: Discovery and persistence on my own PC
   - **What I did:**
   - **What Sysmon recorded:**
   - **What Wazuh alerted on (and what it missed):**
   - **The 5 questions, answered for the schtasks alert:**
     1. What happened:
     2. Who did it:
     3. What launched it:
     4. What else happened:
     5. Is it normal:
   - **What I learned:**
   - **What I still don't understand:**
   ## Lab 2: Outsider attack simulation (phone as attacker)
- What I did: ping sweep (nmap -sn) then port scan (nmap -sV) against the Wazuh VM from my phone over the hotspot
- What Sysmon/Wazuh recorded: SSH failed logins were detected (rule 2502, T1110 Brute Force) with the attacker IP buried in full_log as rhost=
- What was MISSED: the nmap port scan itself left no alert — Wazuh only saw the SSH login attempts that came after
- Why: Wazuh here is host-based (log-based), not network-based. Scanning a port doesn't log anything by itself; only an actual login attempt does
- What I learned: a SIEM's visibility depends entirely on what it's watching. Host logs catch "someone tried to log in." Only network-level tools (IDS like Suricata) catch "someone scanned my ports" before they even try to log in
- What I still don't understand: [fill in your own]