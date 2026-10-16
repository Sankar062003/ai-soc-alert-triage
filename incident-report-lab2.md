# Incident Report: Simulated SSH Brute-Force and Unauthorized Access

**Analyst:** Yelisetty GiriMani Sankar
**Date:** 2026-10-16
**Environment:** Isolated home lab (Wazuh 4.14.8 SIEM on Linux VM + Windows 11 endpoint with Sysmon), isolated on a private mobile hotspot network
**Classification:** Simulated / authorized internal test — all systems and accounts involved are owned by the analyst; no real victim systems were involved

## 1. Summary
A simulated external attacker, operating from a separate device on the same local network, conducted network reconnaissance against the lab's Wazuh server, followed by a sustained SSH brute-force attack against a low-privilege test account. The attacker succeeded in obtaining valid credentials after 17 failed attempts, gained interactive shell access, and performed basic post-compromise reconnaissance before the session was closed. The attacker was unable to escalate privileges, limiting the overall impact of the compromise.

## 2. Timeline of Events

| Time (UTC) | Event | Evidence |
|---|---|---|
| ~20:20 | Reconnaissance: ping sweep (`nmap -sn`) and service/version scan (`nmap -sV`) from attacker device (10.96.209.157) against Wazuh VM (10.96.209.74) | nmap output on attacker device; **no corresponding Wazuh alert** — detection gap |
| 20:22 – 20:26 | Repeated failed SSH login attempts against account `labtarget` (17 total) | rule.id 2502, "User missed the password more than one time", T1110 Brute Force, level 10 |
| 20:26:18 | Successful SSH login as `labtarget`, session opened | rule.id 5501, "PAM: Login session opened", T1078 Valid Accounts, level 3 |
| 20:26 – 20:35 | Post-compromise discovery commands executed interactively | Manually observed: `whoami`, `id`, `sudo -l`, `cat /etc/passwd` |
| 20:35:36 | Attacker session closed | rule.id 5502, "PAM: Login session closed" |

## 3. Attacker Actions Observed
Once authenticated, the attacker performed standard post-compromise discovery, consistent with early-stage reconnaissance inside a compromised host:
- `whoami` and `id` — confirmed identity as `labtarget` (uid 1002), a member of no privileged groups (no `sudo` or `wheel` membership).
- `cat /etc/passwd | tail -5` — enumerated other local accounts on the system, revealing the presence of `ec2-user` (a likely higher-privilege administrative account on this host) alongside internal Wazuh service accounts (`wazuh`, `wazuh-indexer`, `wazuh-dashboard`).
- `sudo -l` — attempted to enumerate any sudo privileges available to the compromised account. The system responded: *"Sorry, user labtarget is not allowed to execute any commands on wazuh-server as root."*

No attempt was made to install tools, create persistence, or move laterally, as this was a controlled test; however, the `/etc/passwd` enumeration demonstrates the natural next step a real attacker would take — targeting `ec2-user` for a follow-on credential attack.

## 4. Detection Gaps Identified
- **Reconnaissance was invisible to the SIEM.** The `nmap` ping sweep and port/service scan produced zero alerts. Wazuh, as deployed here, is host-based (log-driven) and only observes activity that generates a log entry on the monitored host itself. Port scanning does not trigger SSH or system logs, so it passed undetected. A network-based IDS (e.g., Suricata) monitoring raw traffic would be required to detect this stage.
- **The attacker's source IP was not a first-class, searchable field.** Rule 2502 (failed login) surfaces the attacker IP only inside the unstructured `full_log` text (as `rhost=...`), not in a dedicated field like `data.srcip`. This makes pivoting and automated correlation (e.g., "show me everything from this IP") slower and more error-prone than it should be.
- **Severity level did not reflect real risk.** The successful login (the actual breach) was logged at `rule.level: 3` — the lowest severity in this incident — while the failed login attempts that preceded it (and never succeeded) were logged at a higher `level: 10`. Taken out of context, an analyst triaging by severity alone could easily deprioritize the one alert that mattered most.

## 5. Impact Assessment
The attacker achieved **initial access** to the system using valid (if weak) credentials, satisfying MITRE ATT&CK technique T1078. However:
- The compromised account held no elevated privileges and was explicitly denied `sudo` access.
- No evidence of privilege escalation, lateral movement, persistence mechanisms, or data exfiltration was observed.
- Overall impact is assessed as **low**, contained entirely to the `labtarget` account's limited read-level access.

Had the compromised account possessed `sudo` rights, or had the attacker targeted `ec2-user` instead, the impact would have been substantially higher.

## 6. Root Cause / How Access Was Obtained
Access was obtained through brute-force password guessing against an account configured with a weak, dictionary-guessable password (`Summer2024`), set intentionally for this lab exercise to simulate a realistic weak-credential scenario. No rate-limiting, account lockout policy, or multi-factor authentication was in place to stop the 17 sequential login attempts prior to the successful 18th attempt.

## 7. Remediation Recommendations
- Enforce strong, non-dictionary password policies, or require SSH key-based authentication instead of passwords entirely.
- Implement account lockout or rate-limiting (e.g., `fail2ban`, `pam_faillock`) after a small number of failed login attempts, rather than allowing unlimited retries.
- Add a custom Wazuh rule (or correlation rule) to extract `rhost` from SSH logs into a dedicated `data.srcip` field, enabling faster pivoting and automated IP-based blocking.
- Deploy network-level monitoring (e.g., Suricata) alongside the host-based SIEM to gain visibility into reconnaissance activity such as port scans, which currently goes undetected.
- Consider elevating the severity of "successful login following multiple failures" as a correlated, higher-priority alert rather than treating it at the default low severity of a routine login event.

## 8. MITRE ATT&CK Mapping

| Technique | ID | Tactic |
|---|---|---|
| Brute Force | T1110 | Credential Access |
| Valid Accounts | T1078 | Initial Access, Persistence, Privilege Escalation, Defense Evasion |

## 9. Analyst Conclusion
This simulated incident demonstrates a complete, realistic attack chain — from unnoticed reconnaissance through successful credential compromise to limited post-exploitation activity — entirely reproducible within a home lab environment. While the SIEM successfully detected and correctly classified the credential-based attack stages, two meaningful gaps were identified: a lack of network-level visibility into reconnaissance, and a mismatch between alert severity and actual risk at the moment of compromise. Both findings directly informed the remediation recommendations above and would be prioritized in a production environment to reduce detection blind spots.