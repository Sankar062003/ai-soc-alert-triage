# AI-Augmented SOC Alert Triage & Incident Investigation

A home-lab SOC platform built on **Wazuh SIEM + Sysmon + a local LLM**, where **code decides the verdict, AI explains it, and a human analyst makes the final call.** Includes a fully investigated, real simulated attack — reconnaissance, SSH brute-force, successful breach, and post-compromise activity — with a complete incident report.

> Lab environment. All attacks were simulated against systems I own, on an isolated private network, with no real victims involved.

## What's in this repo

| File | What it is |
|---|---|
| `triage.py` | Reads a real Wazuh alert, applies deterministic rules to decide a verdict, asks a local LLM (Llama 3.2 via Ollama) to explain it, and records the analyst's final decision |
| `alert1.json`, `alert3.json` | Real, sanitized Wazuh alerts used to test the triage tool |
| `reports/` | Generated triage reports, including the AI's reasoning and my final analyst decision |
| `incident-report-lab2.md` | Full investigation of a simulated external attack: recon → brute force → successful breach → post-compromise discovery |
| `detection-rules/schtasks-persistence-rule.xml` | A custom Wazuh rule I wrote after finding a real detection gap |
| `learning-log.md` | Running notes from building this, including what confused me and how I resolved it |

## How the triage tool works

```text
Wazuh alert (real SIEM data)
        ↓
Code extracts evidence (process, parent, user, MITRE tags)
        ↓
Code decides the verdict (deterministic checks — not the AI)
        ↓
Local LLM explains the verdict + suggests investigation steps
        ↓
Human analyst records the final decision
        ↓
Markdown report saved
```

**Why code decides and not the AI:** early versions let the LLM decide the verdict directly. It produced a false positive on a benign alert (inventing "suspicious" evidence that wasn't there) and, after a stricter prompt, a false negative on a real attack pattern. Moving the verdict into deterministic code — and using the LLM only to explain and suggest next steps — fixed both. Full before/after comparison is in the commit history and `learning-log.md`.

## Real finding: a custom detection rule

While testing persistence techniques (`schtasks.exe /create`), I found that **Sysmon correctly logged the activity, but no Wazuh rule alerted on it** — a real detection gap. I wrote and tested a custom rule (`detection-rules/schtasks-persistence-rule.xml`) that closes it, confirmed firing against a live test, and mapped it to MITRE ATT&CK **T1053.005**.

## Real finding: a complete attacker chain

Using a second device on an isolated network as an external attacker, I ran a full attack simulation against the lab's Wazuh server:

1. **Reconnaissance** (`nmap` ping sweep + port scan) — **not detected**, since host-based SIEM has no visibility into network-level scanning
2. **SSH brute-force** (17 failed logins) — detected, MITRE T1110
3. **Successful breach** — detected, MITRE T1078 (logged at a *lower* severity than the failed attempts that preceded it — a real finding on how severity alone can mislead triage)
4. **Post-compromise discovery** (`whoami`, `id`, `/etc/passwd` enumeration, failed `sudo -l`) — manually observed and documented
5. **Outcome:** no privilege escalation achieved

Full writeup, timeline, evidence, and remediation recommendations: [`incident-report-lab2.md`](./incident-report-lab2.md)

## Run it

1. Install Python 3.10+ and [Ollama](https://ollama.com)
2. `ollama pull llama3.2:3b`
3. `pip install ollama`
4. `python triage.py alert1.json alert3.json`

Reports are saved to `reports/`.

## Limitations

- Tested on a small number of real alerts, not a large labeled dataset — this is a proof of concept, not a measured detector
- The local LLM, even with a strict prompt, occasionally produced imperfect reasoning (e.g. reversing which process launched which) — caught and corrected through iterative prompt tightening, documented in `learning-log.md`
- Network-level reconnaissance (port scans) is currently invisible to this setup; closing that gap would require a network IDS like Suricata

## Next steps

- Add Suricata for network-level detection
- Extract attacker source IPs into a dedicated searchable field via a custom decoder
- Expand the alert test set and measure true/false positive rates systematically