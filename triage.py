import json
import os
import sys
from datetime import datetime

import ollama


def load_alert(path):
    with open(path, encoding="utf-8") as f:
        raw = json.load(f)
    src = raw["_source"]
    ev = src["data"]["win"]["eventdata"]
    rule = src["rule"]
    mitre = rule.get("mitre", {})
    return {
        "time": src["timestamp"],
        "agent": src["agent"]["name"],
        "rule_id": rule["id"],
        "rule_level": rule["level"],
        "rule_description": rule["description"],
        "mitre_ids": mitre.get("id", []),
        "mitre_techniques": mitre.get("technique", []),
        "mitre_tactics": mitre.get("tactic", []),
        "image": ev.get("image", ""),
        "pid": ev.get("processId", ""),
        "command_line": ev.get("commandLine", ""),
        "parent_image": ev.get("parentImage", ""),
        "parent_pid": ev.get("parentProcessId", ""),
        "parent_command_line": ev.get("parentCommandLine", ""),
        "user": ev.get("user", ""),
        "integrity": ev.get("integrityLevel", ""),
        "company": ev.get("company", ""),
    }


def check_context(a):
    suspicious = []
    benign = []
    parent = a["parent_image"].lower()
    image = a["image"].lower()
    user = a["user"].lower()
    cmd = a["command_line"].lower()

    shells = ("powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe")
    if parent.endswith(shells):
        suspicious.append("Launched by a command shell: " + a["parent_image"])
    if "Discovery" in a["mitre_tactics"]:
        suspicious.append("Wazuh classes this as Discovery (reconnaissance) activity")
    if ".sdb" in cmd:
        suspicious.append("Command line points to a custom .sdb database file")

    if user == "nt authority\\system" and parent == "c:\\windows\\system32\\svchost.exe":
        benign.append("Started by svchost.exe (Windows service host) running as SYSTEM")
    if image.startswith("c:\\windows\\system32\\") and "microsoft" in a["company"].lower():
        benign.append("Program is in System32 and its file metadata says Microsoft (metadata only, not a signature check)")

    if suspicious:
        verdict, priority = "Needs investigation", "Medium"
    elif len(benign) >= 2:
        verdict, priority = "Likely benign (analyst to confirm)", "Low"
    else:
        verdict, priority = "Unclear", "Medium"
    return suspicious, benign, verdict, priority


def build_evidence(a, suspicious, benign):
    return (
        "Time: " + a["time"] + "\n"
        "Host: " + a["agent"] + "\n"
        "Wazuh rule: " + a["rule_id"] + " - " + a["rule_description"] + " (level " + str(a["rule_level"]) + ")\n"
        "MITRE ATT&CK (from Wazuh): " + ", ".join(a["mitre_ids"]) + " / " + ", ".join(a["mitre_techniques"]) + "\n"
        "CHILD process (what ran): " + a["image"] + " (PID " + a["pid"] + ")\n"
        "CHILD command line: " + a["command_line"] + "\n"
        "PARENT process (what launched it): " + a["parent_image"] + " (PID " + a["parent_pid"] + ")\n"
        "PARENT command line: " + a["parent_command_line"] + "\n"
        "User: " + a["user"] + " (integrity: " + a["integrity"] + ")\n"
        "Suspicious checks: " + (str(suspicious) if suspicious else "none") + "\n"
        "Benign-context checks: " + (str(benign) if benign else "none") + "\n"
    )


def ask_ai(verdict, priority, evidence):
    prompt = (
        "You are a SOC analyst assistant. The verdict below was decided by automated checks. "
        "Do NOT change it. Use ONLY the evidence provided. Do not invent facts or MITRE ATT&CK IDs.\n\n"
        "VERDICT: " + verdict + "\n"
        "PRIORITY: " + priority + "\n\n"
        "RULES:\n"
        "- The PARENT process launched the CHILD process. Never say the reverse.\n"
        "- Do not suggest checking the integrity level or whether sensitive information was exposed.\n"
        "- Next steps must be concrete investigation actions, for example: identify who was using the host at that time; "
        "list other processes started by the same parent (use the parent PID); look for related alerts on the same host "
        "in the same time window; check whether this user normally runs this command.\n\n"
        "Write exactly these lines:\n"
        "Summary: (2 sentences on what happened, using only the evidence)\n"
        "Why the verdict makes sense: (1-2 sentences using the listed checks)\n"
        "Alternative explanation: (1 sentence)\n"
        "Next investigation steps: (3 specific actions)\n\n"
        "EVIDENCE:\n" + evidence
    )
    response = ollama.chat(
        model="llama3.2:3b",
        messages=[{"role": "user", "content": prompt}],
        options={"temperature": 0},
    )
    return response["message"]["content"]


files = sys.argv[1:] or ["alert1.json", "alert3.json"]
os.makedirs("reports", exist_ok=True)
valid_decisions = ("escalate", "close-false-positive", "need-more-info")

for path in files:
    a = load_alert(path)
    suspicious, benign, verdict, priority = check_context(a)
    evidence = build_evidence(a, suspicious, benign)

    print("\n" + "=" * 60)
    print("ALERT FILE:", path)
    print("Wazuh says: level", a["rule_level"], "-", a["rule_description"])
    print("CODE VERDICT:", verdict, "| Priority:", priority)
    print("Asking the local AI, this can take a minute...")
    notes = ask_ai(verdict, priority, evidence)
    print("\n--- AI ANALYST NOTES ---")
    print(notes)

    decision = ""
    while decision not in valid_decisions:
        decision = input("\nYour decision (escalate / close-false-positive / need-more-info): ").strip().lower()
    reason = ""
    while reason == "":
        reason = input("One-line reason: ").strip()

    name = os.path.splitext(os.path.basename(path))[0]
    report_path = "reports/" + name + "_triage.md"
    lines = [
        "# SOC Alert Triage Report",
        "Generated: " + datetime.now().strftime("%Y-%m-%d %H:%M"),
        "Alert file: " + path,
        "",
        "## Wazuh alert",
        "- Rule: " + a["rule_id"] + " - " + a["rule_description"],
        "- Wazuh severity level: " + str(a["rule_level"]),
        "- MITRE ATT&CK (from Wazuh): " + ", ".join(a["mitre_ids"]),
        "",
        "## Code verdict (decided by automated checks)",
        "- Verdict: " + verdict,
        "- Priority: " + priority,
        "",
        "## Evidence",
        "```",
        evidence,
        "```",
        "",
        "## AI analyst notes (unverified, review before acting)",
        notes,
        "",
        "## Analyst decision",
        "Decision: " + decision,
        "Reason: " + reason,
    ]
    with open(report_path, "w", encoding="utf-8") as r:
        r.write("\n".join(lines))
    print("Report saved to", report_path)