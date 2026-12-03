import os
import json
import time
import paramiko
from dotenv import load_dotenv
from google import genai
from google.genai import types
from soc_tools import check_ip_abuseipdb, check_phishing_ioc_feed

load_dotenv()
client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))

def triage_live_alert(alert_obj: dict):
    rule = alert_obj.get("rule", {})
    agent_name = alert_obj.get("agent", {}).get("name", "unknown")
    print(f"\n[!] HIGH-SEVERITY WAZUH ALERT (Level {rule.get('level')}) on '{agent_name}': {rule.get('description')}")
    print("    Running Autonomous SOC Agent Investigation...\n")

    chat = client.chats.create(
        model="gemini-3.5-flash-lite",
        config=types.GenerateContentConfig(
            tools=[check_ip_abuseipdb, check_phishing_ioc_feed],
            system_instruction=(
                "You are a Tier-2 SOC Analyst triaging live Wazuh SIEM alerts. "
                "Always check any external IPs with check_ip_abuseipdb and domains/users with check_phishing_ioc_feed. "
                "Provide a concise SOC report: Verdict & Severity, Threat Intel Findings, MITRE ATT&CK ID, and SOAR Containment Action."
            )
        )
    )
    response = chat.send_message(f"Triage this live Wazuh alert:\n{json.dumps(alert_obj, indent=2)}")
    print(response.text)

    os.makedirs("reports", exist_ok=True)
    alert_id = alert_obj.get("id", str(int(time.time())))
    report_file = f"reports/live_alert_{alert_id}.md"
    with open(report_file, "w", encoding="utf-8") as f:
        f.write(response.text)
    print(f"\n[+] Saved live incident report to {report_file}\n" + "-" * 60)

def watch_wazuh():
    host = os.getenv("WAZUH_HOST", "127.0.0.1")
    port = int(os.getenv("WAZUH_PORT", 2222))
    user = os.getenv("WAZUH_USER", "wazuh-user")
    password = os.getenv("WAZUH_PASS", "wazuh")

    ssh = paramiko.SSHClient()
    ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    ssh.connect(hostname=host, port=port, username=user, password=password)
    print("[*] Connected to Live Wazuh SIEM! Listening for high-severity alerts (Level >= 7)...")

    stdin, stdout, stderr = ssh.exec_command(
        f"echo {password} | sudo -S tail -n 0 -f /var/ossec/logs/alerts/alerts.json",
        get_pty=True
    )

    for line in iter(stdout.readline, ""):
        line = line.strip()
        if line.startswith("{"):
            try:
                alert = json.loads(line)
                level = alert.get("rule", {}).get("level", 0)
                if level >= 7:
                    triage_live_alert(alert)
            except json.JSONDecodeError:
                continue

if __name__ == "__main__":
    watch_wazuh()
