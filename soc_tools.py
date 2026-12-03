import os
import json
import glob
import requests
from dotenv import load_dotenv

load_dotenv()

def check_ip_abuseipdb(ip_address: str) -> str:
    """Checks an IP address on AbuseIPDB to get its abuse confidence score, ISP, and country."""
    if ip_address.startswith(("10.", "192.168.", "172.16.", "127.")):
        return f"IP {ip_address} is a private/internal RFC1918 address (lateral movement or internal scan check needed)."
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        return "AbuseIPDB API key missing; skipped external IP lookup."
    try:
        headers = {"Key": api_key, "Accept": "application/json"}
        params = {"ipAddress": ip_address, "maxAgeInDays": "90"}
        resp = requests.get("https://abuseipdb.com", headers=headers, params=params, timeout=10)
        if resp.status_code == 200:
            data = resp.json()["data"]
            return (
                f"AbuseIPDB Report for {ip_address}: AbuseScore={data['abuseConfidenceScore']}%, "
                f"TotalReports={data['totalReports']}, ISP={data.get('isp')}, Country={data.get('countryCode')}"
            )
        return f"AbuseIPDB returned status {resp.status_code} for {ip_address}."
    except Exception as e:
        return f"AbuseIPDB error: {str(e)}"

def check_phishing_ioc_feed(indicator: str) -> str:
    """Cross-checks an IP, domain, or user against IOCs exported by the Phishing Investigation Lab."""
    ioc_files = glob.glob(r"D:\soc-portfolio\reports\*_iocs.json")
    matches = []
    for file_path in ioc_files:
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                content = f.read()
                if indicator.lower() in content.lower():
                    matches.append(os.path.basename(file_path))
        except Exception:
            continue
    if matches:
        return f"THREAT INTEL HIT: '{indicator}' matched phishing IOC export(s): {', '.join(matches)}!"
    return f"No match for '{indicator}' in local Phishing IOC feed."
