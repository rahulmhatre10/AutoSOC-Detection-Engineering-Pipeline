import json
import os
import re
import requests
from datetime import datetime

# 1. Load API keys from .env
ENV_PATH = os.path.expanduser("~/AutoSOC-Pipeline/.env")
env_vars = {}
if os.path.exists(ENV_PATH):
    with open(ENV_PATH) as f:
        for line in f:
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.strip().split("=", 1)
                env_vars[k] = v.strip('"').strip("'")

VT_KEY = env_vars.get("VT_API_KEY")
OLLAMA_URL = "http://192.168.181.1:11434/api/generate"
ALERTS_FILE = os.path.expanduser("~/AutoSOC-Pipeline/reports/alerts.jsonl")
REPORT_FILE = os.path.expanduser("~/AutoSOC-Pipeline/reports/AI_Triage_Report.md")

def enrich_ip_vt(ip):
    """Query VirusTotal for public IP reputation."""
    if ip.startswith(("10.", "192.168.", "172.16.", "127.", "0.")):
        return "Internal/Private Lab IP"
    if not VT_KEY:
        return "No VT_API_KEY found in .env"
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    try:
        r = requests.get(url, headers={"x-apikey": VT_KEY}, timeout=10)
        if r.status_code == 200:
            stats = r.json()["data"]["attributes"]["last_analysis_stats"]
            return f"Malicious: {stats['malicious']}, Suspicious: {stats['suspicious']}"
        return f"Lookup failed ({r.status_code})"
    except Exception as e:
        return f"Lookup error: {e}"

def load_high_alerts(filepath, limit=5):
    alerts = []
    seen_rules = set()
    with open(filepath) as f:
        for line in f:
            if not line.strip():
                continue
            data = json.loads(line)
            rule_title = data.get("RuleTitle", "")
            raw_line = json.dumps(data)

            # Skip benign built-in Storage module noise & duplicate rules
            if "Get-StorageJob" in raw_line or rule_title in seen_rules:
                continue

            if data.get("Level") in ("high", "crit", "med"):
                seen_rules.add(rule_title)
                # Keep only concise, high-signal fields so the LLM stays focused
                compact_alert = {
                    "Timestamp": data.get("Timestamp"),
                    "Level": data.get("Level"),
                    "RuleTitle": rule_title,
                    "MitreTags": data.get("MitreTags", []),
                    "Details": str(data.get("Details", ""))[:400],
                }
                alerts.append(compact_alert)

            if len(alerts) >= limit:
                break
    return alerts

def generate_ai_triage(alert_summary):
    prompt = f"""You are a Tier-2 SOC Analyst writing a formal incident triage report.
Do NOT explain PowerShell syntax or cmdlets. Follow this exact Markdown structure:

## 1. Executive Summary
(Write exactly 3 plain-English sentences summarizing the security incident for management.)

## 2. Technical Deep-Dive
(List the MITRE ATT&CK technique IDs, exact evidence fields such as processes/IPs/usernames, and specific containment commands.)

## 3. Confidence Check
(Provide a confidence score from 0-100% and explicitly state whether human review is required.)

Security Alerts to Analyze:
{json.dumps(alert_summary, indent=2)}
"""
    resp = requests.post(
        OLLAMA_URL,
        json={
            "model": "llama3.2:3b",
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.2, "num_ctx": 4096},
        },
        timeout=120,
    )
    return resp.json().get("response", "AI generation failed.")

def main():
    if not os.path.exists(ALERTS_FILE):
        print(f"[-] Alerts file not found: {ALERTS_FILE}")
        return

    alerts = load_high_alerts(ALERTS_FILE)
    if not alerts:
        print("No relevant medium/high/critical alerts found.")
        return

    raw_text = json.dumps(alerts)
    ips = set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", raw_text))
    enrichment = {ip: enrich_ip_vt(ip) for ip in ips}

    print(f"[+] Loaded {len(alerts)} unique high-signal alerts. Enriched {len(enrichment)} IPs.")
    for a in alerts:
        print(f"    - [{a['Level'].upper()}] {a['RuleTitle']}")
    print("[+] Sending to local Ollama (llama3.2:3b) for triage...")

    ai_report = generate_ai_triage({"alerts": alerts, "threat_intel": enrichment})

    with open(REPORT_FILE, "w") as out:
        out.write(f"# AutoSOC Incident Triage Report\nGenerated: {datetime.now()}\n\n")
        out.write(ai_report)

    print(f"[+] Report saved to {REPORT_FILE}")

if __name__ == "__main__":
    main()
