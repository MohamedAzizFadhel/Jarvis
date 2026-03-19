"""
tools.py — The MCP Server

Three tools the agent can call:
  1. classify_alert   → Groq LLM classifies the alert, returns structured JSON
  2. enrich_ip        → hits VirusTotal + AbuseIPDB, returns reputation data
  3. lookup_mitre     → local lookup of MITRE tactic/technique descriptions

Run standalone to test:
  python tools.py
"""

import json
import os
import re
import sys
import httpx
from dotenv import load_dotenv
from groq import Groq
from mcp.server.fastmcp import FastMCP

load_dotenv()

mcp    = FastMCP("jarvis-tools")
groq   = Groq(api_key=os.environ.get("GROQ_API_KEY", ""))
VT_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")
AB_KEY = os.environ.get("ABUSEIPDB_API_KEY", "")

# ── Prompt ────────────────────────────────────────────────────────────────────
# This is the core security prompt. It tells the model exactly
# what structure to return so we can parse it reliably.

TRIAGE_PROMPT = """\
You are JARVIS, a senior SOC analyst AI. Analyze the alert and return ONLY valid JSON.

Return this exact structure — no markdown, no extra text:
{
  "severity":   "CRITICAL | HIGH | MEDIUM | LOW | INFO",
  "verdict":    "TRUE_POSITIVE | FALSE_POSITIVE | NEEDS_INVESTIGATION",
  "confidence": 0.0-1.0,
  "mitre_tactic":     "e.g. TA0006 - Credential Access  (or UNKNOWN)",
  "mitre_technique":  "e.g. T1110 - Brute Force  (or UNKNOWN)",
  "why":              "2 sentences: what you see and why it matters",
  "iocs":             ["list", "of", "IPs", "domains", "hashes", "found"],
  "fp_risk":          "one sentence on why this could be a false positive",
  "next_action":      "specific thing an analyst should do right now"
}

Severity guide:
  CRITICAL  → active breach / ransomware / DC compromise
  HIGH      → confirmed malicious activity / C2 / privilege escalation
  MEDIUM    → suspicious, unconfirmed — needs investigation
  LOW       → minor anomaly, likely benign
  INFO      → pure noise

Be conservative: NEEDS_INVESTIGATION over FALSE_POSITIVE when unsure.\
"""

# ── MITRE quick-ref (local, no API needed) ───────────────────────────────────

MITRE_REF = {
    "TA0001": ("Initial Access",       "Attacker trying to get into your network. Phishing, exploit public app, supply chain."),
    "TA0002": ("Execution",            "Running malicious code. PowerShell, scripts, WMI, scheduled tasks."),
    "TA0003": ("Persistence",          "Staying in after reboot. Registry keys, services, scheduled tasks, boot scripts."),
    "TA0004": ("Privilege Escalation", "Getting higher permissions. UAC bypass, sudo abuse, token impersonation."),
    "TA0005": ("Defense Evasion",      "Hiding from defenders. Log deletion, obfuscation, rootkits, disabling AV."),
    "TA0006": ("Credential Access",    "Stealing passwords. Brute force, keylogging, credential dumping, phishing."),
    "TA0007": ("Discovery",            "Learning the environment. Port scan, account enum, network mapping."),
    "TA0008": ("Lateral Movement",     "Pivoting through the network. Pass-the-hash, RDP, PsExec, SSH."),
    "TA0009": ("Collection",           "Gathering target data. Screen capture, keylogging, file staging, email theft."),
    "TA0010": ("Exfiltration",         "Stealing data out. Cloud upload, DNS tunnel, encrypted channel."),
    "TA0011": ("Command and Control",  "Talking to attacker infrastructure. C2 beaconing, DNS C2, web shells."),
    "TA0040": ("Impact",               "Achieving final goal. Ransomware, wiper, service disruption, defacement."),
}

# ── Tool 1: classify_alert ────────────────────────────────────────────────────

@mcp.tool()
def classify_alert(alert_text: str) -> str:
    """
    Classify a security alert using AI.
    Returns severity, verdict, MITRE mapping, IOCs found, and recommended next action.

    Args:
        alert_text: Raw alert description or log entry to analyze
    """
    try:
        resp = groq.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[
                {"role": "system", "content": TRIAGE_PROMPT},
                {"role": "user",   "content": f"Alert to analyze:\n\n{alert_text}"},
            ],
            temperature=0.1,
            max_tokens=800,
        )
        raw = resp.choices[0].message.content.strip()

        # Strip markdown fences if the model added them anyway
        if "```" in raw:
            raw = raw.split("```")[1]
            if raw.startswith("json"):
                raw = raw[4:]
            raw = raw.strip()

        # Find the JSON object even if there's text before/after it
        start = raw.find("{")
        end   = raw.rfind("}") + 1
        if start != -1 and end > start:
            raw = raw[start:end]

        try:
            result = json.loads(raw)
            result["tool"] = "classify_alert"
            return json.dumps(result)
        except json.JSONDecodeError:
            return json.dumps({
                "tool":            "classify_alert",
                "severity":        "MEDIUM",
                "verdict":         "NEEDS_INVESTIGATION",
                "confidence":      0.3,
                "mitre_tactic":    "UNKNOWN",
                "mitre_technique": "UNKNOWN",
                "why":             "JSON parse error. Check parse_debug field.",
                "iocs":            [],
                "fp_risk":         "Unknown",
                "next_action":     "Manual analyst review required",
                "parse_error":     True,
                "parse_debug":     raw[:300],
            })

    except Exception as e:
        # Catches Groq API errors, network failures, bad auth key, etc.
        return json.dumps({
            "tool":            "classify_alert",
            "severity":        "MEDIUM",
            "verdict":         "NEEDS_INVESTIGATION",
            "confidence":      0.0,
            "mitre_tactic":    "UNKNOWN",
            "mitre_technique": "UNKNOWN",
            "why":             f"API call failed: {e}",
            "iocs":            [],
            "fp_risk":         "Unknown",
            "next_action":     "Check GROQ_API_KEY and network, then retry",
            "parse_error":     True,
            "parse_debug":     str(e),
        })


# ── Tool 2: enrich_ip ─────────────────────────────────────────────────────────

@mcp.tool()
def enrich_ip(ip_address: str) -> str:
    """
    Check an IP address against VirusTotal and AbuseIPDB threat intelligence.
    Returns reputation score, malicious flag, country, ISP, and threat context.

    Args:
        ip_address: IPv4 address to look up (e.g. "185.220.101.45")
    """
    result = {
        "tool":             "enrich_ip",
        "ip":               ip_address,
        "malicious":        False,
        "reputation_score": 0,
        "country":          "",
        "isp":              "",
        "tags":             [],
        "summary":          "",
        "sources_checked":  [],
    }

    if not VT_KEY and not AB_KEY:
        result["summary"] = (
            "No API keys configured. Add VIRUSTOTAL_API_KEY and "
            "ABUSEIPDB_API_KEY to .env for real enrichment."
        )
        return json.dumps(result)

    # Sync httpx — no event loop issues on any platform
    with httpx.Client(timeout=8.0) as client:
        if VT_KEY:
            try:
                r = client.get(
                    f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}",
                    headers={"x-apikey": VT_KEY},
                )
                if r.status_code == 200:
                    attrs   = r.json().get("data", {}).get("attributes", {})
                    stats   = attrs.get("last_analysis_stats", {})
                    bad     = stats.get("malicious", 0)
                    total   = sum(stats.values()) or 1
                    score   = min(100, int(bad / total * 100))
                    label   = (attrs.get("popular_threat_classification", {})
                                    .get("suggested_threat_label", ""))
                    country = attrs.get("country", "")
                    result["sources_checked"].append("VirusTotal")
                    result["reputation_score"] = max(result["reputation_score"], score)
                    result["country"]          = result["country"] or country
                    if bad > 3:
                        result["malicious"] = True
                    if label:
                        result["tags"].append(label)
                    result["summary"] += f"VirusTotal: {bad}/{total} engines flagged." + (f" Label: {label}." if label else "") + " "
            except Exception as e:
                result["summary"] += f"VirusTotal error: {e}. "

        if AB_KEY:
            try:
                r = client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": AB_KEY, "Accept": "application/json"},
                    params={"ipAddress": ip_address, "maxAgeInDays": 90},
                )
                if r.status_code == 200:
                    d       = r.json().get("data", {})
                    score   = d.get("abuseConfidenceScore", 0)
                    isp     = d.get("isp", "")
                    country = d.get("countryCode", "")
                    reports = d.get("totalReports", 0)
                    result["sources_checked"].append("AbuseIPDB")
                    result["reputation_score"] = max(result["reputation_score"], score)
                    result["country"]          = result["country"] or country
                    result["isp"]              = result["isp"] or isp
                    if score > 75:
                        result["malicious"] = True
                    if score > 0:
                        result["summary"] += f"AbuseIPDB: {score}% abuse confidence, {reports} reports. ISP: {isp}."
            except Exception as e:
                result["summary"] += f"AbuseIPDB error: {e}. "

    result["summary"] = result["summary"].strip() or "No threat intelligence found."
    return json.dumps(result)



# ── Tool 3: lookup_mitre ──────────────────────────────────────────────────────

@mcp.tool()
def lookup_mitre(tactic_or_technique_id: str) -> str:
    """
    Look up a MITRE ATT&CK tactic or technique by ID.
    Returns name, description, and what defenders should look for.

    Args:
        tactic_or_technique_id: e.g. "TA0006" or "T1110"
    """
    tid = tactic_or_technique_id.upper().strip()

    if tid in MITRE_REF:
        name, desc = MITRE_REF[tid]
        return json.dumps({
            "tool":  "lookup_mitre",
            "id":    tid,
            "name":  name,
            "description": desc,
            "found": True,
        })

    # Fuzzy match on tactic name
    for k, (name, desc) in MITRE_REF.items():
        if tid.lower() in name.lower():
            return json.dumps({
                "tool": "lookup_mitre",
                "id": k, "name": name,
                "description": desc, "found": True,
            })

    return json.dumps({
        "tool":    "lookup_mitre",
        "id":      tid,
        "found":   False,
        "message": f"ID '{tid}' not in local ref. Check https://attack.mitre.org/",
        "available_tactics": list(MITRE_REF.keys()),
    })


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    mcp.run(transport="stdio")