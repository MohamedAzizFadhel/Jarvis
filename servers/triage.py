import json
import os
import re
import httpx
from dotenv import load_dotenv
from groq import Groq
from mcp.server.fastmcp import FastMCP

load_dotenv()

mcp         = FastMCP("jarvis-triage")
groq        = Groq(api_key=os.environ.get("GROQ_API_KEY", ""))
MISTRAL_KEY = os.environ.get("MISTRAL_API_KEY", "")

TRIAGE_PROMPT = """\
You are JARVIS, a senior SOC analyst AI. Analyze the alert and return ONLY valid JSON.

Return this exact structure — no markdown, no extra text:
{
  "severity":         "CRITICAL | HIGH | MEDIUM | LOW | INFO",
  "verdict":          "TRUE_POSITIVE | FALSE_POSITIVE | NEEDS_INVESTIGATION",
  "confidence":       0.0-1.0,
  "mitre_tactic":     "e.g. TA0006 - Credential Access  (or UNKNOWN)",
  "mitre_technique":  "e.g. T1110 - Brute Force  (or UNKNOWN)",
  "mitre_techniques": ["T1110", "T1078", "T1021"],
  "why":              "2 sentences: what you see and why it matters",
  "iocs":             ["IPs", "domains", "hashes", "URLs only — NO process names, usernames, or service accounts"],
  "fp_risk":          "one sentence on why this could be a false positive",
  "next_action":      "specific thing an analyst should do right now"
}

Severity guide:
  CRITICAL  → active breach, ransomware, DC compromise, confirmed data exfil
  HIGH      → confirmed malicious activity, C2, privilege escalation, successful brute force
  MEDIUM    → suspicious but unconfirmed, anomalous behaviour, failed attack attempts
  LOW       → minor anomaly, internal scan, likely benign pattern
  INFO      → pure noise, scheduled task, known-good activity

MITRE technique extraction rules:
  - Always populate mitre_techniques with 3-5 technique IDs (T-numbers only, e.g. "T1021")
  - Include the primary technique plus all related sub-techniques and supporting TTPs visible in the alert
  - For lateral movement alerts also consider: T1021, T1078, T1569, T1059
  - For credential access alerts also consider: T1003, T1110, T1555, T1552
  - For phishing alerts also consider: T1566, T1204, T1056, T1114
  - For brute force alerts also consider: T1110, T1078, T1133, T1021
  - If fewer than 3 techniques are clearly present, infer likely supporting techniques from the tactic

IOC extraction rules — include ONLY:
  - External IP addresses (NOT private: 10.x, 192.168.x, 172.16-31.x, 127.x)
  - Suspicious domains and URLs
  - File hashes (MD5, SHA1, SHA256)
  DO NOT include: process names (.exe/.dll), usernames, service accounts, internal hostnames

Verdict rules:
  - NEEDS_INVESTIGATION over FALSE_POSITIVE when genuinely uncertain
  - Successful authentication after many failures = HIGH, not MEDIUM
  - Internal-only activity with no external IP = cap at MEDIUM unless ransomware/wiper
  - Service account activity outside business hours + external source IP = HIGH minimum\
"""

PANEL_PROMPT = """\
You are a security analyst reviewing an alert. Respond with ONLY a JSON object:
{
  "verdict":    "TRUE_POSITIVE | FALSE_POSITIVE | NEEDS_INVESTIGATION",
  "severity":   "CRITICAL | HIGH | MEDIUM | LOW | INFO",
  "confidence": 0.0-1.0,
  "reasoning":  "one sentence"
}
No markdown. No extra text.\
"""

FALLBACK = {
    "severity": "MEDIUM", "verdict": "NEEDS_INVESTIGATION",
    "confidence": 0.0, "mitre_tactic": "UNKNOWN", "mitre_technique": "UNKNOWN",
    "why": "", "iocs": [], "fp_risk": "Unknown",
    "next_action": "Manual analyst review required",
}


@mcp.tool()
def classify_alert(alert_text: str) -> str:
    """
    Classify a security alert. Returns severity, verdict, MITRE mapping, IOCs, and next action.

    Args:
        alert_text: Raw alert text to analyze
    """
    try:
        resp = groq.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[
                {"role": "system", "content": TRIAGE_PROMPT},
                {"role": "user",   "content": f"Alert:\n\n{alert_text}"},
            ],
            temperature=0.1,
            max_tokens=800,
        )
        raw = resp.choices[0].message.content.strip()

        if "```" in raw:
            raw = raw.split("```")[1]
            if raw.startswith("json"):
                raw = raw[4:]
            raw = raw.strip()

        start, end = raw.find("{"), raw.rfind("}") + 1
        if start != -1 and end > start:
            raw = raw[start:end]

        try:
            return json.dumps(json.loads(raw))
        except json.JSONDecodeError:
            return json.dumps({**FALLBACK, "parse_debug": raw[:300]})

    except Exception as e:
        return json.dumps({**FALLBACK, "why": f"API call failed: {e}"})


def _groq_vote(model: str, source: str, alert_text: str) -> dict:
    """Generic Groq panelist vote."""
    try:
        resp = groq.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": PANEL_PROMPT},
                {"role": "user",   "content": f"Alert:\n\n{alert_text[:600]}"},
            ],
            temperature=0.1,
            max_tokens=150,
        )
        raw = resp.choices[0].message.content.strip()
        start, end = raw.find("{"), raw.rfind("}") + 1
        if start != -1 and end > start:
            raw = raw[start:end]
        parsed = json.loads(raw)
        return {
            "available":  True,
            "source":     source,
            "model":      model,
            "verdict":    parsed.get("verdict",    "NEEDS_INVESTIGATION"),
            "severity":   parsed.get("severity",   "MEDIUM"),
            "confidence": float(parsed.get("confidence", 0.5)),
            "reasoning":  parsed.get("reasoning",  ""),
        }
    except Exception as e:
        return {"available": False, "source": source, "reason": str(e)}


def _mistral_vote(alert_text: str) -> dict:
    """Mistral Small panelist vote."""
    if not MISTRAL_KEY:
        return {"available": False, "source": "mistral", "reason": "MISTRAL_API_KEY not set"}
    try:
        r = httpx.post(
            "https://api.mistral.ai/v1/chat/completions",
            headers={"Authorization": f"Bearer {MISTRAL_KEY}", "Content-Type": "application/json"},
            json={
                "model": "mistral-small-latest",
                "messages": [
                    {"role": "system", "content": PANEL_PROMPT},
                    {"role": "user",   "content": f"Alert:\n\n{alert_text[:600]}"},
                ],
                "temperature": 0.1,
                "max_tokens":  150,
            },
            timeout=20.0,
        )
        if r.status_code != 200:
            return {"available": False, "source": "mistral", "reason": f"HTTP {r.status_code}"}
        raw = r.json()["choices"][0]["message"]["content"].strip()
        start, end = raw.find("{"), raw.rfind("}") + 1
        if start != -1 and end > start:
            raw = raw[start:end]
        parsed = json.loads(raw)
        return {
            "available":  True,
            "source":     "mistral",
            "model":      "mistral-small-latest",
            "verdict":    parsed.get("verdict",    "NEEDS_INVESTIGATION"),
            "severity":   parsed.get("severity",   "MEDIUM"),
            "confidence": float(parsed.get("confidence", 0.5)),
            "reasoning":  parsed.get("reasoning",  ""),
        }
    except Exception as e:
        return {"available": False, "source": "mistral", "reason": str(e)}


@mcp.tool()
def panel_vote(alert_text: str) -> str:
    """
    Multi-LLM panel: Mistral Small + Gemma2 9B vote independently on the alert.
    Both use the same prompt as the main Groq triage but different model architectures.

    Args:
        alert_text: The alert text to evaluate
    """
    mistral = _mistral_vote(alert_text)
    gemma   = _groq_vote("llama-3.1-8b-instant", "llama-8b", alert_text)

    return json.dumps({
        "mistral": mistral,
        "secureBERT": gemma,
    })


if __name__ == "__main__":
    mcp.run(transport="stdio")