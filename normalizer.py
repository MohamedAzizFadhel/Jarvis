"""
normalizer.py

Converts any alert input format into a clean, structured string
that the triage LLM can work with consistently.

Handles:
  - Palo Alto Cortex XDR JSON
  - Generic SIEM JSON (Elastic, Splunk, QRadar)
  - CEF (Common Event Format)
  - Syslog lines
  - Raw messy text / multi-line pastes

Returns a (normalized_text, detected_format, metadata) tuple.
"""

import html
import json
import re
from datetime import datetime


# ── Format detection ──────────────────────────────────────────────────────────

def detect_format(raw: str) -> str:
    stripped = raw.strip()
    if stripped.startswith("{") or stripped.startswith("["):
        return "json"
    if stripped.startswith("CEF:"):
        return "cef"
    if re.match(r'^\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}', stripped):
        return "syslog"
    if stripped.startswith("<"):
        return "xml"
    return "text"


# ── Cleaners ──────────────────────────────────────────────────────────────────

def clean_text(text: str) -> str:
    """Remove noise from any text before or after format-specific parsing."""
    text = html.unescape(text)
    text = text.replace("\\n", "\n").replace("\\t", " ").replace('\\"', '"')
    text = re.sub(r'\x00-\x08\x0b\x0c\x0e-\x1f\x7f', '', text)
    text = re.sub(r'[ \t]{2,}', ' ', text)
    text = re.sub(r'\n{3,}', '\n\n', text)
    return text.strip()


# ── Palo Alto Cortex XDR field map ────────────────────────────────────────────

XDR_FIELD_MAP = {
    # Identity
    "alert_name":                   "Alert",
    "name":                         "Alert",
    "description":                  "Description",
    "alert_description":            "Description",
    # Severity
    "severity":                     "Severity",
    "alert_severity":               "Severity",
    # Host
    "host_name":                    "Host",
    "hostname":                     "Host",
    "endpoint_name":                "Host",
    "agent_hostname":               "Host",
    # Actor / process
    "actor_process_image_name":     "Process",
    "causality_actor_process_image_name": "Process",
    "action_process_image_name":    "Process",
    "actor_process_command_line":   "Command",
    # Network
    "action_remote_ip":             "Remote IP",
    "action_local_ip":              "Local IP",
    "src_ip":                       "Source IP",
    "dst_ip":                       "Destination IP",
    "source_ip":                    "Source IP",
    "dest_ip":                      "Destination IP",
    "action_remote_port":           "Remote Port",
    "action_local_port":            "Local Port",
    # User
    "actor_effective_username":     "User",
    "action_username":              "User",
    "username":                     "User",
    "user_name":                    "User",
    # File
    "action_file_path":             "File",
    "action_file_name":             "File",
    "actor_process_file_path":      "File",
    # Hashes
    "action_file_sha256":           "SHA256",
    "actor_process_image_sha256":   "SHA256",
    "action_file_md5":              "MD5",
    # MITRE
    "mitre_technique_id":           "MITRE Technique",
    "mitre_tactic_id":              "MITRE Tactic",
    "tags":                         "Tags",
    "category":                     "Category",
    # Timestamps
    "event_timestamp":              "Timestamp",
    "alert_timestamp":              "Timestamp",
    "detection_timestamp":          "Timestamp",
    # Outcome
    "action_country":               "Country",
    "alert_source":                 "Source System",
    "vendor":                       "Vendor",
}


def _fmt_timestamp(val) -> str:
    try:
        ts = int(val)
        if ts > 1e12:
            ts //= 1000
        return datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return str(val)


def normalize_json(raw: str) -> tuple[str, dict]:
    """Parse JSON alert, detect format, produce clean summary."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        # Try to salvage partial JSON
        clean = re.sub(r',\s*}', '}', raw)
        clean = re.sub(r',\s*]', ']', clean)
        try:
            data = json.loads(clean)
        except Exception:
            return f"[JSON parse failed: {e}] Raw input:\n{raw[:500]}", {}

    # Unwrap common envelope formats
    # Elastic: {"_source": {...}}
    if "_source" in data:
        data = data["_source"]
    # Splunk: {"result": {...}}
    elif "result" in data and isinstance(data["result"], dict):
        data = data["result"]
    # Array of one: [{...}]
    elif isinstance(data, list) and len(data) == 1:
        data = data[0]

    parts  = []
    seen   = set()
    metadata = {}

    # First pass: known fields in priority order
    for json_key, label in XDR_FIELD_MAP.items():
        val = data.get(json_key)
        if val is None:
            continue
        if label in seen:
            continue
        seen.add(label)

        if label == "Timestamp":
            val = _fmt_timestamp(val)
        elif isinstance(val, list):
            val = ", ".join(str(v) for v in val[:5])
        elif isinstance(val, dict):
            val = json.dumps(val)[:120]
        else:
            val = str(val)

        if val and val.lower() not in ("none", "null", "n/a", "unknown", ""):
            parts.append(f"{label}: {val}")
            metadata[label] = val

    # Second pass: any remaining fields not in our map
    skip_keys = set(XDR_FIELD_MAP.keys()) | {
        "alert_id", "id", "incident_id", "case_id", "uuid",
        "org_id", "tenant_id", "agent_id", "endpoint_id",
        "raw_abioc_json_0", "abioc_json",
    }
    for k, v in data.items():
        if k in skip_keys or k in [jk for jk in XDR_FIELD_MAP]:
            continue
        if isinstance(v, (dict, list)) and len(json.dumps(v)) > 200:
            continue
        if isinstance(v, str) and v.strip() and v.lower() not in ("none", "null", ""):
            label = k.replace("_", " ").title()
            parts.append(f"{label}: {v[:150]}")

    return "\n".join(parts), metadata


def normalize_cef(raw: str) -> tuple[str, dict]:
    """Parse CEF: Common Event Format."""
    # CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
    parts = raw[4:].split("|", 7)
    if len(parts) < 7:
        return raw, {}

    vendor, product, _, sig_id, name, severity = parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]
    extension = parts[7] if len(parts) > 7 else ""

    lines = [
        f"Alert: {name} (ID: {sig_id})",
        f"Severity: {severity}",
        f"Source: {vendor} {product}",
    ]
    metadata = {"Alert": name, "Severity": severity}

    # Parse key=value pairs in extension
    for match in re.finditer(r'(\w+)=((?:[^\\=\s]|\\.)+?)(?=\s+\w+=|$)', extension):
        k, v = match.group(1), match.group(2)
        label = {
            "src": "Source IP", "dst": "Destination IP",
            "spt": "Source Port", "dpt": "Destination Port",
            "suser": "User", "duser": "User",
            "fname": "File", "msg": "Description",
            "request": "URL", "act": "Action",
            "cs1": "Detail 1", "cs2": "Detail 2",
        }.get(k, k.replace("_", " ").title())
        lines.append(f"{label}: {v}")
        metadata[label] = v

    return "\n".join(lines), metadata


def normalize_syslog(raw: str) -> tuple[str, dict]:
    """Parse basic syslog format."""
    # Strip timestamp + host prefix
    match = re.match(r'(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)', raw)
    if match:
        timestamp, host, message = match.groups()
        return f"Timestamp: {timestamp}\nHost: {host}\nMessage: {message}", {
            "Timestamp": timestamp, "Host": host,
        }
    return raw, {}


def normalize_text(raw: str) -> tuple[str, dict]:
    """Clean up raw text pastes — strip noise, normalize whitespace."""
    # Remove common copy-paste artifacts
    text = re.sub(r'\[[\d;]+m', '', raw)          # ANSI codes
    text = re.sub(r'https?://\S+\s', ' ', text)   # raw URLs mid-sentence (keep for IOC extraction)
    text = clean_text(text)

    # Truncate if massive paste
    if len(text) > 3000:
        text = text[:3000] + "\n[... truncated to 3000 chars]"

    return text, {}


# ── Main entry point ──────────────────────────────────────────────────────────

def normalize(raw: str) -> tuple[str, str, dict]:
    """
    Normalize any alert input into a clean string for JARVIS.

    Returns:
        (normalized_text, detected_format, metadata_dict)
    """
    if not raw or not raw.strip():
        return "Empty alert — no content to analyze.", "empty", {}

    raw     = clean_text(raw)
    fmt     = detect_format(raw)

    if fmt == "json":
        text, meta = normalize_json(raw)
    elif fmt == "cef":
        text, meta = normalize_cef(raw)
    elif fmt == "syslog":
        text, meta = normalize_syslog(raw)
    else:
        text, meta = normalize_text(raw)

    # Final safety: if normalizer produced nothing useful, fall back to raw
    if len(text.strip()) < 20:
        text = raw[:2000]

    return text, fmt, meta
