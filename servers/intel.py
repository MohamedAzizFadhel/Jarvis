import json
import os
import re
import time
import httpx
from collections import defaultdict
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

load_dotenv()

mcp     = FastMCP("jarvis-intel")
VT_KEY  = os.environ.get("VIRUSTOTAL_API_KEY", "")
AB_KEY  = os.environ.get("ABUSEIPDB_API_KEY", "")
OTX_KEY = os.environ.get("OTX_API_KEY", "")

QDRANT_URL  = os.environ.get("QDRANT_URL", "")
QDRANT_KEY  = os.environ.get("QDRANT_API_KEY", "")
COLLECTION  = os.environ.get("QDRANT_COLLECTION", "jarvis_intel")
EMBED_MODEL = "all-MiniLM-L6-v2"

qdrant   = None
embedder = None
Filter   = None
FieldCondition = None
MatchValue     = None

if QDRANT_URL:
    try:
        from qdrant_client import QdrantClient
        from qdrant_client.models import Filter as _Filter, FieldCondition as _FC, MatchValue as _MV
        from sentence_transformers import SentenceTransformer
        Filter         = _Filter
        FieldCondition = _FC
        MatchValue     = _MV
        qdrant         = QdrantClient(url=QDRANT_URL, api_key=QDRANT_KEY or None)
        embedder       = SentenceTransformer(EMBED_MODEL)
        import sys
        print(f"[intel] Qdrant ready. Embedder: {EMBED_MODEL}", file=sys.stderr)
    except Exception as e:
        import sys
        print(f"[intel] Qdrant/embedder init failed: {e}", file=sys.stderr)

# ── MITRE cache paths ─────────────────────────────────────────────────────────
MITRE_CACHE_FILE      = os.path.join(os.path.dirname(__file__), ".mitre_cache.json")
MITRE_STIX_FULL_FILE  = os.path.join(os.path.dirname(__file__), ".mitre_stix_full.json")
MITRE_CACHE_TTL       = 7 * 24 * 3600
MITRE_STIX_URL        = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"


def _load_mitre() -> dict:
    if os.path.exists(MITRE_CACHE_FILE):
        if time.time() - os.path.getmtime(MITRE_CACHE_FILE) < MITRE_CACHE_TTL:
            with open(MITRE_CACHE_FILE) as f:
                return json.load(f)
    return _fetch_and_cache_mitre()


def _fetch_and_cache_mitre() -> dict:
    """
    Fetches the full MITRE STIX bundle.
    Saves TWO files:
      - .mitre_cache.json      : technique/tactic lookup dict (existing format)
      - .mitre_stix_full.json  : full objects list for APT profiling
    """
    try:
        resp = httpx.get(MITRE_STIX_URL, timeout=30.0, follow_redirects=True)
        resp.raise_for_status()
        stix = resp.json()
    except Exception:
        if os.path.exists(MITRE_CACHE_FILE):
            with open(MITRE_CACHE_FILE) as f:
                return json.load(f)
        return {}

    objects = stix.get("objects", [])

    # ── Save full objects for profile_threat_actor ────────────────────────────
    try:
        with open(MITRE_STIX_FULL_FILE, "w") as f:
            json.dump({"objects": objects}, f)
    except Exception as e:
        import sys
        print(f"[intel] Warning: could not write full STIX cache: {e}", file=sys.stderr)

    # ── Build filtered lookup dict (existing format) ──────────────────────────
    ref = {}
    for obj in objects:
        if obj.get("type") not in ("attack-pattern", "x-mitre-tactic"):
            continue
        name = obj.get("name", "")
        desc = obj.get("description", "")[:300]
        mid  = ""
        for r in obj.get("external_references", []):
            if r.get("source_name") == "mitre-attack":
                mid = r.get("external_id", "")
                break
        if not mid:
            continue
        tactics = [p.get("phase_name", "").replace("-", " ").title()
                   for p in obj.get("kill_chain_phases", [])]
        ref[mid] = {
            "name":    name,
            "desc":    desc,
            "tactics": tactics,
            "url":     f"https://attack.mitre.org/{'tactics' if mid.startswith('TA') else 'techniques'}/{mid}/",
        }

    with open(MITRE_CACHE_FILE, "w") as f:
        json.dump(ref, f)

    return ref


MITRE_REF: dict = _load_mitre()

# If the full STIX file doesn't exist yet (first run after upgrade), trigger a fetch
if not os.path.exists(MITRE_STIX_FULL_FILE):
    try:
        _fetch_and_cache_mitre()
    except Exception:
        pass


WHITELIST_DOMAINS = {
    "protonmail.com", "gmail.com", "outlook.com", "hotmail.com",
    "yahoo.com", "icloud.com", "telegram.org", "t.me",
    "google.com", "microsoft.com", "apple.com", "amazon.com",
    "dropbox.com", "github.com", "pastebin.com",
}


def _ioc_type(value: str) -> str:
    if re.match(r'^\d{1,3}(?:\.\d{1,3}){3}$', value):
        return "ip"
    if re.match(r'^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$', value):
        return "hash"
    if value.startswith(("http://", "https://")):
        return "url"
    if "@" in value:
        return "email"
    if re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$', value):
        return "domain"
    return "unknown"


def _vt_enrich(client: httpx.Client, ioc: str, ioc_type: str) -> dict:
    endpoints = {
        "ip":     f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}",
        "domain": f"https://www.virustotal.com/api/v3/domains/{ioc}",
        "hash":   f"https://www.virustotal.com/api/v3/files/{ioc}",
        "url":    f"https://www.virustotal.com/api/v3/urls/{ioc}",
    }
    url = endpoints.get(ioc_type)
    if not url:
        return {}
    try:
        r = client.get(url, headers={"x-apikey": VT_KEY})
        if r.status_code != 200:
            return {}
        attrs = r.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        bad   = stats.get("malicious", 0)
        total = sum(stats.values()) or 1
        score = min(100, int(bad / total * 100))
        label = attrs.get("popular_threat_classification", {}).get("suggested_threat_label", "")
        return {
            "source":   "VirusTotal",
            "score":    score,
            "malicious": bad > 3,
            "tags":     [label] if label else [],
            "summary":  f"VirusTotal: {bad}/{total} engines flagged." + (f" Label: {label}." if label else ""),
            "country":  attrs.get("country", ""),
        }
    except Exception as e:
        return {"source": "VirusTotal", "error": str(e)}


def _otx_enrich(client: httpx.Client, ioc: str, ioc_type: str) -> dict:
    section_map = {
        "ip":     f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ioc}/general",
        "domain": f"https://otx.alienvault.com/api/v1/indicators/domain/{ioc}/general",
        "hash":   f"https://otx.alienvault.com/api/v1/indicators/file/{ioc}/general",
        "url":    f"https://otx.alienvault.com/api/v1/indicators/url/{ioc}/general",
    }
    url = section_map.get(ioc_type)
    if not url:
        return {}
    try:
        r = client.get(url, headers={"X-OTX-API-KEY": OTX_KEY})
        if r.status_code != 200:
            return {}
        data        = r.json()
        pulse_count = data.get("pulse_info", {}).get("count", 0)
        pulses      = data.get("pulse_info", {}).get("pulses", [])
        tags        = list({t for p in pulses for t in p.get("tags", [])})[:5]
        malware     = [p.get("name", "") for p in pulses if p.get("name")][:3]
        country     = data.get("country_name", "")
        score       = min(100, pulse_count * 10)
        summary     = f"OTX: found in {pulse_count} threat pulse(s)."
        if malware:
            summary += f" Related campaigns: {', '.join(malware[:2])}."
        return {
            "source":   "OTX AlienVault",
            "score":    score,
            "malicious": pulse_count > 0,
            "tags":     tags,
            "summary":  summary,
            "country":  country,
            "pulse_count": pulse_count,
        }
    except Exception as e:
        return {"source": "OTX AlienVault", "error": str(e)}


def _abuseipdb_enrich(client: httpx.Client, ip: str) -> dict:
    try:
        r = client.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": AB_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
        )
        if r.status_code != 200:
            return {}
        d       = r.json().get("data", {})
        score   = d.get("abuseConfidenceScore", 0)
        reports = d.get("totalReports", 0)
        isp     = d.get("isp", "")
        country = d.get("countryCode", "")
        return {
            "source":   "AbuseIPDB",
            "score":    score,
            "malicious": score > 75,
            "isp":      isp,
            "country":  country,
            "tags":     [],
            "summary":  f"AbuseIPDB: {score}% abuse confidence, {reports} reports. ISP: {isp}." if score > 0 else "",
        }
    except Exception as e:
        return {"source": "AbuseIPDB", "error": str(e)}


@mcp.tool()
def enrich_ioc(indicator: str) -> str:
    """
    Enrich any IOC — IP, domain, email, file hash (MD5/SHA1/SHA256), or URL.
    Queries OTX AlienVault (all types), VirusTotal (all types), AbuseIPDB (IPs only).

    Args:
        indicator: The IOC value to look up
    """
    ioc_type     = _ioc_type(indicator)
    enrich_value = indicator

    # Emails: extract domain for enrichment
    if ioc_type == "email":
        domain = indicator.split("@")[-1].lower()
        if domain in WHITELIST_DOMAINS:
            return json.dumps({
                "indicator": indicator, "type": "email",
                "malicious": False, "reputation_score": 0,
                "summary": f"Email uses {domain} — a legitimate provider commonly abused by attackers.",
                "whitelisted": True,
            })
        enrich_value = domain
        ioc_type     = "domain"

    # Whitelisted domains
    if ioc_type == "domain" and enrich_value.lower() in WHITELIST_DOMAINS:
        return json.dumps({
            "indicator": indicator, "type": ioc_type,
            "malicious": False, "reputation_score": 0,
            "summary": f"{indicator} is a known legitimate domain — commonly abused but not inherently malicious.",
            "whitelisted": True,
        })

    result = {
        "indicator":        indicator,
        "type":             ioc_type,
        "malicious":        False,
        "reputation_score": 0,
        "country":          "",
        "isp":              "",
        "tags":             [],
        "sources":          [],
        "summary":          "",
    }

    if ioc_type == "unknown":
        result["summary"] = f"Could not determine IOC type for: {indicator}"
        return json.dumps(result)

    if not any([VT_KEY, AB_KEY, OTX_KEY]):
        result["summary"] = "No API keys configured."
        return json.dumps(result)

    with httpx.Client(timeout=8.0) as client:
        source_results = []

        if OTX_KEY:
            source_results.append(_otx_enrich(client, enrich_value, ioc_type))
        if VT_KEY:
            source_results.append(_vt_enrich(client, enrich_value, ioc_type))
        if AB_KEY and ioc_type == "ip":
            source_results.append(_abuseipdb_enrich(client, enrich_value))

        for sr in source_results:
            if not sr or sr.get("error"):
                continue
            result["sources"].append(sr["source"])
            result["reputation_score"] = max(result["reputation_score"], sr.get("score", 0))
            result["malicious"]        = result["malicious"] or sr.get("malicious", False)
            result["country"]          = result["country"] or sr.get("country", "")
            result["isp"]              = result["isp"] or sr.get("isp", "")
            result["tags"].extend(t for t in sr.get("tags", []) if t not in result["tags"])
            if sr.get("summary"):
                result["summary"] += sr["summary"] + " "

    result["summary"] = result["summary"].strip() or "No threat intelligence found."
    return json.dumps(result)


@mcp.tool()
def search_intel(query: str, source: str = "all", top_k: int = 4) -> str:
    """
    Semantic search over the JARVIS knowledge base (MITRE, Sigma rules, CVEs, past incidents).
    Returns the most relevant documents for the given query.

    Args:
        query:  Natural language query e.g. "PowerShell lateral movement" or "T1059"
        source: Filter by source — "mitre" | "sigma" | "cve" | "incident" | "all"
        top_k:  Number of results to return (default 4)
    """
    if not qdrant or not embedder:
        return json.dumps({"error": "Qdrant not configured. Add QDRANT_URL to .env", "results": []})

    try:
        vec = embedder.encode(query, normalize_embeddings=True).tolist()

        q_filter = None
        if source != "all":
            q_filter = Filter(must=[FieldCondition(key="source", match=MatchValue(value=source))])

        response = qdrant.query_points(
            collection_name=COLLECTION,
            query=vec,
            limit=top_k,
            query_filter=q_filter,
            with_payload=True,
        )

        results = [
            {
                "score":  round(p.score, 3),
                "source": p.payload.get("source", ""),
                "title":  p.payload.get("title", ""),
                "text":   p.payload.get("text", "")[:400],
                "tags":   p.payload.get("tags", []),
            }
            for p in response.points
        ]

        return json.dumps({"query": query, "results": results})

    except Exception as e:
        return json.dumps({"error": str(e), "results": []})


@mcp.tool()
def lookup_mitre(tactic_or_technique_id: str) -> str:
    """
    Look up any MITRE ATT&CK tactic or technique by ID or keyword.
    Covers all 14 tactics and 600+ techniques.

    Args:
        tactic_or_technique_id: ID like "TA0006" / "T1110", or keyword like "brute force"
    """
    tid = tactic_or_technique_id.upper().strip()

    if tid in MITRE_REF:
        e = MITRE_REF[tid]
        return json.dumps({"id": tid, "name": e["name"], "desc": e["desc"],
                           "tactics": e["tactics"], "url": e["url"], "found": True})

    query = tactic_or_technique_id.lower()
    for mid, e in MITRE_REF.items():
        if query in e["name"].lower() or query in e["desc"].lower():
            return json.dumps({"id": mid, "name": e["name"], "desc": e["desc"],
                               "tactics": e["tactics"], "url": e["url"],
                               "found": True, "matched_by": "fuzzy"})

    return json.dumps({
        "id": tactic_or_technique_id, "found": False,
        "total_in_db": len(MITRE_REF),
        "hint": "Try an ID like T1059 or TA0002, or a keyword like 'powershell'",
    })


@mcp.tool()
def refresh_mitre() -> str:
    """Force re-download of the full MITRE ATT&CK dataset."""
    global MITRE_REF
    MITRE_REF = _fetch_and_cache_mitre()
    return json.dumps({"refreshed": True, "total_entries": len(MITRE_REF)})


@mcp.tool()
def profile_threat_actor(techniques: list) -> str:
    """
    Match a list of MITRE technique IDs (e.g. ['T1003', 'T1059.003']) against
    known threat actor groups in the MITRE STIX cache. Returns top-5 APT matches
    ranked by technique overlap score.

    Args:
        techniques: List of MITRE technique IDs extracted from the alert
    """
    if not os.path.exists(MITRE_STIX_FULL_FILE):
        # Try a live fetch to build the full cache
        _fetch_and_cache_mitre()

    if not os.path.exists(MITRE_STIX_FULL_FILE):
        return json.dumps({
            "actors":  [],
            "summary": "Full STIX cache not available — run refresh_mitre first.",
        })

    try:
        with open(MITRE_STIX_FULL_FILE) as f:
            cache = json.load(f)
    except Exception as e:
        return json.dumps({"actors": [], "summary": f"Cache read error: {e}"})

    objects = cache.get("objects", [])

    # Index every STIX object by its ID for fast relationship lookups
    obj_by_id: dict = {o["id"]: o for o in objects if "id" in o}

    # Collect intrusion-set objects (APT groups / threat actors)
    actors: dict = {
        o["id"]: o
        for o in objects
        if o.get("type") == "intrusion-set"
    }

    # Build actor_id → set of technique IDs from relationship objects
    actor_techniques: dict = defaultdict(set)
    for rel in objects:
        if rel.get("type") != "relationship":
            continue
        if rel.get("relationship_type") != "uses":
            continue
        src = rel.get("source_ref", "")
        tgt = rel.get("target_ref", "")
        if src.startswith("intrusion-set--") and tgt.startswith("attack-pattern--"):
            tgt_obj = obj_by_id.get(tgt, {})
            for ref in tgt_obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    actor_techniques[src].add(ref["external_id"])

    # Normalise input: keep both T1234.001 and its parent T1234
    input_techs: set = set()
    for t in techniques:
        if isinstance(t, dict):
            t = t.get("id") or t.get("technique_id") or ""
        t = str(t).upper().strip()
        if t.startswith("T") and len(t) >= 5:
            input_techs.add(t)
            if "." in t:
                input_techs.add(t.split(".")[0])  # also match parent technique

    if not input_techs:
        return json.dumps({"actors": [], "summary": "No valid technique IDs supplied."})

    # Score every actor by overlap with input techniques
    # Minimum bar: require at least 2 matched techniques when we have ≥2 input TTPs.
    # With only 1 input TTP every matching actor gets score=1.0 — meaningless.
    # In that case we still return results but flag confidence as "low".
    single_ttp_mode = len(input_techs) <= 1

    scored = []
    for actor_id, actor_obj in actors.items():
        a_techs = actor_techniques.get(actor_id, set())
        overlap = input_techs & a_techs
        if not overlap:
            continue
        match_count = len(overlap)
        # When we have multiple TTPs, require at least 2 to match before including
        if not single_ttp_mode and match_count < 2:
            continue
        match_score = round(match_count / max(len(input_techs), 1), 3)
        # Confidence label: contextualises the score for the narrative
        if single_ttp_mode:
            confidence = "low"       # only 1 TTP — can't discriminate actors
        elif match_count >= 4:
            confidence = "high"
        elif match_count >= 2:
            confidence = "medium"
        else:
            confidence = "low"
        scored.append({
            "name":                    actor_obj.get("name", "Unknown"),
            "aliases":                 actor_obj.get("aliases", [])[:5],
            "description":             (actor_obj.get("description") or "")[:400],
            "matched_techniques":      sorted(overlap),
            "match_count":             match_count,
            "match_score":             match_score,
            "confidence":              confidence,
            "total_known_techniques":  len(a_techs),
        })

    # Sort: primary = overlap count, secondary = match score
    scored.sort(key=lambda x: (x["match_count"], x["match_score"]), reverse=True)
    top5 = scored[:5]

    if top5:
        conf_note = (
            " NOTE: only 1 TTP supplied — attribution confidence is LOW. "
            "Extract more techniques for reliable profiling."
            if single_ttp_mode else ""
        )
        summary = (
            f"Top {len(top5)} actor(s) matched from {len(input_techs)} input TTP(s).{conf_note} "
            f"Input techniques: {sorted(input_techs)}."
        )
    else:
        summary = (
            "No matching threat actors found for the detected TTPs. "
            "Activity may be novel, unattributed, or use only generic techniques."
            if not single_ttp_mode else
            "Only 1 TTP supplied — all actors that use it match at score=1.0. "
            "Not returning results; extract more techniques for meaningful attribution."
        )
        top5 = []  # suppress low-signal results when single TTP and we chose to hide

    return json.dumps({"actors": top5, "summary": summary})


if __name__ == "__main__":
    mcp.run(transport="stdio")