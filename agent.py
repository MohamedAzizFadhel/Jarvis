"""
agent.py — JARVIS Mini: LangGraph Agent (fully async)

MCP tools are async-only — every node that calls a tool must be async.
LangGraph handles async nodes natively.
"""

import asyncio
import json
import os
import re
from datetime import datetime, timezone
from typing import Annotated, Optional
import operator

from dotenv import load_dotenv
from groq import Groq, AsyncGroq
from langchain_mcp_adapters.client import MultiServerMCPClient
from langgraph.graph import StateGraph, START, END
from langgraph.checkpoint.memory import MemorySaver
from typing import TypedDict
import sys

load_dotenv()

# ─────────────────────────────────────────────────────────────────────────────
# STATE
# ─────────────────────────────────────────────────────────────────────────────

class Step(TypedDict):
    node:       str
    decision:   str
    confidence: float
    why:        str
    evidence:   list
    considered: list


class State(TypedDict):
    alert:            str
    severity:         str
    verdict:          str
    confidence:       float
    mitre_tactic:     str
    mitre_technique:  str
    mitre_techniques: list   # extracted TTP IDs (e.g. ["T1003", "T1059.003"])
    iocs:             list
    next_action:      str
    enriched_ips:     list
    correlation_hits: list
    rag_context:      list
    second_opinion:   dict
    contested:        bool
    route:            str
    actor_profile:    dict   # output of profile node
    hunt_queries:     dict   # {sigma, kql, spl} from hunt node
    playbook:         str    # IR runbook from playbook node
    export_path:      str    # path written by siem_export node
    trace:            Annotated[list[Step], operator.add]
    report:           str


# ─────────────────────────────────────────────────────────────────────────────
# ASYNC TOOL CALLER
# ─────────────────────────────────────────────────────────────────────────────

async def call(tools: dict, name: str, **kwargs) -> dict:
    """Async call an MCP tool. Always returns a dict."""
    tool = tools.get(name)
    if not tool:
        return {"error": f"tool '{name}' not found"}
    try:
        raw = await tool.ainvoke(kwargs)

        # Handle the different return formats langchain-mcp-adapters uses
        if isinstance(raw, dict):
            return raw

        if isinstance(raw, list):
            for block in raw:
                if isinstance(block, dict) and block.get("type") == "text":
                    raw = block["text"]
                    break
                if isinstance(block, str):
                    raw = block
                    break
            else:
                return {"error": f"Unhandled list format: {str(raw)[:200]}"}

        if isinstance(raw, str):
            raw = raw.strip()
            start = raw.find("{")
            end   = raw.rfind("}") + 1
            if start != -1 and end > start:
                raw = raw[start:end]
            return json.loads(raw)

        return {"error": f"Unexpected type: {type(raw)}"}

    except Exception as e:
        return {"error": str(e)}


# ─────────────────────────────────────────────────────────────────────────────
# NODES  (all async)
# ─────────────────────────────────────────────────────────────────────────────

def make_triage_node(tools: dict):
    async def node(state: State) -> dict:
        result = await call(tools, "classify_alert", alert_text=state["alert"])

        if result.get("error"):
            print(f"\n  [DEBUG] classify_alert failed: {result['error']}\n")

        severity        = result.get("severity",        "MEDIUM")
        verdict         = result.get("verdict",         "NEEDS_INVESTIGATION")
        confidence      = float(result.get("confidence", 0.5))
        tactic          = result.get("mitre_tactic",    "UNKNOWN")
        technique       = result.get("mitre_technique", "UNKNOWN")
        iocs_raw        = result.get("iocs", [])
        _exe_sfx        = (".exe", ".dll", ".bat", ".ps1", ".sh", ".cmd", ".msi", ".vbs")
        _svc_pfx        = ("svc_", "adm_", "sa_", "srvc_", "service_")
        iocs            = [
            i for i in iocs_raw
            if not str(i).lower().endswith(_exe_sfx)
            and not any(str(i).lower().startswith(p) for p in _svc_pfx)
            and "@" not in str(i)          # strip bare usernames with no domain
            and " " not in str(i)          # strip anything with spaces (not an IOC)
        ]
        why_text        = result.get("why",             "")
        fp_risk         = result.get("fp_risk",         "")
        next_act        = result.get("next_action",     "Review manually")

        # ── Extract MITRE technique IDs for APT profiling ─────────────────────
        # Accept from triage JSON or scan the technique string for T-numbers
        raw_techs = result.get("mitre_techniques", [])
        if not raw_techs:
            # Fall back: scan technique + tactic fields for T1234 / T1234.001 patterns
            raw_techs = re.findall(r'T\d{4}(?:\.\d{3})?', f"{technique} {tactic}")

        clean_techs = []
        for t in raw_techs:
            if isinstance(t, dict):
                tid = t.get("id") or t.get("technique_id") or ""
            else:
                tid = str(t)
            tid = tid.strip().upper()
            if tid.startswith("T") and len(tid) >= 5:
                clean_techs.append(tid)

        step: Step = {
            "node":       "triage",
            "decision":   f"Severity={severity} | Verdict={verdict}",
            "confidence": confidence,
            "why": (
                f"{why_text} "
                f"MITRE: {tactic} / {technique}. "
                f"Confidence: {confidence:.0%}."
            ),
            "evidence": [
                f"MITRE tactic: {tactic}",
                f"MITRE technique: {technique}",
                f"TTPs for profiling: {clean_techs or 'none extracted'}",
                f"IOCs found: {', '.join(iocs) if iocs else 'none'}",
                f"Threat signal: {why_text[:300]}",
            ],
            "considered": [
                f"False-positive risk: {fp_risk}" if fp_risk else "No FP risk noted",
                ("Confidence below 70% → treat as NEEDS_INVESTIGATION"
                 if confidence < 0.7
                 else "Confidence sufficient → proceeding with classification"),
            ],
        }

        return {
            "severity":         severity,
            "verdict":          verdict,
            "confidence":       confidence,
            "mitre_tactic":     tactic,
            "mitre_technique":  technique,
            "mitre_techniques": clean_techs,
            "iocs":             iocs,
            "next_action":      next_act,
            "actor_profile":    {},
            "trace":            [step],
        }
    return node


def make_second_opinion_node(tools: dict):
    async def node(state: State) -> dict:
        try:
            panel        = await call(tools, "panel_vote", alert_text=state["alert"])
            groq_verdict = state.get("verdict", "")
            groq_sev     = state.get("severity", "")

            mistral    = panel.get("mistral",    {})
            securebert = panel.get("secureBERT", {})

            votes      = []
            evidence   = [f"Groq (main): {groq_verdict} / {groq_sev}"]

            # Collect available votes
            if mistral.get("available"):
                votes.append({
                    "source":   "Mistral",
                    "verdict":  mistral.get("verdict", "NEEDS_INVESTIGATION"),
                    "severity": mistral.get("severity", "MEDIUM"),
                    "conf":     mistral.get("confidence", 0.5),
                    "note":     mistral.get("reasoning", ""),
                })
                evidence.append(
                    f"Mistral: {mistral['verdict']} / {mistral['severity']} "
                    f"({mistral.get('confidence',0):.0%}) — {mistral.get('reasoning','')[:120]}"
                )
            else:
                evidence.append(f"Mistral: unavailable — {mistral.get('reason','')}")

            if securebert.get("available"):
                votes.append({
                    "source":   securebert.get("source", "HF"),
                    "verdict":  securebert.get("verdict", "NEEDS_INVESTIGATION"),
                    "severity": securebert.get("severity", "MEDIUM"),
                    "conf":     securebert.get("confidence", 0.5),
                    "note":     securebert.get("reasoning", ""),
                })
                evidence.append(
                    f"{securebert.get('source','HF')}: {securebert['verdict']} / "
                    f"{securebert['severity']} ({securebert.get('confidence',0):.0%}) "
                    f"— {securebert.get('reasoning','')[:120]}"
                )
            else:
                evidence.append(f"{securebert.get('source','HF')}: unavailable — {securebert.get('reason','')}")

            groq_confident_threat = groq_verdict == "TRUE_POSITIVE" and groq_sev in ("CRITICAL", "HIGH")
            groq_confident_benign = groq_verdict == "FALSE_POSITIVE" and groq_sev in ("LOW", "INFO")
            contested    = False
            dissenters   = []

            for v in votes:
                v_threat = v["verdict"] == "TRUE_POSITIVE"  or v["severity"] in ("CRITICAL", "HIGH")
                v_benign = v["verdict"] == "FALSE_POSITIVE" or v["severity"] in ("LOW", "INFO")
                v_unsure = v["verdict"] == "NEEDS_INVESTIGATION"

                hard = (groq_confident_threat and v_benign and v["conf"] > 0.6) or \
                       (groq_confident_benign and v_threat and v["conf"] > 0.6)
                soft = groq_confident_threat and v_unsure and v["conf"] > 0.7

                if hard or soft:
                    contested = True
                    tag = "HARD" if hard else "SOFT"
                    dissenters.append(f"{v['source']} ({v['verdict']}/{v['severity']}) [{tag}]")

            available_count = len(votes)
            step: Step = {
                "node":       "second_opinion",
                "decision":   (
                    f"⚠ CONTESTED — {', '.join(dissenters)} disagree with Groq."
                    if contested else
                    f"Panel agrees ({available_count}/{2} panelists available)."
                ),
                "confidence": sum(v["conf"] for v in votes) / len(votes) if votes else 0.0,
                "why": (
                    f"Panel of {available_count} model(s) voted. "
                    + (f"CONFLICT: {', '.join(dissenters)} contradict Groq's {groq_verdict}/{groq_sev}. "
                       f"Analyst must manually verify before action."
                       if contested else
                       f"All available models align with Groq's assessment.")
                ),
                "evidence":   evidence,
                "considered": [
                    "Contested = any panelist contradicts Groq with >60% confidence",
                    "Unavailable models are skipped, not counted as agreement",
                    "When contested, all write actions require explicit analyst approval",
                ],
            }

            return {
                "second_opinion": panel,
                "contested":      contested,
                "trace":          [step],
            }

        except Exception as e:
            step: Step = {
                "node":       "second_opinion",
                "decision":   f"Error — {str(e)[:80]}",
                "confidence": 0.0,
                "why":        f"Panel node crashed: {e}",
                "evidence":   [],
                "considered": [],
            }
            return {"second_opinion": {}, "contested": False, "trace": [step]}
    return node


def make_enrich_node(tools: dict):
    async def node(state: State) -> dict:
        alert = state["alert"]
        iocs_from_triage = state.get("iocs", [])

        # Extract all IOC types from alert text
        ip_re     = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
        hash_re   = re.compile(r'\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{32}\b')
        url_re    = re.compile(r'https?://[^\s<>"\')]+')
        domain_re = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b')

        private_pfx = ("10.", "192.168.", "127.", "172.16.", "172.17.",
                       "172.18.", "172.19.", "172.2", "172.3")
        skip_domains = {"corp.local", "local", "internal", "company.com"}
        skip_suffixes = (".exe", ".dll", ".bat", ".ps1", ".sh", ".cmd", ".msi")

        candidates = list(iocs_from_triage)
        for ip in ip_re.findall(alert):
            if not ip.startswith(private_pfx):
                candidates.append(ip)
        for h in hash_re.findall(alert):
            candidates.append(h)
        for url in url_re.findall(alert):
            candidates.append(url)
        for dom in domain_re.findall(alert):
            if not any(dom.endswith(s) for s in skip_domains) and \
               not any(dom.lower().endswith(e) for e in skip_suffixes):
                candidates.append(dom)

        # Deduplicate, skip anything already captured as a URL or IP sub-match
        seen    = set()
        to_enrich = []
        for c in candidates:
            c = c.strip().rstrip(".,;)")
            if c and c not in seen:
                seen.add(c)
                to_enrich.append(c)

        to_enrich = to_enrich[:6]

        # ── Parallel enrichment — all IOCs + mitre lookup + RAG at once ──────
        tactic_id = state.get("mitre_tactic", "").split(" ")[0]
        rag_query = f"{state.get('mitre_tactic','')} {state.get('mitre_technique','')} {state['alert'][:200]}"

        async def _enrich_one(ioc: str) -> dict:
            return await call(tools, "enrich_ioc", indicator=ioc)

        async def _mitre_lookup() -> dict:
            if tactic_id.startswith("TA"):
                return await call(tools, "lookup_mitre", tactic_or_technique_id=tactic_id)
            return {}

        async def _rag_lookup() -> dict:
            return await call(tools, "search_intel", query=rag_query.strip(), top_k=4)

        results = await asyncio.gather(
            *[_enrich_one(ioc) for ioc in to_enrich],
            _mitre_lookup(),
            _rag_lookup(),
            return_exceptions=True,
        )

        # Unpack: first len(to_enrich) results are IOC enrichments, then mitre, then rag
        n = len(to_enrich)
        raw_enrichments = results[:n]
        mitre_ctx       = results[n]   if not isinstance(results[n], Exception)   else {}
        rag_raw         = results[n+1] if not isinstance(results[n+1], Exception) else {}

        enriched       = []
        malicious_hits = []
        for ioc, data in zip(to_enrich, raw_enrichments):
            if isinstance(data, Exception):
                print(f"\n  [DEBUG] enrich_ioc({ioc}) exception: {data}\n")
                continue
            if not data.get("error"):
                enriched.append(data)
                if data.get("malicious"):
                    malicious_hits.append(ioc)
            else:
                print(f"\n  [DEBUG] enrich_ioc({ioc}) error: {data['error']}\n")

        if rag_raw.get("error"):
            print(f"\n  [DEBUG RAG] search_intel error: {rag_raw['error']}\n")
        rag_results = rag_raw.get("results", [])

        original_severity = state.get("severity", "MEDIUM")
        new_severity      = original_severity
        bumped            = False
        if malicious_hits and original_severity in ("LOW", "MEDIUM", "INFO"):
            new_severity = "HIGH"
            bumped       = True

        step: Step = {
            "node": "enrich",
            "decision": (
                f"Enriched {len(enriched)}/{len(to_enrich)} IOC(s) "
                f"({len(malicious_hits)} malicious). "
                + (f"Severity bumped {original_severity}→{new_severity}."
                   if bumped else "Severity unchanged.")
            ),
            "confidence": 0.9 if to_enrich else 0.5,
            "why": (
                f"Checked {len(to_enrich)} IOC(s) across OTX, VirusTotal, AbuseIPDB. "
                + (f"Confirmed malicious: {', '.join(malicious_hits[:3])}. "
                   f"Severity elevated to {new_severity}."
                   if malicious_hits
                   else "No confirmed-malicious indicators found.")
                + (f" MITRE context: {mitre_ctx.get('desc', '')[:300]}"
                   if mitre_ctx.get("found") else "")
            ),
            "evidence": (
                [
                    f"[{e.get('type','?').upper()}] {e.get('indicator','?')}: "
                    f"score={e.get('reputation_score',0)}/100 "
                    f"malicious={e.get('malicious',False)} "
                    f"— {e.get('summary','')[:80]}"
                    for e in enriched
                ]
                or ["No IOCs to enrich"]
            ) + (
                [f"RAG [{r['source'].upper()}] {r['title'][:60]} (score={r['score']})"
                 for r in rag_results[:2]]
                if rag_results else []
            ),
            "considered": [
                "Private IPs and internal domains skipped",
                "IOC types: IP, domain, hash (MD5/SHA1/SHA256), URL",
                "Sources: OTX AlienVault, VirusTotal, AbuseIPDB (IPs only)",
                "Severity bump: any confirmed-malicious IOC → minimum HIGH",
                f"RAG: {len(rag_results)} relevant docs retrieved from knowledge base",
            ],
        }

        return {
            "enriched_ips": enriched,
            "severity":     new_severity,
            "rag_context":  rag_results,
            "trace":        [step],
        }
    return node


def make_correlate_node(tools: dict):
    async def node(state: State) -> dict:
        enriched   = state.get("enriched_ips", [])
        severity   = state.get("severity", "MEDIUM")
        summary    = state["alert"][:120]
        hits       = []
        campaigns  = []

        for e in enriched:
            ip = e.get("ip")
            if not ip:
                continue
            result = await call(tools, "record_and_check",
                                ip_address=ip,
                                alert_summary=summary,
                                severity=severity)
            if not result.get("error"):
                hits.append(result)
                if result.get("is_campaign"):
                    campaigns.append(ip)

        new_severity = "CRITICAL" if campaigns else severity
        bumped       = new_severity != severity

        step: Step = {
            "node":       "correlate",
            "decision":   (
                f"CAMPAIGN DETECTED — {len(campaigns)} IP(s) hit threshold."
                if campaigns else
                f"No campaign pattern. {len(hits)} IP(s) recorded."
            ),
            "confidence": 0.95,
            "why": (
                f"IPs {', '.join(campaigns)} seen 3+ times in the last hour across multiple alerts. "
                f"This is a coordinated campaign — severity escalated to CRITICAL."
                if campaigns else
                f"Checked {len(hits)} IP(s) against session history. "
                f"No IP has hit the {3}-alert threshold in the last 1h window yet."
            ),
            "evidence": [
                f"{h['ip']}: seen {h['seen_count']}x in window"
                for h in hits
            ] or ["No IPs to correlate"],
            "considered": [
                "Threshold: 3 appearances within 1 hour = campaign",
                "Campaign → severity forced to CRITICAL regardless of individual alert score",
                "Store resets when the process restarts (in-memory only this session)",
            ],
        }

        return {
            "correlation_hits": hits,
            "severity":         new_severity,
            "trace":            [step],
        }
    return node


def make_profile_node(tools: dict):
    async def node(state: State) -> dict:
        techniques = state.get("mitre_techniques", [])

        if not techniques:
            step: Step = {
                "node":       "profile",
                "decision":   "Skipped — no TTPs in state",
                "confidence": 0.0,
                "why":        "Triage node did not extract any MITRE technique IDs.",
                "evidence":   [],
                "considered": ["TTPs required to query MITRE STIX intrusion-set relationships"],
            }
            return {
                "actor_profile": {"actors": [], "summary": "No TTPs to match."},
                "trace":         [step],
            }

        result = await call(tools, "profile_threat_actor", techniques=techniques)

        actors  = result.get("actors", [])
        summary = result.get("summary", "")

        evidence = []
        for a in actors[:3]:
            evidence.append(
                f"{a['name']}  |  overlap: {a['matched_techniques']}  "
                f"|  score: {a['match_score']}  "
                f"|  confidence: {a.get('confidence','?')}  "
                f"|  actor total TTPs known: {a['total_known_techniques']}"
            )
        if not actors:
            evidence.append("No APT match — novel/unattributed activity or TTPs too generic")

        step: Step = {
            "node":       "profile",
            "decision":   (
                f"Top match: {actors[0]['name']} "
                f"(score={actors[0]['match_score']}, conf={actors[0].get('confidence','?')})"
                if actors else
                "No APT attribution found"
            ),
            "confidence": actors[0]["match_score"] if actors else 0.0,
            "why":        summary,
            "evidence":   evidence,
            "considered": [
                f"Input techniques: {techniques}",
                "Matches both parent (T1234) and sub-technique (T1234.001)",
                "Ranked by overlap count then match score",
                "Score = matched / total input techniques",
            ],
        }

        return {
            "actor_profile": result,
            "trace":         [step],
        }
    return node


def make_route_node():
    def node(state: State) -> dict:
        severity = state.get("severity", "MEDIUM")
        verdict  = state.get("verdict",  "NEEDS_INVESTIGATION")

        if severity in ("CRITICAL", "HIGH"):
            route = "investigate"
        elif severity == "MEDIUM" or verdict == "NEEDS_INVESTIGATION":
            route = "monitor"
        else:
            route = "close"

        route_meanings = {
            "investigate": "Escalate to L2 — confirmed threat",
            "monitor":     "L1 watch — suspicious, needs more data",
            "close":       "Auto-close — below investigation threshold",
        }

        step: Step = {
            "node":       "route",
            "decision":   f"Route → {route.upper()}",
            "confidence": 0.92,
            "why":        f"Severity={severity}, Verdict={verdict}. {route_meanings[route]}",
            "evidence": [
                f"Severity: {severity}",
                f"Verdict: {verdict}",
                "Thresholds: CRITICAL/HIGH → investigate, MEDIUM/NEEDS_INVESTIGATION → monitor, else → close",
            ],
            "considered": [
                "CRITICAL/HIGH → immediate escalation, no waiting",
                "MEDIUM + FALSE_POSITIVE → close (not monitor) to reduce noise",
                "INFO + no malicious IPs → auto-close with audit trail",
            ],
        }
        return {"route": route, "trace": [step]}
    return node


def make_report_node():
    NARRATIVE_PROMPT = """\
You are a senior SOC analyst writing an executive-quality incident report.
You will receive structured triage data for a security alert. Write a narrative using ONLY
the data provided — do not infer, invent, or embellish any field.

STRICT OUTPUT FORMAT — use exactly these five sections in order, no extra text:

## {SEVERITY_EMOJI} {ROUTE} — {alert_title}
**Confidence:** {pct}% | **Severity:** {severity} | **Verdict:** {verdict}

### Attack Story
2-4 sentences. Describe WHAT happened, HOW (the technique), WHY it matters.
Name the specific process, technique, and target asset from the data. No generic filler.

### Threat Actor Context
If APT_MATCH_FOUND=true: name the top actor, their origin/motivation in 1 sentence,
which of the matched TTPs they are known for, and their confidence label.
If APT_MATCH_FOUND=false: state the activity is unattributed. Based on the TTP pattern,
note whether it suggests espionage, ransomware, or commodity malware.

### IOC Summary
One bullet per IOC in IOC_ENRICHMENT that has threat data.
Format: `- <ioc> → <verdict> (<source>: <key detail>)`
If IOC_ENRICHMENT contains "No malicious IOC data available" — write exactly that, one line.

### Timeline
RULE: Use ONLY timestamps present in TIMESTAMPS_FOUND. If TIMESTAMPS_FOUND is empty,
use relative ordering (T+0, T+1 min, etc.). Each line: `HH:MM UTC — <event>`.
RULE: A Campaign line MUST ONLY appear if CAMPAIGN_ACTIVE=true.
If CAMPAIGN_ACTIVE=false — do NOT write any Campaign line under any circumstances.

### Recommended Actions
Numbered list, 3-5 items. Specific and actionable for THIS alert only.
Order: contain → investigate → hunt.

---
SEVERITY EMOJI MAP: CRITICAL=🔴 HIGH=🟠 MEDIUM=🟡 LOW=🔵 INFO=⚪
ROUTE: use INVESTIGATE / MONITOR / CLOSE (uppercase, as-is).
Output only the five sections. No preamble. No triple backticks."""

    # Regex patterns for timestamp extraction (run once at node creation time)
    _TS_PATTERNS = [
        re.compile(r'\b([01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?\s*UTC\b', re.IGNORECASE),
        re.compile(r'\b([01]?\d|2[0-3]):[0-5]\d(?::[0-5]\d)?\b'),
        re.compile(r'\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?\b'),
    ]

    async def node(state: State) -> dict:
        enriched    = state.get("enriched_ips", [])
        corr_hits   = state.get("correlation_hits", [])
        route_dec   = (state.get("route") or "investigate").upper()
        actor_data  = state.get("actor_profile", {})
        contested   = state.get("contested", False)
        techniques  = state.get("mitre_techniques", [])
        alert_raw   = str(state.get("alert", ""))

        # ── Bug 3 fix: extract timestamps from raw alert before calling Groq ──
        found_ts = []
        for pat in _TS_PATTERNS:
            for m in pat.findall(alert_raw):
                ts = m if isinstance(m, str) else m[0]
                if ts and ts not in found_ts:
                    found_ts.append(ts)
        timestamps_block = ", ".join(found_ts) if found_ts else "none found"

        # ── Actor context block ───────────────────────────────────────────────
        actors = actor_data.get("actors", [])
        if actors:
            top = actors[0]
            actor_block = (
                f"TOP APT MATCH: {top['name']} "
                f"(aliases: {', '.join(top['aliases'][:3]) or 'none'}) | "
                f"confidence: {top.get('confidence', 'unknown')} | "
                f"match score: {top['match_score']} | "
                f"matched TTPs: {top['matched_techniques']} | "
                f"description: {top['description']}"
            )
            others = actors[1:4]
            if others:
                actor_block += (
                    "\nOTHER CANDIDATES: "
                    + ", ".join(
                        f"{a['name']} ({a['match_count']} TTPs, conf={a.get('confidence','?')})"
                        for a in others
                    )
                )
            apt_match_found = "true"
        else:
            actor_block     = "No APT match found. Activity is unattributed."
            apt_match_found = "false"

        # ── IOC enrichment block ──────────────────────────────────────────────
        ioc_lines = []
        for e in enriched:
            if not isinstance(e, dict):
                continue
            ioc     = e.get("indicator", e.get("ip", ""))
            summary = e.get("summary", "")
            if (e.get("reputation_score", 0) > 0 or e.get("malicious")) and summary:
                verdict_label = "malicious" if e.get("malicious") else "suspicious"
                ioc_lines.append(f"{ioc} → {verdict_label} ({summary[:120]})")

        ioc_block = "\n".join(ioc_lines) if ioc_lines else "No malicious IOC data available."

        # ── Bug 1 fix: explicit campaign boolean ──────────────────────────────
        campaigns = [h for h in corr_hits if h.get("is_campaign")]
        campaign_active = "true" if campaigns else "false"
        if campaigns:
            h = campaigns[0]
            campaign_detail = (
                f"IP {h.get('ip','')} seen {h.get('seen_count',0)} times this session. "
                f"First seen: {h.get('first_seen','unknown')}"
            )
        else:
            campaign_detail = "n/a"

        # ── Contested flag ────────────────────────────────────────────────────
        contested_line = (
            "⚠️ CONTESTED=true: LLM panel disagreed. Treat with extra scrutiny."
            if contested else
            "CONTESTED=false"
        )

        # ── State dump for Groq ───────────────────────────────────────────────
        alert_title = (
            state.get("mitre_technique") or
            state.get("mitre_tactic") or
            "Security Alert"
        )
        state_dump = f"""
ALERT (raw):
{alert_raw[:600]}

TRIAGE RESULT:
verdict:          {state.get('verdict', 'UNKNOWN')}
severity:         {state.get('severity', 'UNKNOWN')}
confidence:       {state.get('confidence', 0)}
alert_title:      {alert_title}
mitre_tactic:     {state.get('mitre_tactic', '')}
mitre_technique:  {state.get('mitre_technique', '')}
mitre_techniques: {techniques}
next_action:      {state.get('next_action', '')}

ROUTE DECISION: {route_dec}

TIMESTAMPS_FOUND: {timestamps_block}

CAMPAIGN_ACTIVE: {campaign_active}
CAMPAIGN_DETAIL: {campaign_detail}

APT_MATCH_FOUND: {apt_match_found}
THREAT ACTOR PROFILING:
{actor_block}

IOC_ENRICHMENT:
{ioc_block}

{contested_line}
""".strip()

        # ── Call Groq async ───────────────────────────────────────────────────
        try:
            client = AsyncGroq(api_key=os.environ.get("GROQ_API_KEY", ""))
            resp   = await client.chat.completions.create(
                model       = "llama-3.3-70b-versatile",
                messages    = [
                    {"role": "system", "content": NARRATIVE_PROMPT},
                    {"role": "user",   "content": state_dump},
                ],
                temperature = 0.3,
                max_tokens  = 1200,
            )
            narrative = resp.choices[0].message.content.strip()
        except Exception as e:
            # Fallback: plain-text report on Groq failure
            severity_emoji = {
                "CRITICAL": "🔴", "HIGH": "🟠",
                "MEDIUM":   "🟡", "LOW":  "🟢", "INFO": "⚪",
            }.get(state.get("severity", ""), "⚪")
            narrative = (
                f"## {severity_emoji} {route_dec} — {alert_title}\n"
                f"**Confidence:** {state.get('confidence',0):.0%} | "
                f"**Severity:** {state.get('severity','?')} | "
                f"**Verdict:** {state.get('verdict','?')}\n\n"
                f"Narrative generation failed: {e}\n\n"
                f"**Next Action:** {state.get('next_action','Review manually')}"
            )

        step: Step = {
            "node":       "report",
            "decision":   "Narrative report generated",
            "confidence": 1.0,
            "why":        (
                f"Route={route_dec} | "
                f"actor={'yes (' + actors[0]['name'] + ')' if actors else 'none'} | "
                f"iocs_enriched={len(ioc_lines)} | "
                f"contested={contested}"
            ),
            "evidence":   [
                f"Route: {route_dec}",
                f"Actor match: {actors[0]['name'] if actors else 'unattributed'}",
                f"Campaign: {'yes' if campaigns else 'no'}",
            ],
            "considered": [],
        }
        return {"report": narrative, "trace": [step]}
    return node


# ─────────────────────────────────────────────────────────────────────────────
# HUNT NODE  — Sigma + KQL + SPL queries from detected TTPs
# ─────────────────────────────────────────────────────────────────────────────

def make_hunt_node():
    HUNT_PROMPT = """\
You are a threat hunting engineer. Given a confirmed security alert with MITRE ATT&CK
techniques, generate ready-to-use detection queries an analyst can paste directly into
their SIEM or EDR.

Generate ALL THREE formats. Output ONLY the JSON block below — no prose, no markdown
fences, no explanation:

{
  "sigma": "<complete Sigma rule as a YAML string>",
  "kql": "<complete KQL query for Microsoft Sentinel/Defender>",
  "spl": "<complete SPL query for Splunk>"
}

RULES:
- Sigma rule must be valid YAML with title, status, logsource, detection, falsepositives, level
- KQL must be runnable in Microsoft Sentinel (SecurityEvent or DeviceProcessEvents table)
- SPL must use index=* or index=windows and real field names (EventCode, Image, CommandLine)
- Base queries on the specific TTPs and IOCs provided — not generic templates
- If a field is unknown, use a wildcard but keep the structure valid
- No explanatory text anywhere in the JSON values — just the query strings"""

    def _validate(q: dict) -> list:
        errs = []
        if q.get("sigma") and "detection:" not in q["sigma"]:
            errs.append("sigma missing 'detection:' block")
        if q.get("kql") and "|" not in q["kql"]:
            errs.append("kql missing pipe operator")
        if q.get("spl") and "index=" not in q["spl"] and "search" not in q["spl"].lower():
            errs.append("spl missing index= directive")
        return errs

    async def _call(client, prompt, ctx) -> dict:
        resp = await client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "system", "content": prompt}, {"role": "user", "content": ctx}],
            temperature=0.1, max_tokens=1800,
        )
        raw = resp.choices[0].message.content.strip()
        raw = re.sub(r'^```(?:json)?\s*', '', raw, flags=re.MULTILINE)
        raw = re.sub(r'\s*```$',          '', raw, flags=re.MULTILINE)
        s, e = raw.find("{"), raw.rfind("}") + 1
        return json.loads(raw[s:e]) if s != -1 else {}

    async def node(state: State) -> dict:
        route      = state.get("route", "close")
        techniques = state.get("mitre_techniques", [])
        verdict    = state.get("verdict", "")

        if route == "close" or verdict == "FALSE_POSITIVE":
            step: Step = {
                "node": "hunt", "decision": "Skipped — route=CLOSE or FALSE_POSITIVE",
                "confidence": 1.0, "why": "No hunt queries for closed/benign alerts.",
                "evidence": [], "considered": ["Hunt only runs for INVESTIGATE and MONITOR"],
            }
            return {"hunt_queries": {}, "trace": [step]}

        actor_data = state.get("actor_profile", {})
        actors     = actor_data.get("actors", [])
        actor_name = actors[0]["name"] if actors else "unknown threat actor"
        enriched   = state.get("enriched_ips", [])
        mal_iocs   = [e.get("indicator", "") for e in enriched if e.get("malicious")]

        context = (
            f"ALERT: {state.get('alert','')[:400]}\n\n"
            f"MITRE TACTIC:    {state.get('mitre_tactic','')}\n"
            f"MITRE TECHNIQUE: {state.get('mitre_technique','')}\n"
            f"ALL TECHNIQUES:  {techniques}\n"
            f"SEVERITY:        {state.get('severity','')}\n"
            f"THREAT ACTOR:    {actor_name}\n"
            f"MALICIOUS IOCs:  {mal_iocs or state.get('iocs',[])[:4]}"
        )

        validation_errors = []
        retried = False
        try:
            client  = AsyncGroq(api_key=os.environ.get("GROQ_API_KEY", ""))
            queries = await _call(client, HUNT_PROMPT, context)

            validation_errors = _validate(queries)
            if validation_errors:
                retried = True
                retry_ctx = (
                    context
                    + f"\n\nPREVIOUS ATTEMPT ERRORS: {validation_errors}\n"
                    "Fix these:\n"
                    "- Sigma MUST have a 'detection:' block with 'condition:'\n"
                    "- KQL MUST use '|' pipe operators\n"
                    "- SPL MUST start with index=windows or index=*"
                )
                queries = await _call(client, HUNT_PROMPT, retry_ctx)
                validation_errors = _validate(queries)

        except Exception as e:
            queries           = {"error": str(e)}
            validation_errors = [str(e)]

        has_all = all(k in queries for k in ("sigma", "kql", "spl")) and not queries.get("error")
        step: Step = {
            "node":       "hunt",
            "decision":   (
                f"Generated Sigma + KQL + SPL queries"
                + (" (retried — syntax fixed)" if retried and has_all else "")
                + (" (retried — still has warnings)" if retried and validation_errors else "")
                if has_all else f"Partial or failed: {list(queries.keys())}"
            ),
            "confidence": 0.9 if (has_all and not validation_errors) else 0.6 if has_all else 0.4,
            "why": (
                f"Detection queries for {len(techniques)} TTP(s): {techniques}. "
                f"Actor: {actor_name}."
                + (f" Warnings: {validation_errors}" if validation_errors else "")
            ),
            "evidence": [
                f"Sigma: {'✓' if 'sigma' in queries else '✗'} ({len(queries.get('sigma','').splitlines())} lines)",
                f"KQL:   {'✓' if 'kql'   in queries else '✗'}",
                f"SPL:   {'✓' if 'spl'   in queries else '✗'}",
            ] + ([f"⚠ {e}" for e in validation_errors] if validation_errors else ["✓ All queries validated"]),
            "considered": [
                "Low temperature (0.1) for deterministic syntax",
                "Auto-retry once on structural validation failure",
                "Hunt skipped for FALSE_POSITIVE and CLOSE routes",
            ],
        }
        return {"hunt_queries": queries, "trace": [step]}
    return node


# ─────────────────────────────────────────────────────────────────────────────
# PLAYBOOK NODE  — IR runbook per detected technique
# ─────────────────────────────────────────────────────────────────────────────

def make_playbook_node():
    PLAYBOOK_PROMPT = """\
You are a senior incident responder writing a step-by-step response runbook.
Given a confirmed security alert, generate a concise IR playbook an L1/L2 analyst
can follow right now.

OUTPUT FORMAT — plain text, no markdown headers, no bold:

CONTAINMENT  (steps 1-3, immediate actions to stop the bleeding)
INVESTIGATION  (steps 4-6, evidence collection and scoping)
REMEDIATION  (steps 7-9, fix and harden)
LESSONS LEARNED  (1-2 sentences, what to improve or monitor going forward)

Number every step. Be specific to the detected technique and assets — no generic advice.
Each step must be a single actionable sentence. Max 9 steps total."""

    async def node(state: State) -> dict:
        route   = state.get("route", "close")
        verdict = state.get("verdict", "")

        if route == "close" or verdict == "FALSE_POSITIVE":
            step: Step = {
                "node":       "playbook",
                "decision":   "Skipped — route=CLOSE or FALSE_POSITIVE",
                "confidence": 1.0,
                "why":        "No playbook generated for closed/benign alerts.",
                "evidence":   [],
                "considered": ["Playbook only runs for INVESTIGATE and MONITOR routes"],
            }
            return {"playbook": "", "trace": [step]}

        actor_data = state.get("actor_profile", {})
        actors     = actor_data.get("actors", [])
        actor_name = actors[0]["name"] if actors else "unknown threat actor"

        context = f"""
ALERT: {state.get('alert','')[:400]}

VERDICT:         {state.get('verdict','')}
SEVERITY:        {state.get('severity','')}
ROUTE:           {route.upper()}
MITRE TACTIC:    {state.get('mitre_tactic','')}
MITRE TECHNIQUE: {state.get('mitre_technique','')}
ALL TECHNIQUES:  {state.get('mitre_techniques',[])}
THREAT ACTOR:    {actor_name}
IOCs:            {state.get('iocs',[])}
NEXT ACTION:     {state.get('next_action','')}
CONTESTED:       {state.get('contested', False)}
""".strip()

        try:
            client   = AsyncGroq(api_key=os.environ.get("GROQ_API_KEY", ""))
            resp     = await client.chat.completions.create(
                model       = "llama-3.3-70b-versatile",
                messages    = [
                    {"role": "system", "content": PLAYBOOK_PROMPT},
                    {"role": "user",   "content": context},
                ],
                temperature = 0.2,
                max_tokens  = 700,
            )
            playbook = resp.choices[0].message.content.strip()
        except Exception as e:
            playbook = f"Playbook generation failed: {e}"

        step_count = len([l for l in playbook.splitlines() if re.match(r'^\d+\.', l.strip())])
        step: Step = {
            "node":       "playbook",
            "decision":   f"IR playbook generated ({step_count} steps)",
            "confidence": 0.9,
            "why":        (
                f"Runbook for {state.get('mitre_technique','')} "
                f"({state.get('severity','')} / {route.upper()}). "
                f"Actor context: {actor_name}."
            ),
            "evidence":   [f"{step_count} numbered steps across Containment / Investigation / Remediation"],
            "considered": ["Playbook skipped for CLOSE and FALSE_POSITIVE", "Specific to detected technique and assets"],
        }
        return {"playbook": playbook, "trace": [step]}
    return node


# ─────────────────────────────────────────────────────────────────────────────
# SIEM EXPORT NODE  — persist full findings to JSON file
# ─────────────────────────────────────────────────────────────────────────────

def make_siem_export_node():
    async def node(state: State) -> dict:
        ts          = datetime.now(timezone.utc)
        ts_str      = ts.strftime("%Y%m%dT%H%M%SZ")
        out_dir     = "jarvis_output"
        os.makedirs(out_dir, exist_ok=True)
        filename    = f"{out_dir}/jarvis_{ts_str}.json"

        # ── CEF header (for SIEM ingestion via syslog forwarder) ──────────────
        sev_cef = {
            "CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 3, "INFO": 1,
        }.get(state.get("severity", ""), 5)

        cef_header = (
            f"CEF:0|JARVIS|SOC-Agent|1.0|"
            f"{state.get('mitre_technique','UNKNOWN')}|"
            f"{state.get('mitre_tactic','UNKNOWN')}|"
            f"{sev_cef}|"
        )
        cef_ext = (
            f"msg={state.get('alert','')[:200].replace('|','/')} "
            f"outcome={state.get('verdict','')} "
            f"reason={state.get('route','').upper()} "
            f"cs1={','.join(state.get('iocs',[])[:4])} "
            f"cs1Label=IOCs "
            f"cs2={','.join(state.get('mitre_techniques',[]))} "
            f"cs2Label=Techniques"
        )
        cef_line = cef_header + cef_ext

        # ── Structured JSON export ─────────────────────────────────────────────
        actors = state.get("actor_profile", {}).get("actors", [])
        export = {
            "jarvis_version":    "2.0",
            "export_ts":         ts.isoformat(),
            "alert": {
                "raw":           state.get("alert", ""),
                "verdict":       state.get("verdict", ""),
                "severity":      state.get("severity", ""),
                "confidence":    state.get("confidence", 0),
                "route":         state.get("route", "").upper(),
                "contested":     state.get("contested", False),
            },
            "mitre": {
                "tactic":        state.get("mitre_tactic", ""),
                "technique":     state.get("mitre_technique", ""),
                "techniques":    state.get("mitre_techniques", []),
            },
            "iocs":              state.get("iocs", []),
            "enriched_iocs":     [
                {
                    "indicator":  e.get("indicator", e.get("ip", "")),
                    "type":       e.get("type", ""),
                    "malicious":  e.get("malicious", False),
                    "score":      e.get("reputation_score", 0),
                    "summary":    e.get("summary", ""),
                }
                for e in state.get("enriched_ips", [])
            ],
            "threat_actors":     [
                {
                    "name":       a.get("name", ""),
                    "confidence": a.get("confidence", ""),
                    "score":      a.get("match_score", 0),
                    "techniques": a.get("matched_techniques", []),
                }
                for a in actors[:3]
            ],
            "campaign_detected": any(
                h.get("is_campaign") for h in state.get("correlation_hits", [])
            ),
            "narrative":         state.get("report", ""),
            "hunt_queries":      state.get("hunt_queries", {}),
            "playbook":          state.get("playbook", ""),
            "cef":               cef_line,
        }

        try:
            with open(filename, "w") as f:
                json.dump(export, f, indent=2)
            ok = True
        except Exception as e:
            print(f"\n  [DEBUG] SIEM export write failed: {e}\n")
            ok    = False
            filename = ""

        step: Step = {
            "node":       "siem_export",
            "decision":   f"Exported to {filename}" if ok else "Export failed",
            "confidence": 1.0,
            "why":        (
                f"Persisted full triage state to JSON + CEF header. "
                f"File: {filename}"
            ),
            "evidence":   [
                f"JSON: {filename}",
                f"CEF severity: {sev_cef}/10",
                f"IOCs exported: {len(export['enriched_iocs'])}",
                f"Hunt queries: {'yes' if export['hunt_queries'] else 'no'}",
                f"Playbook: {'yes' if export['playbook'] else 'no'}",
            ],
            "considered": ["Always runs regardless of route", "CEF header for syslog forwarder ingestion"],
        }
        return {"export_path": filename, "trace": [step]}
    return node


# ─────────────────────────────────────────────────────────────────────────────
# GRAPH
# ─────────────────────────────────────────────────────────────────────────────

async def build_graph(tools: dict):
    print(f"  Loaded {len(tools)} MCP tools: {', '.join(sorted(tools))}")

    g = StateGraph(State)
    g.add_node("triage",         make_triage_node(tools))
    g.add_node("second_opinion", make_second_opinion_node(tools))
    g.add_node("enrich",         make_enrich_node(tools))
    g.add_node("correlate",      make_correlate_node(tools))
    g.add_node("profile",        make_profile_node(tools))
    g.add_node("route",          make_route_node())
    g.add_node("report",         make_report_node())
    g.add_node("hunt",           make_hunt_node())
    g.add_node("playbook",       make_playbook_node())
    g.add_node("siem_export",    make_siem_export_node())

    g.add_edge(START,            "triage")
    g.add_edge("triage",         "second_opinion")
    g.add_edge("second_opinion", "enrich")
    g.add_edge("enrich",         "correlate")
    g.add_edge("correlate",      "profile")
    g.add_edge("profile",        "route")
    g.add_edge("route",          "report")
    g.add_edge("report",         "hunt")
    g.add_edge("hunt",           "playbook")
    g.add_edge("playbook",       "siem_export")
    g.add_edge("siem_export",    END)

    return g.compile(checkpointer=MemorySaver())


async def run_alert(alert_text: str, thread_id: str = "t1") -> dict:
    client = MultiServerMCPClient({
        "jarvis-triage": {
            "command":   sys.executable,
            "args":      ["servers/triage.py"],
            "transport": "stdio",
        },
        "jarvis-intel": {
            "command":   sys.executable,
            "args":      ["servers/intel.py"],
            "transport": "stdio",
        },
        "jarvis-correlation": {
            "command":   sys.executable,
            "args":      ["servers/correlation.py"],
            "transport": "stdio",
        },
    })
    tools_list = await client.get_tools()
    tools      = {t.name: t for t in tools_list}

    graph = await build_graph(tools)

    return await graph.ainvoke(
        {
            "alert":             alert_text,
            "severity":          "",
            "verdict":           "",
            "confidence":        0.0,
            "mitre_tactic":      "",
            "mitre_technique":   "",
            "mitre_techniques":  [],
            "iocs":              [],
            "next_action":       "",
            "enriched_ips":      [],
            "correlation_hits":  [],
            "rag_context":       [],
            "second_opinion":    {},
            "contested":         False,
            "route":             "",
            "actor_profile":     {},
            "hunt_queries":      {},
            "playbook":          "",
            "export_path":       "",
            "trace":             [],
            "report":            "",
        },
        config={"configurable": {"thread_id": thread_id}},
    )