# JARVIS — AI-Native SOC Triage Agent

> A production-grade security operations agent built on LangGraph, MCP, and a multi-LLM panel. Triage any alert in any format, attribute it to known threat actors, generate hunt queries, and export findings to your SIEM — all in one pipeline.

![Python](https://img.shields.io/badge/Python-3.11+-blue)
![LangGraph](https://img.shields.io/badge/LangGraph-0.2+-green)
![License](https://img.shields.io/badge/License-MIT-yellow)

---

## What it does

JARVIS receives a security alert in any format — Palo Alto XDR JSON, CEF, Syslog, or raw text — and runs it through a 10-node LangGraph pipeline:

```
triage → second_opinion → enrich → correlate → profile → route → report → hunt → playbook → siem_export
```

Every node produces a full reasoning trace. The final output is an analyst-ready narrative with APT attribution, validated SIEM queries, a 9-step IR playbook, and a structured JSON export.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        JARVIS Pipeline                              │
│                                                                     │
│  Input (any format)                                                 │
│  XDR JSON · CEF · Syslog · raw text                                 │
│       │                                                             │
│       ▼  [normalizer.py]                                            │
│                                                                     │
│  ┌──────────┐  MCP: classify_alert                                  │
│  │  triage  │  Groq llama-3.3-70b · verdict · severity · TTPs      │
│  └────┬─────┘                                                       │
│       │                                                             │
│  ┌────▼──────────┐  MCP: panel_vote                                 │
│  │second_opinion │  Mistral Small + Llama 3.1 8B                   │
│  └────┬──────────┘  HARD / SOFT contested detection                 │
│       │                                                             │
│  ┌────▼────┐  MCP: enrich_ioc × N  (asyncio.gather — parallel)     │
│  │  enrich │  OTX · VirusTotal · AbuseIPDB · RAG 1800-vector KB    │
│  └────┬────┘                                                        │
│       │                                                             │
│  ┌────▼──────┐  MCP: record_and_check                               │
│  │ correlate │  file-backed IP session store · campaign at 3+ hits  │
│  └────┬──────┘                                                      │
│       │                                                             │
│  ┌────▼───┐  MCP: profile_threat_actor                              │
│  │ profile│  MITRE STIX intrusion-set overlap · top-5 APT matches  │
│  └────┬───┘  confidence: low / medium / high                        │
│       │                                                             │
│  ┌────▼──┐  rule-based                                              │
│  │ route │  INVESTIGATE / MONITOR / CLOSE                           │
│  └────┬──┘                                                          │
│       │                                                             │
│  ┌────▼───┐  Groq narrative prompt                                  │
│  │ report │  Attack Story · Actor Context · IOCs · Timeline         │
│  └────┬───┘                                                         │
│       │                                                             │
│  ┌────▼──┐  Groq · validation + auto-retry                          │
│  │  hunt │  Sigma YAML · KQL (Sentinel) · SPL (Splunk)             │
│  └────┬──┘                                                          │
│       │                                                             │
│  ┌────▼─────┐  Groq                                                 │
│  │ playbook │  9-step IR runbook: contain → investigate → remediate │
│  └────┬─────┘                                                       │
│       │                                                             │
│  ┌────▼───────┐  always runs                                        │
│  │siem_export │  jarvis_output/*.json + CEF header                  │
│  └────────────┘                                                     │
│                                                                     │
│  [feedback loop]                                                    │
│  Layer 1: analyst y/n → .feedback_store.jsonl                       │
│  Layer 2: python feedback.py → accuracy + pattern audit             │
│  Layer 3: python feedback.py --evolve → Groq rewrites triage prompt │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Key features

**Multi-LLM panel with contested detection** — Groq, Mistral Small, and Llama 3.1 8B vote independently on every alert. HARD conflicts (opposite verdicts) and SOFT conflicts (threat vs uncertain) are flagged and surfaced to the analyst. Rare in open-source SOC tooling.

**APT attribution from live STIX data** — MITRE ATT&CK intrusion-set objects are fetched weekly and indexed. Detected TTPs are matched against every known threat actor group, scored by overlap count and confidence (low / medium / high).

**RAG over a real security knowledge base** — 1800+ vectors covering MITRE ATT&CK techniques, CVEs, Sigma rules, and past incident templates. Retrieved context feeds the triage and report nodes.

**Validated hunt queries** — Sigma, KQL, and SPL are generated then structurally validated (detection block, pipe operators, index directive). Auto-retries once on failure with the specific errors appended to the prompt.

**Self-improving feedback loop** — analyst corrections accumulate in a JSONL store. Layer 2 audits accuracy and wrong-verdict patterns. Layer 3 sends the wrong calls to Groq and asks it to rewrite the triage prompt. Output saved to `.evolved_prompt.txt` for analyst review before applying.

**Parallel IOC enrichment** — all IOCs enriched simultaneously via `asyncio.gather`, cutting enrich node time by ~6×.

---

## Tech stack

| Layer | Choice |
|---|---|
| Main LLM | Groq `llama-3.3-70b-versatile` |
| Panel LLMs | Mistral Small · Groq `llama-3.1-8b-instant` |
| Agent framework | LangGraph (StateGraph + MemorySaver) |
| Tool protocol | MCP via FastMCP + langchain-mcp-adapters |
| Threat intel | OTX AlienVault · VirusTotal · AbuseIPDB |
| Vector store | Qdrant Cloud (free tier) |
| Embeddings | `all-MiniLM-L6-v2` (CPU, no GPU needed) |
| MITRE ATT&CK | Live STIX feed + local weekly cache |
| APT profiling | STIX intrusion-set overlap scoring |
| Correlation | File-backed JSON session store |
| Feedback | JSONL append + LLM prompt evolution |

All external services have free tiers. **No paid APIs required.**

---

## Setup

### 1. Clone and create environment

```bash
git clone https://github.com/YOUR_USERNAME/jarvis-soc-agent.git
cd jarvis-soc-agent
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### 2. Configure environment variables

Create `.env` in the project root:

```env
GROQ_API_KEY=           # console.groq.com — free
MISTRAL_API_KEY=        # console.mistral.ai — free
VIRUSTOTAL_API_KEY=     # virustotal.com — free
ABUSEIPDB_API_KEY=      # abuseipdb.com — free
OTX_API_KEY=            # otx.alienvault.com — free
QDRANT_URL=             # cloud.qdrant.io — free tier cluster URL
QDRANT_API_KEY=         # from Qdrant Cloud dashboard
QDRANT_COLLECTION=jarvis_intel
```

### 3. Populate the knowledge base

```bash
python ingest.py
```

Ingests MITRE ATT&CK (600+ techniques), CVEs, Sigma rules, and incident templates into Qdrant (~1800 vectors). Run once, re-run to refresh.

---

## Usage

```bash
# Built-in samples
python run.py --sample brute_force
python run.py --sample phishing
python run.py --sample lateral_movement
python run.py --sample ransomware
python run.py --sample c2_beacon
python run.py --sample insider_threat
python run.py --sample supply_chain
python run.py --sample low_noise

# Raw alert — any format
python run.py --alert "Failed SSH login from 185.220.101.45 — 847 attempts in 10 minutes"
python run.py --alert '{"alert_name":"LSASS Dump","src_ip":"10.0.0.5"}'

# Campaign detection test (3 alerts, same IP — 3rd triggers CAMPAIGN DETECTED)
python run.py --batch

# Feedback loop
python feedback.py              # layer 2: accuracy audit + wrong verdict patterns
python feedback.py --evolve     # layer 3: Groq rewrites triage prompt
python feedback.py --export     # export labeled dataset as CSV

# Utilities
python run.py --clear           # wipe correlation store between sessions
```

---

## Sample output

```
──────────────────── JARVIS ANALYSIS ────────────────────

  🔴 INVESTIGATE — T1486 - Data Encrypted for Impact

  Confidence: 99%  │  Severity: CRITICAL  │  Verdict: TRUE_POSITIVE

  ATTACK STORY
  ──────────────────────────────────────────────────────
  4,847 files renamed to .locked in under 90 seconds on file-server-01.
  explorer.exe spawned vssadmin.exe to delete shadow copies. Ransom note
  dropped in 23 directories. Mapped share \\backup-nas\finance encrypted.

  THREAT ACTOR CONTEXT
  ──────────────────────────────────────────────────────
  Magic Hound (Iran-sponsored) — medium confidence.
  Matched TTPs: T1486, T1562. Known for long-term espionage + ransomware.

  IOC SUMMARY
  ──────────────────────────────────────────────────────
  · 5.188.86.172 → malicious (OTX: Shadow Syndicate infrastructure)

  TIMELINE
  ──────────────────────────────────────────────────────
  T+0   — Outbound C2 connection to 5.188.86.172:443
  T+2m  — vssadmin.exe deletes all shadow copies
  T+3m  — Mass file encryption begins (4,847 files / 90s)
  T+5m  — Ransom note README_DECRYPT.txt dropped in 23 directories

  RECOMMENDED ACTIONS
  ──────────────────────────────────────────────────────
  1. Isolate file-server-01 immediately — pull network cable or VLAN
  2. Block 5.188.86.172 at perimeter and check all hosts for same C2
  3. Hunt vssadmin delete shadows across the fleet

────────────────────── Hunt Queries ──────────────────────

  SIGMA RULE        KQL (Sentinel)        SPL (Splunk)
  [validated ✓]     [validated ✓]         [validated ✓]

─────────────────────── IR Playbook ──────────────────────

  CONTAINMENT   → steps 1-3 (isolate, block, disconnect)
  INVESTIGATION → steps 4-6 (logs, disk image, ransom note)
  REMEDIATION   → steps 7-9 (restore, patch, review controls)
```

---

## Project structure

```
jarvis-soc-agent/
├── normalizer.py        input format detection + normalization
├── ingest.py            one-time Qdrant knowledge base population
├── agent.py             LangGraph: 10 async nodes
├── run.py               CLI entry point + terminal display + feedback layer 1
├── feedback.py          feedback layers 2 + 3
├── requirements.txt
├── .env                 (not committed — see Setup)
└── servers/
    ├── triage.py        MCP: classify_alert, panel_vote
    ├── intel.py         MCP: enrich_ioc, lookup_mitre, refresh_mitre,
    │                         search_intel, profile_threat_actor
    └── correlation.py   MCP: record_and_check, get_store_summary, clear_store
```

---

## Known limitations

- Sigma ingest: only 41 rules ingested by default (GitHub rate limit). Fix: add `Authorization: token <GITHUB_TOKEN>` header in `ingest.py` sigma fetch to get 300+
- RAG: occasional duplicate results (hash collision in point IDs). Fix: use `uuid.uuid4()` in `ingest.py`
- APT profiling requires 2+ TTPs for medium/high confidence attribution — single-technique alerts return low-confidence matches only

---

## License

MIT
