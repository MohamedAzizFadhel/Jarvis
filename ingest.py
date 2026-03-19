import json
import os
import re
import time
import httpx
from dotenv import load_dotenv
from qdrant_client import QdrantClient
from qdrant_client.models import Distance, VectorParams, PointStruct
from sentence_transformers import SentenceTransformer

load_dotenv()

QDRANT_URL        = os.environ["QDRANT_URL"]
QDRANT_API_KEY    = os.environ.get("QDRANT_API_KEY", "")
COLLECTION        = os.environ.get("QDRANT_COLLECTION", "jarvis_intel")
EMBED_MODEL       = "all-MiniLM-L6-v2"
BATCH_SIZE        = 50
MITRE_CACHE       = os.path.join(os.path.dirname(__file__), "servers", ".mitre_cache.json")
SIGMA_GITHUB_BASE = "https://api.github.com/repos/SigmaHQ/sigma/contents/rules"
NVD_API           = "https://services.nvd.nist.gov/rest/json/cves/2.0"

print(f"Loading embedding model: {EMBED_MODEL}")
embedder = SentenceTransformer(EMBED_MODEL)
qdrant   = QdrantClient(url=QDRANT_URL, api_key=QDRANT_API_KEY or None)


def ensure_collection():
    existing = [c.name for c in qdrant.get_collections().collections]
    if COLLECTION not in existing:
        qdrant.create_collection(
            collection_name=COLLECTION,
            vectors_config=VectorParams(
                size=embedder.get_sentence_embedding_dimension(),
                distance=Distance.COSINE,
            ),
        )
        print(f"Created collection: {COLLECTION}")
    else:
        print(f"Collection '{COLLECTION}' already exists")


def upsert(chunks: list[dict]):
    for i in range(0, len(chunks), BATCH_SIZE):
        batch  = chunks[i:i + BATCH_SIZE]
        texts  = [c["text"] for c in batch]
        vecs   = embedder.encode(texts, normalize_embeddings=True, show_progress_bar=False)
        points = [
            PointStruct(
                id=abs(hash(c["text"])) % (2**63),
                vector=v.tolist(),
                payload={"text": c["text"], "source": c["source"],
                         "title": c["title"], "tags": c.get("tags", [])},
            )
            for c, v in zip(batch, vecs)
        ]
        qdrant.upsert(collection_name=COLLECTION, points=points)
        print(f"  Upserted {i + len(batch)}/{len(chunks)}")


def load_mitre() -> list[dict]:
    if not os.path.exists(MITRE_CACHE):
        print("MITRE cache not found — run the agent once first to generate it")
        return []
    with open(MITRE_CACHE) as f:
        ref = json.load(f)
    chunks = []
    for mid, entry in ref.items():
        text = f"{mid} - {entry['name']}\n\nTactics: {', '.join(entry.get('tactics', []))}\n\n{entry['desc']}"
        chunks.append({
            "text":   text,
            "source": "mitre",
            "title":  f"{mid} - {entry['name']}",
            "tags":   [mid] + entry.get("tactics", []),
        })
    print(f"Loaded {len(chunks)} MITRE entries from cache")
    return chunks


def load_sigma(max_rules: int = 300) -> list[dict]:
    print(f"Fetching up to {max_rules} Sigma rules from SigmaHQ...")
    chunks = []

    def walk(url: str, depth: int = 0):
        if len(chunks) >= max_rules or depth > 3:
            return
        try:
            r = httpx.get(url, headers={"User-Agent": "jarvis-ingest"}, timeout=15.0)
            if r.status_code != 200:
                return
            items = r.json()
        except Exception:
            return

        for item in items:
            if len(chunks) >= max_rules:
                break
            if item["type"] == "dir":
                walk(item["url"], depth + 1)
            elif item["name"].endswith(".yml"):
                try:
                    raw = httpx.get(item["download_url"], timeout=10.0).text
                    title = ""
                    desc  = ""
                    tags  = []
                    for line in raw.splitlines():
                        if line.startswith("title:") and not title:
                            title = line.split(":", 1)[1].strip()
                        elif line.startswith("description:") and not desc:
                            desc = line.split(":", 1)[1].strip()
                        elif "attack." in line:
                            tags.append(line.strip().lstrip("- "))
                    if title and len(desc) > 20:
                        chunks.append({
                            "text":   f"SIGMA RULE: {title}\n\nDescription: {desc}\n\nMITRE Tags: {', '.join(tags)}",
                            "source": "sigma",
                            "title":  title,
                            "tags":   ["sigma"] + tags,
                        })
                    time.sleep(0.05)
                except Exception:
                    continue

    walk(SIGMA_GITHUB_BASE)
    print(f"Loaded {len(chunks)} Sigma rules")
    return chunks


def load_cves(max_cves: int = 200) -> list[dict]:
    print(f"Fetching top {max_cves} HIGH/CRITICAL CVEs from NVD...")
    chunks = []
    try:
        r = httpx.get(NVD_API, params={
            "cvssV3Severity": "HIGH",
            "resultsPerPage": min(max_cves, 200),
        }, timeout=30.0)
        r.raise_for_status()
        for item in r.json().get("vulnerabilities", []):
            cve   = item.get("cve", {})
            cid   = cve.get("id", "")
            descs = cve.get("descriptions", [])
            desc  = next((d["value"] for d in descs if d["lang"] == "en"), "")
            if not desc or len(desc) < 30:
                continue
            metrics = cve.get("metrics", {})
            score   = ""
            for k in ("cvssMetricV31", "cvssMetricV30"):
                if k in metrics and metrics[k]:
                    score = str(metrics[k][0].get("cvssData", {}).get("baseScore", ""))
                    break
            chunks.append({
                "text":   f"{cid} (CVSS: {score})\n\n{desc}",
                "source": "cve",
                "title":  cid,
                "tags":   ["cve", f"cvss:{score}"],
            })
    except Exception as e:
        print(f"NVD fetch failed: {e}")
    print(f"Loaded {len(chunks)} CVEs")
    return chunks


SAMPLE_INCIDENTS = [
    {
        "text": """Incident: Brute Force + Lateral Movement
Date: 2024-09-15 | Severity: HIGH
Tactics: TA0006 (Credential Access), TA0008 (Lateral Movement)

46 failed SSH attempts from 185.220.101.45 (TOR exit node, Romania) against dc01.corp.local.
Successful login as svc_backup. Attacker pivoted to fileserver02 via pass-the-hash (T1550.002).
Accessed Finance share within 4 minutes.

Resolution: Isolated hosts, reset service account creds, patched SMBv1, lowered alert threshold from 50 to 5 failed logins.
Lesson: Service accounts should not have interactive login rights.""",
        "source": "incident",
        "title":  "Brute Force + Lateral Movement 2024-09",
        "tags":   ["brute-force", "lateral-movement", "pass-the-hash", "T1550.002", "TA0006", "TA0008"],
    },
    {
        "text": """Incident: Phishing → Business Email Compromise
Date: 2024-11-03 | Severity: CRITICAL
Tactics: TA0001 (Initial Access), TA0009 (Collection), TA0010 (Exfiltration)

CFO clicked typosquatted Microsoft domain (mircrosoft-secure.com). Credentials harvested.
Attacker logged in from 185.220.101.45 (RU), created forwarding rule to attacker@protonmail.com.
Wire transfer of $240k attempted — caught by finance dual-approval policy.

Resolution: Revoked tokens, reset MFA, removed forwarding rule, blocked transfer.
Lesson: Executives need phishing-resistant MFA (FIDO2). Finance dual-approval for >$10k saved the company.""",
        "source": "incident",
        "title":  "Phishing BEC Attempt 2024-11",
        "tags":   ["phishing", "bec", "T1566.002", "T1114", "TA0001", "TA0010"],
    },
]


def main():
    print("=" * 55)
    print("JARVIS — Qdrant Knowledge Base Ingest")
    print("=" * 55)

    ensure_collection()

    all_chunks = []
    all_chunks.extend(load_mitre())
    all_chunks.extend(load_sigma(max_rules=300))
    all_chunks.extend(load_cves(max_cves=200))
    all_chunks.extend(SAMPLE_INCIDENTS)

    print(f"\nTotal chunks to embed: {len(all_chunks)}")
    print("Embedding and upserting...")
    upsert(all_chunks)

    count = qdrant.count(collection_name=COLLECTION).count
    print(f"\n✓ Done. Collection '{COLLECTION}' now has {count} vectors.")


if __name__ == "__main__":
    main()