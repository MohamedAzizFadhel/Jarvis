"""
feedback.py — JARVIS Feedback Loop

Layer 1: analyst Y/N corrections stored in .feedback_store.jsonl  (in run.py)
Layer 2: self-audit — reads corrections, surfaces patterns JARVIS is wrong on
Layer 3: prompt evolution — rewrites TRIAGE_PROMPT based on error patterns

Usage:
  python feedback.py              # layer 2: stats + wrong call patterns
  python feedback.py --all        # show correct ones too
  python feedback.py --evolve     # layer 3: rewrite prompt from corrections
  python feedback.py --export     # dump labeled dataset to JSON
"""

import argparse
import json
import os
import re
from collections import Counter
from datetime import datetime, timezone

from dotenv import load_dotenv
from groq import Groq

load_dotenv()

STORE       = os.path.join("servers", ".feedback_store.jsonl")
PROMPT_FILE = os.path.join("servers", ".evolved_prompt.txt")
TRIAGE_FILE = os.path.join("servers", "triage.py")


def load():
    if not os.path.exists(STORE):
        print("No feedback stored yet. Run some alerts and answer y/n.")
        return []
    with open(STORE) as f:
        return [json.loads(line) for line in f if line.strip()]


def self_audit(entries: list, show_all: bool = False):
    total    = len(entries)
    correct  = sum(1 for e in entries if e["analyst_correct"])
    wrong    = total - correct
    accuracy = correct / total * 100 if total else 0

    print(f"\n{'='*55}")
    print(f"  JARVIS Self-Audit Report")
    print(f"  Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}")
    print(f"{'='*55}")
    print(f"  Total labeled  : {total}")
    print(f"  Correct        : {correct} ({accuracy:.0f}%)")
    print(f"  Wrong          : {wrong} ({100-accuracy:.0f}%)")

    if total == 0:
        return []

    wrong_entries = [e for e in entries if not e["analyst_correct"]]

    contested_wrong = [e for e in wrong_entries if e.get("contested")]
    if contested_wrong:
        print(f"\n  Panel flag hit on {len(contested_wrong)} wrong call(s) — "
              f"contested detection is working")

    if wrong_entries:
        print(f"\n  Wrong verdict distribution:")
        for v, n in Counter(e["jarvis_verdict"] for e in wrong_entries).most_common():
            pct = n / wrong * 100
            bar = "=" * int(pct / 5)
            print(f"    {v:<30} {bar} {n} ({pct:.0f}%)")

        print(f"\n  Wrong severity distribution:")
        for s, n in Counter(e["jarvis_severity"] for e in wrong_entries).most_common():
            pct = n / wrong * 100
            bar = "=" * int(pct / 5)
            print(f"    {s:<30} {bar} {n} ({pct:.0f}%)")

        print(f"\n  Wrong MITRE tactic distribution:")
        for m, n in Counter(e.get("jarvis_mitre", "UNKNOWN") for e in wrong_entries).most_common(5):
            print(f"    {m[:45]:<45} {n}x")

    show = entries if show_all else wrong_entries
    if show:
        label = "All entries" if show_all else "Wrong calls"
        print(f"\n  {label}:")
        print(f"  {'-'*53}")
        for e in show:
            mark  = "OK" if e["analyst_correct"] else "XX"
            cont  = " [CONTESTED]" if e.get("contested") else ""
            print(f"\n  {mark} {e['ts'][:16]}{cont}")
            print(f"    JARVIS : {e['jarvis_verdict']} / {e['jarvis_severity']}")
            print(f"    MITRE  : {e.get('jarvis_mitre','?')}")
            print(f"    Alert  : {e['alert'][:100]}...")

    print()
    return wrong_entries


EVOLUTION_PROMPT = """\
You are improving a SOC triage AI system prompt based on analyst correction data.

Current TRIAGE_PROMPT:
{current_prompt}

Error patterns found (cases where JARVIS was wrong):
{error_summary}

Your task:
1. Analyze what patterns caused the errors
2. Add specific guidance to the prompt to prevent these mistakes
3. Do NOT change the JSON output structure — keep all field names exactly the same
4. Do NOT make the prompt longer than 150% of its current length
5. Keep it clear and actionable for a security LLM

Return ONLY the improved prompt text. No explanation, no markdown, no preamble.\
"""


def evolve_prompt(wrong_entries: list):
    if len(wrong_entries) < 3:
        print(f"\n  Need at least 3 wrong calls to evolve (have {len(wrong_entries)}). "
              f"Keep labeling!")
        return

    client = Groq(api_key=os.environ.get("GROQ_API_KEY", ""))

    with open(TRIAGE_FILE) as f:
        src = f.read()

    match = re.search(r'TRIAGE_PROMPT = """\\\n(.*?)"""', src, re.DOTALL)
    if not match:
        print("  Could not find TRIAGE_PROMPT in triage.py")
        return
    current_prompt = match.group(1).strip()

    verdict_counts = Counter(e["jarvis_verdict"] for e in wrong_entries)
    sev_counts     = Counter(e["jarvis_severity"] for e in wrong_entries)

    lines = [
        f"Total errors: {len(wrong_entries)}",
        f"Wrong verdicts: {dict(verdict_counts)}",
        f"Wrong severities: {dict(sev_counts)}",
        "",
        "Sample wrong cases:",
    ]
    for e in wrong_entries[:6]:
        lines.append(
            f"- JARVIS said {e['jarvis_verdict']}/{e['jarvis_severity']} "
            f"on: {e['alert'][:150]}"
        )

    error_summary = "\n".join(lines)

    print("\n  Asking Groq to evolve the prompt based on error patterns...")

    try:
        resp = client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{
                "role": "user",
                "content": EVOLUTION_PROMPT.format(
                    current_prompt=current_prompt,
                    error_summary=error_summary,
                )
            }],
            temperature=0.3,
            max_tokens=1500,
        )
        new_prompt = resp.choices[0].message.content.strip()

        with open(PROMPT_FILE, "w") as f:
            f.write(new_prompt)

        print(f"\n  Evolved prompt saved to: {PROMPT_FILE}")
        print(f"\n  Preview (first 500 chars):")
        print(f"  {'-'*51}")
        print(f"  {new_prompt[:500]}")
        print(f"\n  To apply:")
        print(f"  1. Review {PROMPT_FILE} carefully")
        print(f"  2. If it looks good, copy it into TRIAGE_PROMPT in servers/triage.py")
        print(f"  NEVER auto-apply without review")

    except Exception as e:
        print(f"  Evolution failed: {e}")


def export_dataset(entries: list):
    out = "feedback_export.json"
    with open(out, "w") as f:
        json.dump(entries, f, indent=2)
    print(f"\n  Exported {len(entries)} entries to {out}")
    print(f"  Fields: alert, jarvis_verdict, jarvis_severity, jarvis_mitre, "
          f"analyst_correct, contested, route, ts")


def main():
    parser = argparse.ArgumentParser(description="JARVIS Feedback Loop")
    parser.add_argument("--all",    action="store_true", help="Show correct calls too")
    parser.add_argument("--evolve", action="store_true", help="Layer 3: evolve triage prompt")
    parser.add_argument("--export", action="store_true", help="Export labeled dataset")
    args = parser.parse_args()

    entries = load()
    if not entries:
        return

    wrong_entries = self_audit(entries, show_all=args.all)

    if args.evolve:
        evolve_prompt(wrong_entries)

    if args.export:
        export_dataset(entries)


if __name__ == "__main__":
    main()