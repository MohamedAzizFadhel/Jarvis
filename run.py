"""
run.py — start here

Usage:
  python run.py                        # runs the brute-force sample
  python run.py --sample phishing
  python run.py --sample low_noise
  python run.py --alert "your alert text here"
"""

import argparse
import asyncio
import json
import os
import sys
import re
from datetime import datetime, timezone

from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.text import Text

from normalizer import normalize

load_dotenv()
console = Console()

# ── Sample alerts to test with ────────────────────────────────────────────────

SAMPLES = {
    "brute_force": (
        "46 failed SSH authentication attempts in 3 minutes targeting dc01.corp.local. "
        "Source IP: 185.220.101.45. Accounts targeted: administrator, root, svc_backup. "
        "Final attempt succeeded for user svc_backup at 02:14:58 UTC. "
        "Source geolocated to Romania. No prior activity from this IP in 90 days."
    ),
    "phishing": (
        "User cfo@company.com clicked link in email from noreply@mircrosoft-secure.com. "
        "Destination URL: https://mircrosoft-secure.com/login (typosquatted Microsoft domain). "
        "Credential submission detected immediately after. "
        "New inbox forwarding rule created: all mail → attacker@protonmail.com. "
        "Login from 91.108.4.128 (Telegram infrastructure / RU) detected 4 minutes later."
    ),
    "low_noise": (
        "Internal port scan from 10.0.10.43 (workstation-043, Marketing dept). "
        "5 ports scanned on 10.0.0.1 (network gateway). "
        "Same pattern seen weekly — likely IT admin tool or Nessus scan. "
        "No external IPs involved."
    ),
    "lateral_movement": (
        "Unusual SMB connection from dc01.corp.local (10.0.0.10) to payroll-app01 (10.0.1.55). "
        "Process: lsass.exe. User: svc_backup (service account). "
        "Time: 03:47 UTC — outside business hours. "
        "PsExec artifact detected in event log on destination host. "
        "Source IP of original authentication: 185.220.101.45."
    ),
    "ransomware": (
        "Mass file rename event detected on file-server-01: 4,847 files renamed to .locked extension "
        "in under 90 seconds. Ransom note README_DECRYPT.txt dropped in 23 directories. "
        "Process responsible: explorer.exe spawning vssadmin.exe (shadow copy deletion). "
        "Outbound connection to 5.188.86.172:443 established 2 minutes prior. "
        "Same host encrypted a mapped network share \\\\backup-nas\\finance. "
        "No prior alerts on this host in 30 days."
    ),
    "c2_beacon": (
        "Consistent outbound HTTPS connections from workstation-112 (10.0.5.12) to 194.165.16.11. "
        "Interval: exactly 300 seconds over 6 hours. Payload size: 248 bytes each. "
        "User-agent: Mozilla/5.0 (compatible; MSIE 9.0) — IE9 retired in 2016. "
        "No browser process associated — traffic originates from rundll32.exe. "
        "Destination IP has 0 prior visits from org. Geo: Netherlands. "
        "Same host ran PowerShell -EncodedCommand 3 hours ago."
    ),
    "insider_threat": (
        "User john.smith@company.com downloaded 2.3 GB from SharePoint in 45 minutes — "
        "normal daily volume is 12 MB. Files accessed span HR, Finance, and Legal departments "
        "outside normal access scope. User submitted resignation letter this morning. "
        "USB device (Kingston DataTraveler, S/N KDT-4892) inserted at 14:22. "
        "DLP policy triggered: 47 files matching PII pattern copied to removable media. "
        "No prior DLP events for this user."
    ),
    "supply_chain": (
        "Software update for CorpVPN client (version 4.2.1) pushed to 847 endpoints at 09:00. "
        "Immediately after update, all hosts initiated connection to update.corp-vpn-cdn.net:8443 "
        "— domain registered 3 days ago, not matching known vendor CDN. "
        "Certificate mismatch on TLS handshake — self-signed, CN=CorpVPN. "
        "EDR detected msiexec.exe writing to HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run. "
        "Vendor official update portal shows version 4.2.1 not yet released."
    ),
}


# ── Display helpers ───────────────────────────────────────────────────────────

def print_trace(trace: list):
    console.print(Rule("[bold cyan]Decision Reasoning Trace[/bold cyan]"))
    console.print("[dim]Every decision JARVIS made — and why[/dim]\n")

    for i, step in enumerate(trace, 1):
        node_colors = {
            "triage":  "yellow",
            "enrich":  "blue",
            "route":   "magenta",
            "report":  "green",
        }
        color = node_colors.get(step["node"], "white")

        # Confidence bar
        conf  = step.get("confidence", 0)
        bar   = "█" * int(conf * 10) + "░" * (10 - int(conf * 10))
        ccolor = "green" if conf > 0.75 else "yellow" if conf > 0.5 else "red"

        console.print(
            f"[bold {color}]  {i}. {step['node'].upper()}[/bold {color}]  "
            f"[{ccolor}]{bar}[/{ccolor}] {conf:.0%}"
        )
        console.print(f"     [bold]Decision:[/bold] {step['decision']}")
        console.print(f"     [bold]Why:[/bold] {step['why']}")

        if step.get("evidence"):
            console.print("     [bold]Evidence:[/bold]")
            for e in step["evidence"]:
                console.print(f"       [dim]· {e}[/dim]")

        if step.get("considered"):
            console.print("     [bold]Also considered:[/bold]")
            for c in step["considered"]:
                console.print(f"       [dim yellow]↩ {c}[/dim yellow]")

        console.print()


def _render_report_body(narrative: str) -> str:
    """
    Convert the Groq markdown narrative into clean Rich markup.
    Strips ##/### headers, **bold**, and renders sections with
    Rich colour tags only — no raw markdown characters in output.
    """
    from rich.text import Text

    severity_map = {
        "CRITICAL": ("red",    "🔴"),
        "HIGH":     ("yellow", "🟠"),
        "MEDIUM":   ("yellow", "🟡"),
        "LOW":      ("green",  "🔵"),
        "INFO":     ("dim",    "⚪"),
    }

    section_colors = {
        "Attack Story":         "cyan",
        "Threat Actor Context": "magenta",
        "IOC Summary":          "red",
        "Timeline":             "blue",
        "Recommended Actions":  "green",
    }

    lines   = narrative.splitlines()
    out     = []
    in_body = False   # True once we're past the ## header line

    for line in lines:
        stripped = line.strip()

        # ── ## Title line → skip (we render it as the Panel title instead) ──
        if stripped.startswith("## "):
            in_body = True
            continue

        # ── **key:** val meta line (Confidence / Severity / Verdict) ──
        if stripped.startswith("**Confidence:**") or stripped.startswith("**Severity:**"):
            # strip all ** markers, then colour the values
            clean = stripped.replace("**", "")
            # colour the values after each colon
            parts = clean.split("|")
            rendered = []
            for p in parts:
                p = p.strip()
                if ":" in p:
                    k, v = p.split(":", 1)
                    rendered.append(f"[dim]{k.strip()}:[/dim] [bold white]{v.strip()}[/bold white]")
                else:
                    rendered.append(p)
            out.append("  " + "  [dim]│[/dim]  ".join(rendered))
            out.append("")
            continue

        # ── ### Section header ──
        if stripped.startswith("### "):
            section = stripped[4:].strip()
            color   = section_colors.get(section, "white")
            out.append(f"  [bold {color}]{section.upper()}[/bold {color}]")
            out.append(f"  [dim]{'─' * 54}[/dim]")
            continue

        # ── Bullet points ──
        if stripped.startswith("- "):
            content = stripped[2:].replace("**", "")
            # colour IOC → verdict pattern
            if "→" in content:
                ioc, rest = content.split("→", 1)
                out.append(f"  [dim]·[/dim] [bold]{ioc.strip()}[/bold] [dim]→[/dim] {rest.strip()}")
            else:
                out.append(f"  [dim]·[/dim] {content}")
            continue

        # ── Numbered list items ──
        import re as _re
        num_match = _re.match(r'^(\d+)\.\s+(.*)', stripped)
        if num_match:
            n, content = num_match.groups()
            content = content.replace("**", "")
            out.append(f"  [dim]{n}.[/dim] {content}")
            continue

        # ── Timeline lines (HH:MM or T+N) ──
        if _re.match(r'^(T\+\d|[012]?\d:\d{2})', stripped):
            if "—" in stripped:
                ts, event = stripped.split("—", 1)
                out.append(f"  [bold blue]{ts.strip()}[/bold blue] [dim]—[/dim] {event.strip()}")
            else:
                out.append(f"  {stripped}")
            continue

        # ── ⚠️ contested warning ──
        if stripped.startswith("⚠"):
            out.append(f"  [bold yellow]{stripped}[/bold yellow]")
            continue

        # ── Blank lines ──
        if not stripped:
            out.append("")
            continue

        # ── Everything else — strip any stray ** and print ──
        out.append("  " + stripped.replace("**", ""))

    return "\n".join(out)


def print_hunt(state: dict):
    queries = state.get("hunt_queries", {})
    if not queries or queries.get("error") or not any(queries.get(k) for k in ("sigma", "kql", "spl")):
        return

    console.print()
    console.print(Rule("[bold cyan]Hunt Queries[/bold cyan]"))
    console.print("[dim]Paste directly into your SIEM / EDR[/dim]\n")

    labels = [
        ("sigma", "SIGMA RULE",   "cyan"),
        ("kql",   "KQL (Sentinel / Defender)", "blue"),
        ("spl",   "SPL (Splunk)", "magenta"),
    ]
    for key, label, color in labels:
        content = queries.get(key, "")
        if not content:
            continue
        console.print(f"  [bold {color}]{label}[/bold {color}]")
        console.print(f"  [dim]{'─' * 60}[/dim]")
        for line in content.strip().splitlines():
            console.print(f"  [dim]{line}[/dim]")
        console.print()


def print_playbook(state: dict):
    playbook = state.get("playbook", "").strip()
    if not playbook:
        return

    console.print()
    console.print(Rule("[bold green]IR Playbook[/bold green]"))
    console.print("[dim]Step-by-step response runbook[/dim]\n")

    section_colors = {
        "CONTAINMENT":      "red",
        "INVESTIGATION":    "yellow",
        "REMEDIATION":      "green",
        "LESSONS LEARNED":  "cyan",
    }

    for line in playbook.splitlines():
        stripped = line.strip()
        if not stripped:
            console.print()
            continue

        # Section headers (all caps words at start of line)
        matched_section = None
        for section in section_colors:
            if stripped.upper().startswith(section):
                matched_section = section
                break

        if matched_section:
            color = section_colors[matched_section]
            # Print the section name in upper, but preserve the rest of the line as-is
            rest_of_line = stripped[len(matched_section):].strip(" :()")
            label = matched_section + (f"  {rest_of_line}" if rest_of_line else "")
            console.print(f"  [bold {color}]{label}[/bold {color}]")
            console.print(f"  [dim]{'─' * 54}[/dim]")
        elif re.match(r'^\d+\.', stripped):
            n, _, rest = stripped.partition(".")
            console.print(f"  [dim]{n}.[/dim] {rest.strip()}")
        else:
            console.print(f"  [dim]{stripped}[/dim]")


def print_report(state: dict):
    severity_colors = {
        "CRITICAL": "red",    "HIGH": "yellow",
        "MEDIUM":   "yellow", "LOW":  "green", "INFO": "dim",
    }
    severity = state.get("severity", "")
    border   = severity_colors.get(severity, "white")
    narrative = state.get("report", "No report generated")

    # ── Extract Panel title from the ## line ──
    title_line = ""
    for line in narrative.splitlines():
        if line.strip().startswith("## "):
            # strip the ## and any emoji that's already there
            title_line = line.strip()[3:].strip()
            break
    if not title_line:
        title_line = f"JARVIS  ·  {state.get('route','?').upper()}"

    # Strip markdown from the title for clean display
    title_rich = title_line.replace("**", "")

    body = _render_report_body(narrative)

    console.print()
    console.print(Rule(f"[bold {border}]JARVIS ANALYSIS[/bold {border}]"))
    console.print(f"\n  [bold {border}]{title_rich}[/bold {border}]\n")
    console.print(body)
    console.print(Rule(style="dim"))


# ── Main ──────────────────────────────────────────────────────────────────────

async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sample", default="brute_force", choices=list(SAMPLES))
    parser.add_argument("--alert",  default=None)
    parser.add_argument("--batch",  action="store_true",
                        help="Run 3 alerts from the same IP to trigger campaign detection")
    parser.add_argument("--clear",  action="store_true",
                        help="Wipe the correlation store and exit")
    args = parser.parse_args()

    if not os.environ.get("GROQ_API_KEY", "").startswith("gsk_"):
        console.print("[bold red]✗ GROQ_API_KEY missing or invalid[/bold red]")
        sys.exit(1)

    if args.clear:
        store_file = os.path.join("servers", ".correlation_store.json")
        if os.path.exists(store_file):
            os.remove(store_file)
            console.print("[green]✓ Correlation store cleared[/green]")
        else:
            console.print("[dim]Store was already empty[/dim]")
        return

    console.print(Panel.fit(
        "[bold yellow]JARVIS MINI[/bold yellow]  [dim]MCP + LangGraph SOC Agent[/dim]",
        border_style="yellow",
    ))

    if args.batch:
        batch_alerts = [
            "Failed SSH login attempt from 185.220.101.45 targeting web-server-01. 5 attempts.",
            "Port scan detected from 185.220.101.45 against internal subnet 10.0.0.0/24.",
            "Successful login from 185.220.101.45 on backup-server-02 using svc_deploy account.",
        ]
        console.print(Rule("[yellow]BATCH MODE — Campaign Detection Test[/yellow]"))
        console.print("[dim]Firing 3 alerts from the same IP. Alert 3 should trigger CAMPAIGN DETECTED.[/dim]\n")

        from agent import run_alert
        for i, raw_alert in enumerate(batch_alerts, 1):
            normalized, fmt, _ = normalize(raw_alert)
            console.print(Rule(f"[dim]Alert {i}/3[/dim]"))
            console.print(Panel(raw_alert, border_style="dim", padding=(0,1)))
            state = await run_alert(normalized, thread_id=f"batch-{i}")
            print_trace(state.get("trace", []))
            print_report(state)
            print_hunt(state)
            print_playbook(state)
            if state.get("export_path"):
                console.print(f"  [dim]SIEM export → [bold]{state['export_path']}[/bold][/dim]")
            console.print()
        return

    alert_text = args.alert or SAMPLES[args.sample]

    # Normalize whatever format was passed in
    normalized, fmt, meta = normalize(alert_text)

    console.print(Rule("[dim]Input[/dim]"))
    console.print(Panel(alert_text[:400] + ("..." if len(alert_text) > 400 else ""),
                        border_style="dim", padding=(0, 1)))

    if fmt != "text" or normalized != alert_text:
        console.print(f"\n  [dim]Detected format: [bold]{fmt.upper()}[/bold] → normalized[/dim]")
        console.print(Panel(normalized[:600] + ("..." if len(normalized) > 600 else ""),
                            title="[dim]Normalized Alert[/dim]",
                            border_style="dim cyan", padding=(0, 1)))

    console.print()
    console.print("[yellow]  Thinking...[/yellow]\n")

    from agent import run_alert
    state = await run_alert(normalized)

    print_trace(state.get("trace", []))
    print_report(state)
    print_hunt(state)
    print_playbook(state)

    export_path = state.get("export_path", "")
    if export_path:
        console.print()
        console.print(f"  [dim]SIEM export → [bold]{export_path}[/bold][/dim]")

    # ── Feedback loop layer 1 ─────────────────────────────────────────────────
    console.print()
    console.print(Rule("[dim]Analyst Feedback[/dim]"))
    console.print(
        f"  JARVIS said: [bold]{state.get('verdict','?')}[/bold] / "
        f"[bold]{state.get('severity','?')}[/bold]\n"
    )
    console.print("  Was JARVIS correct?  [bold green]y[/bold green] = yes  "
                  "[bold red]n[/bold red] = no  "
                  "[dim]enter[/dim] = skip")

    try:
        answer = input("  > ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        answer = ""

    if answer in ("y", "n"):
        correct  = answer == "y"
        feedback = {
            "ts":               datetime.now(timezone.utc).isoformat(),
            "alert":            normalized[:500],
            "jarvis_verdict":   state.get("verdict", ""),
            "jarvis_severity":  state.get("severity", ""),
            "jarvis_mitre":     state.get("mitre_tactic", ""),
            "analyst_correct":  correct,
            "contested":        state.get("contested", False),
            "route":            state.get("route", ""),
        }

        store = os.path.join("servers", ".feedback_store.jsonl")
        with open(store, "a") as f:
            f.write(json.dumps(feedback) + "\n")

        if correct:
            console.print("  [green]✓ Logged as correct — good signal for the dataset[/green]")
        else:
            console.print("  [red]✗ Logged as incorrect — this becomes a training correction[/red]")
            console.print("  [dim]Tip: run  python feedback.py  to review corrections[/dim]")
    else:
        console.print("  [dim]Skipped[/dim]")


if __name__ == "__main__":
    asyncio.run(main())