import json
import os
from datetime import datetime, timezone, timedelta
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("jarvis-correlation")

STORE_FILE        = os.path.join(os.path.dirname(__file__), ".correlation_store.json")
WINDOW_HOURS      = 1
CAMPAIGN_THRESHOLD = 3


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _load() -> dict:
    try:
        with open(STORE_FILE) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _save(store: dict):
    with open(STORE_FILE, "w") as f:
        json.dump(store, f)


def _prune(store: dict, ip: str):
    cutoff = (_now() - timedelta(hours=WINDOW_HOURS)).isoformat()
    store[ip] = [e for e in store.get(ip, []) if e["ts"] > cutoff]


@mcp.tool()
def record_and_check(ip_address: str, alert_summary: str, severity: str) -> str:
    """
    Record an IP sighting and check if it indicates a campaign.

    Args:
        ip_address:    IP from the current alert
        alert_summary: One-line summary of the current alert
        severity:      Current severity of the alert
    """
    store = _load()
    _prune(store, ip_address)

    store.setdefault(ip_address, []).append({
        "ts":            _now().isoformat(),
        "alert_summary": alert_summary,
        "severity":      severity,
    })
    _save(store)

    history     = store[ip_address]
    count       = len(history)
    is_campaign = count >= CAMPAIGN_THRESHOLD

    return json.dumps({
        "ip":           ip_address,
        "seen_count":   count,
        "window_hours": WINDOW_HOURS,
        "is_campaign":  is_campaign,
        "history":      history,
        "message": (
            f"CAMPAIGN DETECTED: {ip_address} seen {count} times in {WINDOW_HOURS}h — escalating to CRITICAL."
            if is_campaign else
            f"{ip_address} seen {count}/{CAMPAIGN_THRESHOLD} times in window."
        ),
    })


@mcp.tool()
def get_store_summary() -> str:
    """Return all tracked IPs and hit counts for the current session."""
    store = _load()
    return json.dumps({
        ip: {"count": len(entries), "severities": [e["severity"] for e in entries]}
        for ip, entries in store.items() if entries
    })


@mcp.tool()
def clear_store() -> str:
    """Wipe the correlation store. Use between test runs."""
    _save({})
    return json.dumps({"cleared": True})


if __name__ == "__main__":
    mcp.run(transport="stdio")